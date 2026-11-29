-- DATA-04 deletion and restoration lifecycle. Design and guarantees:
-- docs/security/deletion-lifecycle.md.
--
-- active ⇄ archived → tombstoned (soft delete, restorable) → purging → purged.
-- purging/purged are terminal and never restorable. The asset row is kept
-- forever as a minimal tombstone (audit, and so the decision function denies
-- keys for any copy of the container that still exists outside the system).
-- All lifecycle functions lock the asset row first (same order as publication).
-- Custom SQLSTATEs: BB404 not found, BB409 conflict, BB422 wrong state,
-- BB423 legal hold, BB425 retention / not yet due, BB503 authorization state
-- not established (fail closed).

-- Tenant lifecycle and retention policy: owner/provisioning path only (bb_app has SELECT).
ALTER TABLE bb.tenants
  ADD COLUMN state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'offboarding', 'deleted')),
  ADD COLUMN tombstone_retention interval NOT NULL DEFAULT '30 days'
    CHECK (tombstone_retention BETWEEN interval '0 seconds' AND interval '3650 days'),
  ADD COLUMN backup_retention interval NOT NULL DEFAULT '35 days'
    CHECK (backup_retention BETWEEN interval '1 day' AND interval '3650 days');
CREATE POLICY tenant_lifecycle ON bb.tenants AS PERMISSIVE FOR UPDATE TO CURRENT_USER
  USING (id = (SELECT bb.current_tenant())) WITH CHECK (id = (SELECT bb.current_tenant()));

ALTER TABLE bb.assets DROP CONSTRAINT assets_lifecycle_check;
ALTER TABLE bb.assets DROP CONSTRAINT assets_check; -- old NOT (legal_hold AND purged), superseded below
ALTER TABLE bb.assets
  ADD COLUMN retain_until timestamptz, -- records-retention floor: no tombstone/purge before it
  ADD COLUMN tombstoned_at timestamptz,
  ADD COLUMN purge_after timestamptz,
  ADD COLUMN purged_at timestamptz,
  ADD CONSTRAINT assets_lifecycle_check CHECK (lifecycle IN ('active', 'archived', 'tombstoned', 'purging', 'purged')),
  ADD CONSTRAINT assets_tombstone_dates CHECK (
    (lifecycle IN ('tombstoned', 'purging', 'purged')) = (tombstoned_at IS NOT NULL AND purge_after IS NOT NULL)),
  ADD CONSTRAINT assets_purged_at CHECK ((lifecycle = 'purged') = (purged_at IS NOT NULL)),
  -- Once destruction has started, a hold can no longer be placed (it could not
  -- be honoured): the legal team gets an error instead of a false sense of safety.
  ADD CONSTRAINT assets_no_hold_while_purging CHECK (NOT (legal_hold AND lifecycle IN ('purging', 'purged')));

ALTER TABLE bb.asset_versions ADD COLUMN object_deleted_at timestamptz;

-- Transition table, enforced for every role (incl. owner and the reconciler).
CREATE FUNCTION bb.guard_lifecycle() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.lifecycle IS DISTINCT FROM OLD.lifecycle AND (OLD.lifecycle, NEW.lifecycle) NOT IN (
       ('active', 'archived'), ('archived', 'active'), ('active', 'tombstoned'), ('archived', 'tombstoned'),
       ('tombstoned', 'active'), ('tombstoned', 'purging'), ('purging', 'purged')) THEN
    RAISE EXCEPTION 'illegal lifecycle transition % -> %', OLD.lifecycle, NEW.lifecycle USING ERRCODE = '55000';
  END IF;
  IF NEW.retain_until IS DISTINCT FROM OLD.retain_until
     AND (NEW.retain_until IS NULL OR (OLD.retain_until IS NOT NULL AND NEW.retain_until < OLD.retain_until))
     AND current_user <> (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
    RAISE EXCEPTION 'retention can only be extended' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER lifecycle_guard BEFORE UPDATE ON bb.assets FOR EACH ROW EXECUTE FUNCTION bb.guard_lifecycle();

CREATE FUNCTION bb.tombstone_asset(p_id uuid) RETURNS boolean
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE a record; v pg_catalog.int4;
BEGIN
  SELECT s.lifecycle, s.retain_until INTO a FROM bb.assets s WHERE s.id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'asset not found' USING ERRCODE = 'BB404';
  END IF;
  IF a.lifecycle IN ('tombstoned', 'purging', 'purged') THEN
    RETURN false; -- idempotent
  END IF;
  IF a.retain_until > pg_catalog.now() THEN
    RAISE EXCEPTION 'asset is under retention until %', a.retain_until USING ERRCODE = 'BB425';
  END IF;
  UPDATE bb.assets s SET lifecycle = 'tombstoned', tombstoned_at = pg_catalog.now(),
         purge_after = pg_catalog.now() + (SELECT t.tombstone_retention FROM bb.tenants t WHERE t.id = s.tenant_id),
         version = s.version + 1
   WHERE s.id = p_id RETURNING s.version INTO v;
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'asset.tombstoned', pg_catalog.jsonb_build_object('asset_id', p_id, 'version', v),
          p_id::pg_catalog.text || ':' || v);
  RETURN true;
END $$;

CREATE FUNCTION bb.restore_asset(p_id uuid) RETURNS boolean
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE l pg_catalog.text; v pg_catalog.int4;
BEGIN
  SELECT s.lifecycle INTO l FROM bb.assets s WHERE s.id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'asset not found' USING ERRCODE = 'BB404';
  END IF;
  IF l IN ('active', 'archived') THEN
    RETURN false;
  END IF;
  IF l <> 'tombstoned' THEN
    RAISE EXCEPTION 'asset is % and can no longer be restored', l USING ERRCODE = 'BB409';
  END IF;
  UPDATE bb.assets s SET lifecycle = 'active', tombstoned_at = NULL, purge_after = NULL, version = s.version + 1
   WHERE s.id = p_id RETURNING s.version INTO v;
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'asset.restored', pg_catalog.jsonb_build_object('asset_id', p_id, 'version', v),
          p_id::pg_catalog.text || ':' || v);
  RETURN true;
END $$;

-- Starts irreversible destruction. Returns 'noop' (already purging/purged),
-- 'purging' (object deletions requested) or 'purged' (no versions to delete).
CREATE FUNCTION bb.begin_purge(p_id uuid) RETURNS text
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE a record; n pg_catalog.int4;
BEGIN
  SELECT s.lifecycle, s.legal_hold, s.purge_after, s.retain_until INTO a FROM bb.assets s WHERE s.id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'asset not found' USING ERRCODE = 'BB404';
  END IF;
  IF a.lifecycle IN ('purging', 'purged') THEN
    RETURN 'noop';
  END IF;
  IF a.lifecycle <> 'tombstoned' THEN
    RAISE EXCEPTION 'only tombstoned assets can be purged (asset is %)', a.lifecycle USING ERRCODE = 'BB422';
  END IF;
  IF a.legal_hold THEN
    RAISE EXCEPTION 'asset is under legal hold' USING ERRCODE = 'BB423';
  END IF;
  IF a.purge_after > pg_catalog.now() OR a.retain_until > pg_catalog.now() THEN
    RAISE EXCEPTION 'purge not due before %', pg_catalog.greatest(a.purge_after, a.retain_until) USING ERRCODE = 'BB425';
  END IF;
  UPDATE bb.assets SET lifecycle = 'purging', version = version + 1 WHERE id = p_id;
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  SELECT x.tenant_id, 'object.delete_requested',
         pg_catalog.jsonb_build_object('asset_id', p_id, 'version_id', x.id), x.id::pg_catalog.text
    FROM bb.asset_versions x WHERE x.asset_id = p_id AND x.object_deleted_at IS NULL
  ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING;
  GET DIAGNOSTICS n = ROW_COUNT;
  IF NOT EXISTS (SELECT 1 FROM bb.asset_versions x WHERE x.asset_id = p_id AND x.object_deleted_at IS NULL) THEN
    PERFORM bb.finish_purge(p_id);
    RETURN 'purged';
  END IF;
  RETURN 'purging';
END $$;

-- Internal: purging → purged. Not granted to anyone.
CREATE FUNCTION bb.finish_purge(p_id uuid) RETURNS void
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE bb.assets SET lifecycle = 'purged', purged_at = pg_catalog.now(), version = version + 1 WHERE id = p_id;
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'asset.purged', pg_catalog.jsonb_build_object('asset_id', p_id), p_id::pg_catalog.text);
END $$;
REVOKE ALL ON FUNCTION bb.finish_purge(uuid) FROM PUBLIC;

-- The storage worker asks the DATABASE which object to delete (never trusts an
-- event payload): returns the object key only while the asset is purging and
-- the object is not yet recorded as deleted, else NULL.
CREATE FUNCTION bb.purge_target(p_version uuid) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT x.object_key FROM bb.asset_versions x JOIN bb.assets s ON s.tenant_id = x.tenant_id AND s.id = x.asset_id
   WHERE x.id = p_version AND x.object_deleted_at IS NULL AND s.lifecycle = 'purging'
$$;

-- Records that the object (all its storage versions) is gone. Returns 'noop',
-- 'pending' (other objects remain) or 'purged' (this was the last one).
CREATE FUNCTION bb.confirm_object_deleted(p_version uuid) RETURNS text
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE aid pg_catalog.uuid; l pg_catalog.text;
BEGIN
  SELECT x.asset_id INTO aid FROM bb.asset_versions x WHERE x.id = p_version;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE = 'BB404';
  END IF;
  SELECT s.lifecycle INTO l FROM bb.assets s WHERE s.id = aid FOR UPDATE;
  IF l NOT IN ('purging', 'purged') THEN
    RAISE EXCEPTION 'asset is % — its objects must not be deleted', l USING ERRCODE = 'BB422';
  END IF;
  UPDATE bb.asset_versions SET object_deleted_at = pg_catalog.now() WHERE id = p_version AND object_deleted_at IS NULL;
  IF NOT FOUND OR l = 'purged' THEN
    RETURN 'noop';
  END IF;
  IF EXISTS (SELECT 1 FROM bb.asset_versions x WHERE x.asset_id = aid AND x.object_deleted_at IS NULL) THEN
    RETURN 'pending';
  END IF;
  PERFORM bb.finish_purge(aid);
  RETURN 'purged';
END $$;

-- Tenant offboarding (owner only): revoke everything, tombstone everything
-- (due immediately; retention and legal holds still block purge), keep the
-- tenant row, grants, outbox/audit rows forever. Idempotent.
CREATE FUNCTION bb.offboard_tenant() RETURNS void
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE bb.tenants SET state = 'offboarding' WHERE id = bb.current_tenant() AND state = 'active';
  UPDATE bb.grants SET revoked_at = pg_catalog.now() WHERE revoked_at IS NULL;
  UPDATE bb.memberships SET status = 'removed', version = version + 1 WHERE status <> 'removed';
  UPDATE bb.devices SET state = 'revoked', version = version + 1 WHERE state <> 'revoked';
  UPDATE bb.assets SET lifecycle = 'tombstoned', tombstoned_at = pg_catalog.now(), purge_after = pg_catalog.now(),
         version = version + 1
   WHERE lifecycle IN ('active', 'archived');
END $$;

CREATE FUNCTION bb.finish_offboarding() RETURNS boolean
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM bb.assets WHERE lifecycle <> 'purged') THEN
    RETURN false;
  END IF;
  UPDATE bb.tenants SET state = 'deleted' WHERE id = bb.current_tenant() AND state = 'offboarding';
  RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION bb.offboard_tenant(), bb.finish_offboarding() FROM PUBLIC;

-- Authorization state (global, not tenant data; no privileges for bb_app).
-- Written only by the reconciler (owner). Decisions fail closed unless the
-- database was reconciled against the revocation ledger recently AND is the
-- same database that was reconciled (fingerprint: cluster id, timeline, db oid
-- — changes on logical restore, PITR promotion, or restore into a new DB).
CREATE TABLE bb.authz_state (
  id               smallint PRIMARY KEY CHECK (id = 1),
  ledger_id        uuid,
  reconciled_seq   bigint NOT NULL DEFAULT 0 CHECK (reconciled_seq >= 0),
  reconciled_hash  bytea,
  reconciled_at    timestamptz,
  fingerprint      text,
  max_staleness    interval NOT NULL DEFAULT '60 seconds'
    CHECK (max_staleness BETWEEN interval '1 second' AND interval '1 hour')
);
INSERT INTO bb.authz_state(id) VALUES (1);

CREATE FUNCTION bb.db_fingerprint() RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT s.system_identifier::pg_catalog.text || ':' || c.timeline_id::pg_catalog.text || ':' || d.oid::pg_catalog.text
    FROM pg_catalog.pg_control_system() s, pg_catalog.pg_control_checkpoint() c, pg_catalog.pg_database d
   WHERE d.datname = pg_catalog.current_database()
$$;

CREATE FUNCTION bb.authz_ready() RETURNS boolean
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT a.reconciled_at IS NOT NULL
     AND a.reconciled_at > pg_catalog.now() - a.max_staleness
     AND a.reconciled_at <= pg_catalog.now() + interval '5 seconds' -- clock set back: not trusted
     AND a.fingerprint = bb.db_fingerprint()
    FROM bb.authz_state a WHERE a.id = 1
$$;

-- Minimal decision used by the KAS path until POLICY-02 extends it (devices,
-- rooms, policy documents). Raises BB503 instead of answering when the
-- authorization state is not established.
CREATE FUNCTION bb.access_allowed(p_asset uuid, p_membership uuid, p_action text) RETURNS boolean
  LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NOT coalesce(bb.authz_ready(), false) THEN
    RAISE EXCEPTION 'authorization state not reconciled with the revocation ledger' USING ERRCODE = 'BB503';
  END IF;
  RETURN EXISTS (
    SELECT 1 FROM bb.tenants t
      JOIN bb.assets a ON a.tenant_id = t.id AND a.id = p_asset AND a.lifecycle = 'active'
      JOIN bb.memberships m ON m.tenant_id = t.id AND m.id = p_membership AND m.status = 'active'
      JOIN bb.grants g ON g.tenant_id = t.id AND g.asset_id = a.id AND g.membership_id = m.id
     WHERE t.id = bb.current_tenant() AND t.state = 'active'
       AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > pg_catalog.now())
       AND p_action = ANY (g.actions));
END $$;

REVOKE ALL ON FUNCTION bb.tombstone_asset(uuid), bb.restore_asset(uuid), bb.begin_purge(uuid),
  bb.purge_target(uuid), bb.confirm_object_deleted(uuid), bb.db_fingerprint(), bb.authz_ready(),
  bb.access_allowed(uuid, uuid, text) FROM PUBLIC;

CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.authz_state FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();
