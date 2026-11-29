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

-- Ledger receipts. Every tracked change (lifecycle, hold, retention, grant
-- revocation/expiry, membership status, device state, offboarding) is applied
-- ONLY by bb.apply_entry, with a receipt (seq, time, HMAC) from the revocation
-- ledger. bb_app has no UPDATE privilege on any tracked column, so no tracked
-- change can bypass the ledger. The same function replays the ledger after a
-- restore (mode 'replay'), with the same validation, in seq order per target.
CREATE TABLE bb.ledger_key (
  id   smallint PRIMARY KEY CHECK (id = 1),
  key  bytea NOT NULL CHECK (length(key) >= 32)
);
CREATE TABLE bb.ledger_applied (
  target_id  uuid PRIMARY KEY,
  tenant_id  uuid NOT NULL,
  seq        bigint NOT NULL CHECK (seq >= 0)
);
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.ledger_key FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.ledger_applied FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();

-- No version may be added to an asset that is not active (it would escape purge).
CREATE FUNCTION bb.guard_version_insert() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE l pg_catalog.text;
BEGIN
  SELECT s.lifecycle INTO l FROM bb.assets s WHERE s.tenant_id = NEW.tenant_id AND s.id = NEW.asset_id FOR SHARE;
  IF FOUND AND l <> 'active' THEN
    RAISE EXCEPTION 'asset is %: no new versions', l USING ERRCODE = '55000';
  END IF;
  RETURN NEW; -- not found: the FK reports it
END $$;
CREATE TRIGGER version_insert_guard BEFORE INSERT ON bb.asset_versions
  FOR EACH ROW EXECUTE FUNCTION bb.guard_version_insert();

-- Storage key is tenant-namespaced: object_key is unique per tenant only, so a
-- tenant must never be able to name another tenant's object.
CREATE FUNCTION bb.purge_target(p_version uuid) RETURNS text
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT x.tenant_id::pg_catalog.text || '/' || x.object_key
    FROM bb.asset_versions x JOIN bb.assets s ON s.tenant_id = x.tenant_id AND s.id = x.asset_id
   WHERE x.id = p_version AND x.object_deleted_at IS NULL AND s.lifecycle = 'purging'
$$;

CREATE FUNCTION bb.finish_purge(p_id uuid, p_at timestamptz) RETURNS void
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE bb.assets SET lifecycle = 'purged', purged_at = p_at, version = version + 1 WHERE id = p_id AND lifecycle = 'purging';
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'asset.purged', pg_catalog.jsonb_build_object('asset_id', p_id), p_id::pg_catalog.text)
  ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING;
END $$;

CREATE FUNCTION bb.offboard_tenant(p_at timestamptz) RETURNS void
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  UPDATE bb.tenants SET state = 'offboarding' WHERE id = bb.current_tenant() AND state = 'active';
  UPDATE bb.grants SET revoked_at = p_at WHERE revoked_at IS NULL;
  UPDATE bb.memberships SET status = 'removed', version = version + 1 WHERE status <> 'removed';
  UPDATE bb.devices SET state = 'revoked', version = version + 1 WHERE state <> 'revoked';
  UPDATE bb.assets SET lifecycle = 'tombstoned', tombstoned_at = p_at, purge_after = p_at, version = version + 1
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
REVOKE ALL ON FUNCTION bb.finish_purge(uuid, timestamptz), bb.offboard_tenant(timestamptz), bb.finish_offboarding() FROM PUBLIC;

-- Locks the row a kind targets, so every path locks target first, then ledger_applied.
CREATE FUNCTION bb.lock_target(p_kind text, p_target uuid) RETURNS void
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  CASE pg_catalog.split_part(p_kind, '.', 1)
    WHEN 'asset' THEN PERFORM 1 FROM bb.assets WHERE id = p_target FOR UPDATE;
    WHEN 'version' THEN PERFORM 1 FROM bb.assets s JOIN bb.asset_versions x ON x.tenant_id = s.tenant_id AND x.asset_id = s.id
                         WHERE x.id = p_target FOR UPDATE OF s;
    WHEN 'grant' THEN PERFORM 1 FROM bb.grants WHERE id = p_target FOR UPDATE;
    WHEN 'membership' THEN PERFORM 1 FROM bb.memberships WHERE id = p_target FOR UPDATE;
    WHEN 'device' THEN PERFORM 1 FROM bb.devices WHERE id = p_target FOR UPDATE;
    WHEN 'tenant' THEN PERFORM 1 FROM bb.tenants WHERE id = p_target FOR UPDATE;
    ELSE RAISE EXCEPTION 'unknown ledger kind %', p_kind USING ERRCODE = '22023';
  END CASE;
END $$;

-- The state machine. p_dry: validate (target already locked) without writing.
-- p_priv: the session is the schema owner (privileged path / reconciler).
-- Returns 'change' or 'noop'; raises on an invalid transition.
CREATE FUNCTION bb.apply_kind(p_kind text, p_target uuid, p_detail text, p_at timestamptz,
                              p_dry boolean, p_priv boolean, p_seq bigint) RETURNS text
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  a record;
  aid pg_catalog.uuid;
  tstate pg_catalog.text;
  v pg_catalog.timestamptz;
  cur pg_catalog.text;
BEGIN
  SELECT t.state INTO tstate FROM bb.tenants t WHERE t.id = bb.current_tenant();
  IF p_kind LIKE 'asset.%' OR p_kind = 'version.object_deleted' THEN
    IF p_kind = 'version.object_deleted' THEN
      SELECT x.asset_id INTO aid FROM bb.asset_versions x WHERE x.id = p_target;
    ELSE
      aid := p_target;
    END IF;
    SELECT s.lifecycle, s.legal_hold, s.retain_until, s.purge_after INTO a FROM bb.assets s WHERE s.id = aid;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'asset not found' USING ERRCODE = 'BB404';
    END IF;
  END IF;

  CASE p_kind
  WHEN 'asset.tombstone' THEN
    IF a.lifecycle IN ('tombstoned', 'purging', 'purged') THEN RETURN 'noop'; END IF;
    IF a.retain_until > p_at THEN
      RAISE EXCEPTION 'asset is under retention until %', a.retain_until USING ERRCODE = 'BB425';
    END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.assets s SET lifecycle = 'tombstoned', tombstoned_at = p_at,
           purge_after = p_at + (SELECT t.tombstone_retention FROM bb.tenants t WHERE t.id = s.tenant_id), version = s.version + 1
     WHERE s.id = aid;
    INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
    VALUES (bb.current_tenant(), 'asset.tombstoned', pg_catalog.jsonb_build_object('asset_id', aid), 'ledger:' || aid::pg_catalog.text || ':' || p_seq)
    ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING;
  WHEN 'asset.restore' THEN
    IF a.lifecycle IN ('active', 'archived') THEN RETURN 'noop'; END IF;
    IF a.lifecycle <> 'tombstoned' THEN
      RAISE EXCEPTION 'asset is % and can no longer be restored', a.lifecycle USING ERRCODE = 'BB409';
    END IF;
    IF tstate <> 'active' THEN
      RAISE EXCEPTION 'tenant is %: nothing can be restored', tstate USING ERRCODE = 'BB422';
    END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.assets SET lifecycle = 'active', tombstoned_at = NULL, purge_after = NULL, version = version + 1 WHERE id = aid;
    INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
    VALUES (bb.current_tenant(), 'asset.restored', pg_catalog.jsonb_build_object('asset_id', aid), 'ledger:' || aid::pg_catalog.text || ':' || p_seq)
    ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING;
  WHEN 'asset.purge' THEN
    IF a.lifecycle IN ('purging', 'purged') THEN RETURN 'noop'; END IF;
    IF a.lifecycle <> 'tombstoned' THEN
      RAISE EXCEPTION 'only tombstoned assets can be purged (asset is %)', a.lifecycle USING ERRCODE = 'BB422';
    END IF;
    IF a.legal_hold THEN
      RAISE EXCEPTION 'asset is under legal hold' USING ERRCODE = 'BB423';
    END IF;
    IF a.purge_after > p_at OR a.retain_until > p_at THEN
      RAISE EXCEPTION 'purge not due before %', greatest(a.purge_after, a.retain_until) USING ERRCODE = 'BB425';
    END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.assets SET lifecycle = 'purging', version = version + 1 WHERE id = aid;
    INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
    SELECT x.tenant_id, 'object.delete_requested', pg_catalog.jsonb_build_object('asset_id', aid, 'version_id', x.id), x.id::pg_catalog.text
      FROM bb.asset_versions x WHERE x.asset_id = aid AND x.object_deleted_at IS NULL
    ON CONFLICT (tenant_id, kind, idem_key) DO NOTHING;
    IF NOT EXISTS (SELECT 1 FROM bb.asset_versions x WHERE x.asset_id = aid AND x.object_deleted_at IS NULL) THEN
      PERFORM bb.finish_purge(aid, p_at);
    END IF;
  WHEN 'version.object_deleted' THEN
    IF a.lifecycle NOT IN ('purging', 'purged') THEN
      RAISE EXCEPTION 'asset is % — its objects must not be deleted', a.lifecycle USING ERRCODE = 'BB422';
    END IF;
    IF EXISTS (SELECT 1 FROM bb.asset_versions x WHERE x.id = p_target AND x.object_deleted_at IS NOT NULL) THEN
      RETURN 'noop';
    END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.asset_versions SET object_deleted_at = p_at WHERE id = p_target;
    IF a.lifecycle = 'purging' AND NOT EXISTS (SELECT 1 FROM bb.asset_versions x WHERE x.asset_id = aid AND x.object_deleted_at IS NULL) THEN
      PERFORM bb.finish_purge(aid, p_at);
    END IF;
  WHEN 'asset.hold' THEN
    IF p_detail NOT IN ('on', 'off') THEN RAISE EXCEPTION 'hold detail must be on|off' USING ERRCODE = '22023'; END IF;
    IF a.legal_hold = (p_detail = 'on') THEN RETURN 'noop'; END IF;
    IF p_detail = 'on' AND a.lifecycle IN ('purging', 'purged') THEN
      RAISE EXCEPTION 'destruction already started; hold cannot be honoured' USING ERRCODE = 'BB422';
    END IF;
    IF p_detail = 'off' AND NOT p_priv THEN
      RAISE EXCEPTION 'legal hold can only be released by the privileged path' USING ERRCODE = '42501';
    END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.assets SET legal_hold = (p_detail = 'on'), version = version + 1 WHERE id = aid;
  WHEN 'asset.retention' THEN
    IF p_detail !~ '^[0-9]{1,19}$' THEN RAISE EXCEPTION 'retention detail must be unix microseconds' USING ERRCODE = '22023'; END IF;
    v := pg_catalog.to_timestamp(p_detail::pg_catalog.int8 / 1000000.0);
    IF a.retain_until IS NOT DISTINCT FROM v THEN RETURN 'noop'; END IF;
    IF a.retain_until > v AND NOT p_priv THEN
      RAISE EXCEPTION 'retention can only be extended' USING ERRCODE = '42501';
    END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.assets SET retain_until = v, version = version + 1 WHERE id = aid;
  WHEN 'grant.revoke' THEN
    IF NOT EXISTS (SELECT 1 FROM bb.grants g WHERE g.id = p_target) THEN RAISE EXCEPTION 'grant not found' USING ERRCODE = 'BB404'; END IF;
    IF EXISTS (SELECT 1 FROM bb.grants g WHERE g.id = p_target AND g.revoked_at IS NOT NULL) THEN RETURN 'noop'; END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.grants SET revoked_at = p_at WHERE id = p_target;
  WHEN 'grant.expiry' THEN
    IF p_detail !~ '^[0-9]{1,19}$' THEN RAISE EXCEPTION 'expiry detail must be unix microseconds' USING ERRCODE = '22023'; END IF;
    v := pg_catalog.to_timestamp(p_detail::pg_catalog.int8 / 1000000.0);
    SELECT g.expires_at::pg_catalog.text INTO cur FROM bb.grants g WHERE g.id = p_target;
    IF NOT FOUND THEN RAISE EXCEPTION 'grant not found' USING ERRCODE = 'BB404'; END IF;
    IF (SELECT g.expires_at FROM bb.grants g WHERE g.id = p_target) IS NOT DISTINCT FROM v THEN RETURN 'noop'; END IF;
    IF p_dry THEN
      -- the revocation trigger refuses extension for every role; report it now
      IF (SELECT g.expires_at FROM bb.grants g WHERE g.id = p_target) < v THEN
        RAISE EXCEPTION 'grants can only be shortened' USING ERRCODE = '42501';
      END IF;
      RETURN 'change';
    END IF;
    UPDATE bb.grants SET expires_at = v WHERE id = p_target;
  WHEN 'membership.status' THEN
    IF p_detail IS NULL OR p_detail NOT IN ('active', 'suspended', 'removed') THEN
      RAISE EXCEPTION 'invalid membership status' USING ERRCODE = '22023';
    END IF;
    SELECT m.status INTO cur FROM bb.memberships m WHERE m.id = p_target;
    IF NOT FOUND THEN RAISE EXCEPTION 'membership not found' USING ERRCODE = 'BB404'; END IF;
    IF cur = p_detail THEN RETURN 'noop'; END IF;
    IF cur = 'removed' THEN RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501'; END IF;
    IF p_detail <> 'removed' AND tstate <> 'active' THEN RAISE EXCEPTION 'tenant is %', tstate USING ERRCODE = 'BB422'; END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.memberships SET status = p_detail, version = version + 1 WHERE id = p_target;
  WHEN 'device.state' THEN
    IF p_detail IS NULL OR p_detail NOT IN ('pending', 'approved', 'suspended', 'revoked') THEN
      RAISE EXCEPTION 'invalid device state' USING ERRCODE = '22023';
    END IF;
    SELECT d.state INTO cur FROM bb.devices d WHERE d.id = p_target;
    IF NOT FOUND THEN RAISE EXCEPTION 'device not found' USING ERRCODE = 'BB404'; END IF;
    IF cur = p_detail THEN RETURN 'noop'; END IF;
    IF cur = 'revoked' THEN RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501'; END IF;
    IF p_detail <> 'revoked' AND tstate <> 'active' THEN RAISE EXCEPTION 'tenant is %', tstate USING ERRCODE = 'BB422'; END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.devices SET state = p_detail, version = version + 1 WHERE id = p_target;
  WHEN 'tenant.offboard' THEN
    IF p_target <> bb.current_tenant() THEN RAISE EXCEPTION 'tenant mismatch' USING ERRCODE = '42501'; END IF;
    IF NOT p_priv THEN RAISE EXCEPTION 'offboarding is privileged' USING ERRCODE = '42501'; END IF;
    IF tstate <> 'active' THEN RETURN 'noop'; END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    PERFORM bb.offboard_tenant(p_at);
    -- Everything offboarding touched is now at this seq: older entries for
    -- those targets (e.g. a restore that never committed) must not undo it.
    INSERT INTO bb.ledger_applied(target_id, tenant_id, seq)
    SELECT id, tenant_id, p_seq FROM bb.assets UNION ALL SELECT id, tenant_id, p_seq FROM bb.grants
    UNION ALL SELECT id, tenant_id, p_seq FROM bb.memberships UNION ALL SELECT id, tenant_id, p_seq FROM bb.devices
    ON CONFLICT (target_id) DO UPDATE SET seq = greatest(bb.ledger_applied.seq, EXCLUDED.seq);
  ELSE
    RAISE EXCEPTION 'unknown ledger kind %', p_kind USING ERRCODE = '22023';
  END CASE;
  RETURN 'change';
END $$;
REVOKE ALL ON FUNCTION bb.lock_target(text, uuid),
  bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) FROM PUBLIC;

-- The only entry point. p_mode:
--   'check'  : lock the target and validate (no receipt, no write) — call BEFORE appending
--   'live'   : verify the receipt and apply; invalid → error
--   'replay' : verify the receipt and apply; invalid → 'conflict: …' (reconciler)
-- Per target, entries apply in seq order; an entry at or below the target's
-- applied seq is 'skipped' (idempotent, and old receipts cannot be replayed).
CREATE FUNCTION bb.apply_entry(p_seq bigint, p_kind text, p_target uuid, p_detail text,
                               p_at timestamptz, p_mac bytea, p_mode text) RETURNS text
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  tenant pg_catalog.uuid := bb.current_tenant();
  priv pg_catalog.bool := session_user = (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = 'bb.assets'::pg_catalog.regclass);
  t pg_catalog.timestamptz := coalesce(p_at, pg_catalog.now());
  k pg_catalog.bytea;
  txt pg_catalog.text;
  last pg_catalog.int8;
  res pg_catalog.text;
BEGIN
  IF tenant IS NULL THEN
    RAISE EXCEPTION 'no tenant scope' USING ERRCODE = '42501';
  END IF;
  IF p_mode NOT IN ('check', 'live', 'replay') THEN
    RAISE EXCEPTION 'bad mode' USING ERRCODE = '22023';
  END IF;
  PERFORM bb.lock_target(p_kind, p_target);
  IF p_mode = 'check' THEN
    RETURN bb.apply_kind(p_kind, p_target, p_detail, t, true, priv, 0);
  END IF;
  SELECT lk.key INTO k FROM bb.ledger_key lk WHERE lk.id = 1;
  IF k IS NULL THEN
    RAISE EXCEPTION 'ledger key not provisioned' USING ERRCODE = '55000';
  END IF;
  txt := p_seq::pg_catalog.text || '|' || tenant::pg_catalog.text || '|' || p_kind || '|' || p_target::pg_catalog.text
         || '|' || coalesce(p_detail, '') || '|' || (EXTRACT(epoch FROM t) * 1000000)::pg_catalog.int8::pg_catalog.text;
  IF p_mac IS NULL OR public.hmac(pg_catalog.convert_to(txt, 'UTF8'), k, 'sha256') IS DISTINCT FROM p_mac THEN
    RAISE EXCEPTION 'invalid ledger receipt' USING ERRCODE = '42501';
  END IF;
  INSERT INTO bb.ledger_applied(target_id, tenant_id, seq) VALUES (p_target, tenant, 0) ON CONFLICT (target_id) DO NOTHING;
  SELECT la.seq INTO last FROM bb.ledger_applied la WHERE la.target_id = p_target AND la.tenant_id = tenant FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'target belongs to another tenant' USING ERRCODE = '42501';
  END IF;
  IF p_seq <= last THEN
    RETURN 'skipped';
  END IF;
  BEGIN
    -- live: validate at the later of ledger time and DB time (a check that passed at
    -- now() must not fail because the ledger clock is behind); replay: ledger time.
    res := bb.apply_kind(p_kind, p_target, p_detail,
                         CASE WHEN p_mode = 'live' THEN greatest(t, pg_catalog.now()) ELSE t END, false, priv, p_seq);
  EXCEPTION WHEN OTHERS THEN
    IF p_mode <> 'replay' THEN
      RAISE;
    END IF;
    res := 'conflict: ' || SQLERRM;
  END;
  UPDATE bb.ledger_applied SET seq = greatest(seq, p_seq) WHERE target_id = p_target;
  RETURN res;
END $$;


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

REVOKE ALL ON FUNCTION bb.apply_entry(bigint, text, uuid, text, timestamptz, bytea, text), bb.purge_target(uuid),
  bb.db_fingerprint(), bb.authz_ready(), bb.access_allowed(uuid, uuid, text) FROM PUBLIC;

CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.authz_state FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();
