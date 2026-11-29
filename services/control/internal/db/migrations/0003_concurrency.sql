-- DATA-03 transaction boundaries.
--
-- Policy edits and version publication are enforced by privileges, not by
-- convention: bb_app has no UPDATE on bb.policies and may only UPDATE
-- asset_versions.scan_state (see db.appPrivileges). The only write paths are
-- the SECURITY DEFINER functions below. Each does its compare-and-swap, state
-- change and outbox event in the caller's transaction, so they commit or roll
-- back together.
--
-- Custom SQLSTATEs (mapped in tx.go): BB409 stale/already done, BB404 no such
-- row in this tenant (a foreign row looks the same), BB422 not publishable.

-- 1. Versioned rows advance by exactly +1 on every UPDATE, for every role.
--    On memberships/devices/assets bb_app keeps UPDATE, so there a writer
--    doing SET version = version + 1 without a CAS is not stopped (residual,
--    closed by IAM/DEVICE write paths; docs/work/evidence/DATA-03.md).
CREATE FUNCTION bb.guard_version() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.version IS DISTINCT FROM OLD.version + 1 THEN
    RAISE EXCEPTION 'version must advance by exactly 1 (stale or blind write)' USING ERRCODE = '40001';
  END IF;
  RETURN NEW;
END $$;

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['memberships','devices','assets','policies'] LOOP
    EXECUTE format('CREATE TRIGGER version_guard BEFORE UPDATE ON bb.%I FOR EACH ROW EXECUTE FUNCTION bb.guard_version()', t);
  END LOOP;
END $$;

-- 2. Asset versions: published content is immutable (only scan_state may still
--    change, so a late scan can quarantine it), and quarantine is terminal for
--    everyone but the table owner (privileged release path).
CREATE FUNCTION bb.guard_asset_version() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.published_at IS NOT NULL
     AND (NEW.tenant_id, NEW.id, NEW.asset_id, NEW.seq, NEW.object_key, NEW.sha256, NEW.size_bytes, NEW.published_at)
         IS DISTINCT FROM
         (OLD.tenant_id, OLD.id, OLD.asset_id, OLD.seq, OLD.object_key, OLD.sha256, OLD.size_bytes, OLD.published_at) THEN
    RAISE EXCEPTION 'published asset version is immutable' USING ERRCODE = '55000';
  END IF;
  IF OLD.scan_state = 'quarantined' AND NEW.scan_state <> 'quarantined'
     AND current_user <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = TG_RELID) THEN
    RAISE EXCEPTION 'quarantine can only be released by the privileged path' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER asset_version_guard BEFORE UPDATE ON bb.asset_versions
  FOR EACH ROW EXECUTE FUNCTION bb.guard_asset_version();

-- 3. Policy edit: CAS + policy.updated event.
CREATE FUNCTION bb.update_policy(p_id uuid, p_expected integer, p_document jsonb) RETURNS integer
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE v integer;
BEGIN
  UPDATE bb.policies SET document = p_document, version = p_expected + 1
   WHERE id = p_id AND version = p_expected
   RETURNING version INTO v;
  IF v IS NULL THEN
    IF EXISTS (SELECT 1 FROM bb.policies WHERE id = p_id) THEN
      RAISE EXCEPTION 'policy changed since it was read' USING ERRCODE = 'BB409';
    END IF;
    RAISE EXCEPTION 'policy not found' USING ERRCODE = 'BB404';
  END IF;
  -- Plain INSERT: (id, version) is unique, a collision is a bug and must fail.
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'policy.updated',
          jsonb_build_object('policy_id', p_id, 'version', v), p_id::text || ':' || v);
  RETURN v;
END $$;

-- 4. Publication: once, only clean content (or opaque content in a workspace
--    explicitly in opaque mode), only while the asset is active. Locks the asset
--    row FIRST, then the version: the same order as every lifecycle change
--    (DATA-04), so publication and tombstone/purge serialize without deadlock.
--    ponytail: no seq ordering yet (seq 3 may publish before seq 1) — STORAGE-03.
CREATE FUNCTION bb.publish_version(p_id uuid) RETURNS void
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  a record;
  r record;
BEGIN
  SELECT x.asset_id INTO r FROM bb.asset_versions x WHERE x.id = p_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE = 'BB404';
  END IF;
  SELECT s.lifecycle, w.ingestion_mode INTO a
    FROM bb.assets s JOIN bb.workspaces w ON w.tenant_id = s.tenant_id AND w.id = s.workspace_id
   WHERE s.id = r.asset_id FOR UPDATE OF s;
  SELECT x.asset_id, x.seq, x.scan_state, x.published_at INTO r
    FROM bb.asset_versions x WHERE x.id = p_id FOR UPDATE;
  IF r.published_at IS NOT NULL THEN
    RAISE EXCEPTION 'version already published' USING ERRCODE = 'BB409';
  END IF;
  IF a.lifecycle <> 'active' THEN
    RAISE EXCEPTION 'asset is % and cannot be published to', a.lifecycle USING ERRCODE = 'BB422';
  END IF;
  IF NOT (r.scan_state = 'clean' OR (r.scan_state = 'opaque_unscanned' AND a.ingestion_mode = 'opaque')) THEN
    RAISE EXCEPTION 'version is % in a % workspace and cannot be published', r.scan_state, a.ingestion_mode USING ERRCODE = 'BB422';
  END IF;
  UPDATE bb.asset_versions SET published_at = pg_catalog.now() WHERE id = p_id;
  UPDATE bb.assets SET version = version + 1 WHERE id = r.asset_id;
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'version.published',
          pg_catalog.jsonb_build_object('asset_id', r.asset_id, 'version_id', p_id, 'seq', r.seq), p_id::pg_catalog.text);
END $$;

-- 5. Ingestion classification. The runtime cannot declare content clean or
--    opaque on its own: it may insert only 'pending' (to be scanned), or
--    'opaque_unscanned' when the workspace is in opaque mode; it may change
--    scan_state only to 'quarantined'. Verdicts and the workspace mode are set
--    by the table owner (privileged path; scanner role arrives with INGEST-02).
ALTER TABLE bb.workspaces ADD COLUMN ingestion_mode text NOT NULL DEFAULT 'scanned'
  CHECK (ingestion_mode IN ('scanned', 'opaque'));

CREATE FUNCTION bb.guard_scan_state() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE mode pg_catalog.text;
BEGIN
  IF current_user = (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
    RETURN NEW;
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.scan_state = 'opaque_unscanned' THEN
      SELECT w.ingestion_mode INTO mode FROM bb.assets s
        JOIN bb.workspaces w ON w.tenant_id = s.tenant_id AND w.id = s.workspace_id
       WHERE s.tenant_id = NEW.tenant_id AND s.id = NEW.asset_id;
      IF mode IS DISTINCT FROM 'opaque' THEN
        RAISE EXCEPTION 'opaque ingestion is not enabled for this workspace' USING ERRCODE = '42501';
      END IF;
    ELSIF NEW.scan_state <> 'pending' THEN
      RAISE EXCEPTION 'only the scanner may record a scan verdict' USING ERRCODE = '42501';
    END IF;
  ELSIF NEW.scan_state IS DISTINCT FROM OLD.scan_state AND NEW.scan_state <> 'quarantined' THEN
    RAISE EXCEPTION 'only the scanner may record a scan verdict' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER scan_state_guard BEFORE INSERT OR UPDATE ON bb.asset_versions
  FOR EACH ROW EXECUTE FUNCTION bb.guard_scan_state();

-- 6. Revocation is permanent, for every role (including the owner and any
--    restore/reconciliation job): a revoked grant, removed membership or revoked
--    device can never become active again; re-access means a NEW row. Identity
--    columns are immutable so a row cannot be repurposed (membership → other
--    subject, device → other key, grant → wider actions / longer expiry).
CREATE FUNCTION bb.guard_revocation() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_TABLE_NAME = 'grants' THEN
    IF (NEW.tenant_id, NEW.id, NEW.asset_id, NEW.room_id, NEW.membership_id, NEW.actions, NEW.policy_id)
       IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.asset_id, OLD.room_id, OLD.membership_id, OLD.actions, OLD.policy_id)
       OR (NEW.expires_at IS DISTINCT FROM OLD.expires_at
           AND (NEW.expires_at IS NULL OR (OLD.expires_at IS NOT NULL AND NEW.expires_at > OLD.expires_at))) THEN
      RAISE EXCEPTION 'grants are immutable except revocation and shortening expiry' USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
      RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501';
    END IF;
  ELSIF TG_TABLE_NAME = 'memberships' THEN
    IF (NEW.tenant_id, NEW.id, NEW.subject_id) IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.subject_id) THEN
      RAISE EXCEPTION 'membership identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'removed' AND NEW.status <> 'removed' THEN
      RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501';
    END IF;
  ELSIF TG_TABLE_NAME = 'devices' THEN
    IF (NEW.tenant_id, NEW.id, NEW.membership_id, NEW.public_key, NEW.key_assurance)
       IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.membership_id, OLD.public_key, OLD.key_assurance) THEN
      RAISE EXCEPTION 'device identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.state = 'revoked' AND NEW.state <> 'revoked' THEN
      RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END $$;
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['grants','memberships','devices'] LOOP
    EXECUTE format('CREATE TRIGGER revocation_guard BEFORE UPDATE ON bb.%I FOR EACH ROW EXECUTE FUNCTION bb.guard_revocation()', t);
  END LOOP;
END $$;

REVOKE ALL ON FUNCTION bb.update_policy(uuid, integer, jsonb), bb.publish_version(uuid) FROM PUBLIC;
