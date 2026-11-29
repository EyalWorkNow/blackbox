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

-- 4. Publication: once, only clean or explicitly opaque content, bumps the
--    asset version and emits version.published.
--    ponytail: no seq ordering yet (seq 3 may publish before seq 1) — STORAGE-03.
CREATE FUNCTION bb.publish_version(p_id uuid) RETURNS void
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE r record;
BEGIN
  SELECT asset_id, seq, scan_state, published_at INTO r
    FROM bb.asset_versions WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'version not found' USING ERRCODE = 'BB404';
  END IF;
  IF r.published_at IS NOT NULL THEN
    RAISE EXCEPTION 'version already published' USING ERRCODE = 'BB409';
  END IF;
  IF r.scan_state NOT IN ('clean', 'opaque_unscanned') THEN
    RAISE EXCEPTION 'version is % and cannot be published', r.scan_state USING ERRCODE = 'BB422';
  END IF;
  UPDATE bb.asset_versions SET published_at = now() WHERE id = p_id;
  UPDATE bb.assets SET version = version + 1 WHERE id = r.asset_id;
  INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
  VALUES (bb.current_tenant(), 'version.published',
          jsonb_build_object('asset_id', r.asset_id, 'version_id', p_id, 'seq', r.seq), p_id::text);
END $$;

REVOKE ALL ON FUNCTION bb.update_policy(uuid, integer, jsonb), bb.publish_version(uuid) FROM PUBLIC;
