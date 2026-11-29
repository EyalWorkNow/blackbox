-- DATA-03 transaction boundaries.
--
-- 1. Versioned rows advance by exactly +1 on every UPDATE. Combined with the
--    compare-and-swap in Go (UPDATE ... WHERE version = $expected, SET
--    version = $expected + 1) a stale writer either matches zero rows or is
--    rejected here with 40001, so a concurrent change is never silently lost.
--    A writer that skips the CAS (SET version = version + 1) is NOT stopped by
--    the database; db.UpdatePolicy is the only sanctioned path (residual risk,
--    docs/work/evidence/DATA-03.md).
-- 2. A published asset version is immutable except for scan_state (a late
--    scan may still quarantine it). Publication happens once.

CREATE FUNCTION bb.guard_version() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public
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

CREATE FUNCTION bb.guard_published_version() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public
AS $$
BEGIN
  IF OLD.published_at IS NOT NULL
     AND (NEW.tenant_id, NEW.id, NEW.asset_id, NEW.seq, NEW.object_key, NEW.sha256, NEW.size_bytes, NEW.published_at)
         IS DISTINCT FROM
         (OLD.tenant_id, OLD.id, OLD.asset_id, OLD.seq, OLD.object_key, OLD.sha256, OLD.size_bytes, OLD.published_at) THEN
    RAISE EXCEPTION 'published asset version is immutable' USING ERRCODE = '55000';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER published_guard BEFORE UPDATE ON bb.asset_versions
  FOR EACH ROW EXECUTE FUNCTION bb.guard_published_version();
