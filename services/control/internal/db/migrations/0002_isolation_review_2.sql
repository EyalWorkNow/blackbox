-- Tenant-isolation review round 2 (docs/security/tenant-isolation-review-2.md).
-- R2-01/R2-02: every bb function pins search_path = pg_catalog, pg_temp. When pg_temp
--   is not listed it is searched FIRST for relations and types, so the caller's temp
--   objects (e.g. a DOMAIN named "text" whose CHECK calls a temp function) ran inside
--   SECURITY DEFINER as the owner. Types and relations are also schema-qualified.
-- R2-03: scope tokens are bound to one transaction (backend pid + transaction start).
-- R2-05: TRUNCATE (not subject to RLS or row triggers) refused on every bb table.
-- R2-06/R2-09: outbox rows immutable; the app is append-only; cross-tenant relay role.
-- R2-07: legal-hold check locks the parent asset.

-- Defence in depth: no temp objects and no public-schema objects for anyone but the owner.
DO $$ BEGIN
  EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END $$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- Token: tenant.expiry.backend_pid.xact_start_us.hmac. Valid only inside the
-- transaction it was signed for, so a captured token cannot be replayed elsewhere
-- (other session, later transaction, pgbouncer-reused backend).
CREATE OR REPLACE FUNCTION bb.current_tenant() RETURNS uuid
  LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  s pg_catalog.text := pg_catalog.current_setting('bb.scope', true);
  p pg_catalog.text[];
  k pg_catalog.bytea;
BEGIN
  IF s IS NULL OR s !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9]{1,12}\.[1-9][0-9]{0,9}\.[1-9][0-9]{0,19}\.[0-9a-f]{64}$' THEN
    RETURN NULL;
  END IF;
  p := pg_catalog.string_to_array(s, '.');
  IF p[2]::pg_catalog.int8 <= extract(epoch FROM pg_catalog.now())::pg_catalog.int8 THEN
    RETURN NULL; -- expired
  END IF;
  IF p[3] <> pg_catalog.pg_backend_pid()::pg_catalog.text
     OR p[4] <> (extract(epoch FROM pg_catalog.transaction_timestamp()) * 1000000)::pg_catalog.int8::pg_catalog.text THEN
    RETURN NULL; -- signed for another transaction
  END IF;
  SELECT sk.key INTO k FROM bb.scope_key sk WHERE sk.id = 1;
  IF k IS NULL THEN
    RETURN NULL; -- not provisioned: fail closed
  END IF;
  IF public.hmac(pg_catalog.convert_to(p[1] || '.' || p[2] || '.' || p[3] || '.' || p[4], 'UTF8'), k, 'sha256')
     <> pg_catalog.decode(p[5], 'hex') THEN
    RETURN NULL;
  END IF;
  RETURN p[1]::pg_catalog.uuid;
END $$;

ALTER FUNCTION bb.resolve_subject(text, text) SET search_path = pg_catalog, pg_temp;

CREATE OR REPLACE FUNCTION bb.guard_legal_hold() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  held pg_catalog.bool;
BEGIN
  IF TG_TABLE_NAME = 'asset_versions' THEN
    -- FOR SHARE: wait for, and then see, a concurrent hold on the parent.
    SELECT a.legal_hold INTO held FROM bb.assets a
      WHERE a.tenant_id = OLD.tenant_id AND a.id = OLD.asset_id FOR SHARE;
    IF held THEN
      RAISE EXCEPTION 'asset is under legal hold' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
  END IF;
  IF TG_OP = 'DELETE' THEN
    IF OLD.legal_hold THEN
      RAISE EXCEPTION 'asset is under legal hold' USING ERRCODE = '23514';
    END IF;
    RETURN OLD;
  END IF;
  IF OLD.legal_hold AND NOT NEW.legal_hold
     AND current_user <> (SELECT pg_catalog.pg_get_userbyid(c.relowner) FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID) THEN
    RAISE EXCEPTION 'legal hold can only be released by the privileged path' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION bb.deny_truncate() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'TRUNCATE bypasses row security and legal hold; not permitted on bb.%', TG_TABLE_NAME
    USING ERRCODE = '42501';
END $$;

-- Outbox: payload/identity immutable for every role; done_at set once; attempts monotonic.
CREATE FUNCTION bb.guard_outbox() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (NEW.tenant_id, NEW.id, NEW.kind, NEW.payload, NEW.idem_key, NEW.created_at)
     IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.kind, OLD.payload, OLD.idem_key, OLD.created_at)
     OR (OLD.done_at IS NOT NULL AND NEW.done_at IS DISTINCT FROM OLD.done_at)
     OR NEW.attempts < OLD.attempts THEN
    RAISE EXCEPTION 'outbox events are append-only' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER outbox_guard BEFORE UPDATE ON bb.outbox FOR EACH ROW EXECUTE FUNCTION bb.guard_outbox();

-- Sanctioned cross-tenant path for the outbox relay (no BYPASSRLS): roles listed
-- here (by db.GrantRelay) see and lease outbox rows of every tenant, nothing else.
-- Role oids are not secret; listing is readable so policies can evaluate it.
CREATE TABLE bb.outbox_relay (role_oid oid PRIMARY KEY);
GRANT SELECT ON bb.outbox_relay TO PUBLIC;

CREATE FUNCTION bb.is_outbox_relay() RETURNS boolean
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (SELECT 1 FROM bb.outbox_relay r JOIN pg_catalog.pg_roles x ON x.oid = r.role_oid
                 WHERE x.rolname = current_user)
$$;

DROP POLICY tenant_guard ON bb.outbox;
CREATE POLICY tenant_guard ON bb.outbox AS RESTRICTIVE
  USING (tenant_id = (SELECT bb.current_tenant()) OR (SELECT bb.is_outbox_relay()))
  WITH CHECK (tenant_id = (SELECT bb.current_tenant()) OR (SELECT bb.is_outbox_relay()));
CREATE POLICY relay_read ON bb.outbox AS PERMISSIVE FOR SELECT USING ((SELECT bb.is_outbox_relay()));
CREATE POLICY relay_lease ON bb.outbox AS PERMISSIVE FOR UPDATE
  USING ((SELECT bb.is_outbox_relay())) WITH CHECK ((SELECT bb.is_outbox_relay()));

DO $$
DECLARE t text;
BEGIN
  FOR t IN SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'bb' AND c.relkind = 'r' LOOP
    EXECUTE format('CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.%I FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate()', t);
  END LOOP;
END $$;
