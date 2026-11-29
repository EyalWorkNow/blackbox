-- DATA-04 multi-tenant purge scheduler. Same pattern as the outbox relay
-- (0002): a listed role may SEE the six lifecycle columns of assets of every
-- tenant — nothing else, no writes. It only finds candidates; every purge
-- still runs per tenant through bb.apply_entry (ledger receipt), which
-- re-checks hold, retention and due date under the row lock.
CREATE TABLE bb.purge_scheduler (role_oid oid PRIMARY KEY);
GRANT SELECT ON bb.purge_scheduler TO PUBLIC; -- role oids, not secret; policy input
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.purge_scheduler FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();

CREATE FUNCTION bb.is_purge_scheduler() RETURNS boolean
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT EXISTS (SELECT 1 FROM bb.purge_scheduler p JOIN pg_catalog.pg_roles r ON r.oid = p.role_oid
                 WHERE r.rolname = current_user)
$$;

DROP POLICY tenant_guard ON bb.assets;
CREATE POLICY tenant_guard ON bb.assets AS RESTRICTIVE
  USING (tenant_id = (SELECT bb.current_tenant()) OR (SELECT bb.is_purge_scheduler()))
  WITH CHECK (tenant_id = (SELECT bb.current_tenant()));
CREATE POLICY scheduler_read ON bb.assets AS PERMISSIVE FOR SELECT USING ((SELECT bb.is_purge_scheduler()));
