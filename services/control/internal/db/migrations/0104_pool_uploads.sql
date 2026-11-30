-- Protected uploads (workstream D, POOL-02 server side). The BLACKBOX Desktop
-- encrypts on the client (TDF, bbx-tdf3-v1) and uploads CIPHERTEXT only. An
-- upload session binds one pending bb.asset_versions row to the administrator
-- who started it and an expiry; the ciphertext PUT must come from that
-- membership before expires_at, and only once (the version is then published).
-- No FK onto bb.asset_versions (same reason as pool's other references to bb
-- assets: an FK would change the core TRUNCATE-guard SQLSTATE); the handler
-- creates both rows in one transaction.
CREATE TABLE pool.uploads (
  tenant_id   uuid NOT NULL REFERENCES bb.tenants(id),
  version_id  uuid NOT NULL,
  asset_id    uuid NOT NULL,
  uploader    uuid NOT NULL,
  expires_at  timestamptz NOT NULL,
  -- reserved -> uploading (one PUT claimed it; body read outside any transaction)
  -- -> done | failed; a second PUT on the same reservation is refused.
  state       text NOT NULL DEFAULT 'reserved' CHECK (state IN ('reserved', 'uploading', 'done', 'failed')),
  claimed_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, version_id),
  FOREIGN KEY (tenant_id, uploader) REFERENCES bb.memberships(tenant_id, id)
);
ALTER TABLE pool.uploads ENABLE ROW LEVEL SECURITY;
ALTER TABLE pool.uploads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_rows ON pool.uploads AS PERMISSIVE USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()));
CREATE POLICY tenant_guard ON pool.uploads AS RESTRICTIVE USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()));
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON pool.uploads FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();
