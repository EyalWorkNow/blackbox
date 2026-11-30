-- POOL-02: an owner switches a workspace's ingestion mode through the API
-- (PUT /v1/workspaces/{id}/ingestion-mode; owner, recent MFA, audited
-- workspace.ingestion_mode). The runtime still cannot UPDATE the column
-- (DATA-03 guard): only this definer function, tenant-bound by FORCE RLS
-- (bb.current_tenant()), with the workspace row locked.
--   scanned -> opaque: ciphertext versions (client-side encrypted) can be
--     published; the server cannot scan their content.
--   opaque -> scanned: refused while a ciphertext upload is in flight in the
--     workspace: a claim younger than the transfer window (p_transfer_secs, the
--     same freshness as the per-tenant upload limit); an older claim is a
--     crashed transfer and does not block (its version can no longer publish); unpublished ciphertext reservations can no longer publish
--     (bb.publish_version); published versions stay as they are.
CREATE FUNCTION pool.set_ingestion_mode(p_workspace uuid, p_mode text, p_transfer_secs integer) RETURNS text
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE old text;
BEGIN
  IF p_mode NOT IN ('scanned', 'opaque') THEN
    RAISE EXCEPTION 'unknown ingestion mode' USING ERRCODE = 'BB400';
  END IF;
  SELECT w.ingestion_mode INTO old FROM bb.workspaces w
   WHERE w.tenant_id = bb.current_tenant() AND w.id = p_workspace FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'workspace not found' USING ERRCODE = 'BB404';
  END IF;
  IF old = p_mode THEN
    RETURN old;
  END IF;
  IF p_mode = 'scanned' AND EXISTS (
       SELECT 1 FROM pool.uploads u JOIN bb.assets s ON s.tenant_id = u.tenant_id AND s.id = u.asset_id
        WHERE u.tenant_id = bb.current_tenant() AND s.workspace_id = p_workspace AND u.state = 'uploading'
          AND u.claimed_at > pg_catalog.now() - pg_catalog.make_interval(secs => p_transfer_secs)) THEN
    RAISE EXCEPTION 'a ciphertext upload is in progress in this workspace' USING ERRCODE = 'BB409';
  END IF;
  UPDATE bb.workspaces SET ingestion_mode = p_mode WHERE tenant_id = bb.current_tenant() AND id = p_workspace;
  RETURN old;
END $$;
REVOKE ALL ON FUNCTION pool.set_ingestion_mode(uuid, text, integer) FROM PUBLIC;
