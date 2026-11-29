-- TDF-GW (ADR-0011): a read-only subject lookup for key-release decisions. The decision
-- service must never create bb.subjects rows from an identity it has not verified
-- (bb.resolve_subject inserts). Unknown (issuer, subject) -> NULL -> no membership -> deny.
CREATE FUNCTION bb.lookup_subject(p_issuer text, p_subject text) RETURNS uuid
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT id FROM bb.subjects WHERE issuer = p_issuer AND subject = p_subject
$$;
REVOKE ALL ON FUNCTION bb.lookup_subject(text, text) FROM PUBLIC;
