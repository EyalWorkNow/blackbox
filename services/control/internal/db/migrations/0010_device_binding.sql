-- DESKTOP-PRODUCT device binding (reserved 0010, integration registry §2).
--
-- 1. A device approval in the revocation ledger names WHAT was approved: the
--    `device.state` detail of an approval is a 160-bit digest (32 chars,
--    base32 lowercase) of (tenant, device id, membership, owner issuer and
--    subject, key thumbprint) instead of the word 'approved'. The decision
--    (db.Lifecycle.DeviceState) recomputes it from the row and the VERIFIED
--    token identity, so a device row re-homed to another membership, key or
--    person by a DBA no longer matches its approval. 'pending', 'suspended'
--    and 'revoked' stay plain words; a plain 'approved' is refused.
-- 2. bb.devices.enrolled_at for the admin listing (not security relevant).
--
-- UPGRADE NOTE: devices approved before this migration (ledger detail 'approved') stay
-- 'approved' in their rows but are NOT approved by the decision any more (no digest):
-- key release answers DEVICE_UNAPPROVED until an administrator re-approves each device
-- (one ledgered digest approval per device). Revocations are unaffected.

ALTER TABLE bb.devices ADD COLUMN enrolled_at timestamptz NOT NULL DEFAULT now();

-- RFC 7638 thumbprint (base64url, no padding) of the canonical public JWK the row stores.
CREATE FUNCTION bb.device_jkt(p_public_key bytea) RETURNS text
  LANGUAGE sql IMMUTABLE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT pg_catalog.rtrim(pg_catalog.translate(pg_catalog.encode(pg_catalog.sha256(p_public_key), 'base64'), '+/', '-_'), '=')
$$;

CREATE FUNCTION bb.device_digest(p_tenant uuid, p_id uuid, p_membership uuid, p_issuer text, p_subject text, p_jkt text) RETURNS text
  LANGUAGE plpgsql IMMUTABLE
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  h pg_catalog.bytea;
  o pg_catalog.text := '';
  v pg_catalog.int4;
  b pg_catalog.int4;
BEGIN
  h := pg_catalog.sha256(pg_catalog.convert_to('device.v1|' || p_tenant::pg_catalog.text || '|' || p_id::pg_catalog.text
       || '|' || p_membership::pg_catalog.text
       || '|' || pg_catalog.octet_length(p_issuer)::pg_catalog.text || ':' || p_issuer
       || '|' || pg_catalog.octet_length(p_subject)::pg_catalog.text || ':' || p_subject
       || '|' || p_jkt, 'UTF8'));
  FOR i IN 0..31 LOOP
    v := 0;
    FOR j IN 0..4 LOOP
      b := i * 5 + j;
      v := v * 2 + pg_catalog.get_bit(h, (b / 8) * 8 + 7 - b % 8);
    END LOOP;
    o := o || pg_catalog.substr('abcdefghijklmnopqrstuvwxyz234567', v + 1, 1);
  END LOOP;
  RETURN o;
END $$;

-- Digest of a stored device as the rows say now (owner identity via bb.grantee).
CREATE FUNCTION bb.device_row_digest(p_id uuid) RETURNS text
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT bb.device_digest(d.tenant_id, d.id, d.membership_id, i.issuer, i.subject, bb.device_jkt(d.public_key))
    FROM bb.devices d CROSS JOIN LATERAL bb.grantee(d.membership_id) i WHERE d.id = p_id
$$;

ALTER FUNCTION bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) RENAME TO apply_kind_0006;
CREATE FUNCTION bb.apply_kind(p_kind text, p_target uuid, p_detail text, p_at timestamptz,
                              p_dry boolean, p_priv boolean, p_seq bigint) RETURNS text
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF p_kind = 'device.state' THEN
    IF p_detail = 'approved' THEN
      RAISE EXCEPTION 'a device approval must carry the device digest' USING ERRCODE = '22023';
    END IF;
    IF p_detail ~ '^[a-z2-7]{32}$' THEN
      IF p_detail IS DISTINCT FROM bb.device_row_digest(p_target) THEN
        RAISE EXCEPTION 'device material does not match the approved digest' USING ERRCODE = '42501';
      END IF;
      RETURN bb.apply_kind_0006(p_kind, p_target, 'approved', p_at, p_dry, p_priv, p_seq);
    END IF;
  END IF;
  RETURN bb.apply_kind_0006(p_kind, p_target, p_detail, p_at, p_dry, p_priv, p_seq);
END $$;

REVOKE ALL ON FUNCTION bb.device_jkt(bytea), bb.device_digest(uuid, uuid, uuid, text, text, text), bb.device_row_digest(uuid),
  bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) FROM PUBLIC;
