-- DATA-05 grant lifecycle: a grant becomes effective only with a grant.create
-- entry in the revocation ledger. Design and limits:
-- docs/security/revocation-recovery.md §7.
--
-- Creation path (bb_app has no INSERT on bb.grants any more):
--   1. bb.stage_grant(...)  inserts a PENDING row (created_seq NULL) and returns
--      its id and material digest
--   2. bb.apply_entry('grant.create', id, digest) check → ledger append → live:
--      verifies the digest against the row and sets created_seq
-- A pending row is never effective, in the database (bb.access_allowed) or in
-- the decision (db.Lifecycle.AccessAllowed requires a matching create fact).
-- Step 2 accepts only a row inserted in the SAME transaction (staged_xact).
-- Rows that already existed when this migration ran are listed once in
-- bb.grant_legacy_ids and can be ledgered with grant.adopt until the tenant's
-- adoption window is closed (tenant.adoption_close, itself a ledger entry).

ALTER TABLE bb.grants
  ADD COLUMN expires_at_initial timestamptz, -- expiry at creation, covered by the digest; expires_at may only shrink
  ADD COLUMN created_seq bigint CHECK (created_seq > 0), -- ledger seq of grant.create; NULL = pending, never effective
  ADD COLUMN staged_xact xid8;                            -- transaction that inserted the row (trigger), immutable

-- Existing rows: their initial expiry is their current one. They stay pending
-- until adopted (db.Lifecycle.AdoptGrant). The owner is bound by FORCE RLS, so
-- lift it for this one statement, inside the migration transaction.
ALTER TABLE bb.grants NO FORCE ROW LEVEL SECURITY;
UPDATE bb.grants SET expires_at_initial = expires_at;
-- The legacy set, recorded once: rows that exist now. Nobody writes it afterwards
-- (trigger, all roles; only a role that disables triggers can, see the docs).
CREATE TABLE bb.grant_legacy_ids (grant_id uuid PRIMARY KEY, tenant_id uuid NOT NULL);
INSERT INTO bb.grant_legacy_ids SELECT id, tenant_id FROM bb.grants;
ALTER TABLE bb.grants FORCE ROW LEVEL SECURITY;
CREATE FUNCTION bb.deny_write() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION '% is written only by migration 0006', TG_TABLE_NAME USING ERRCODE = '42501';
END $$;
CREATE TRIGGER deny_write BEFORE INSERT OR UPDATE OR DELETE ON bb.grant_legacy_ids FOR EACH ROW EXECUTE FUNCTION bb.deny_write();
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.grant_legacy_ids FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();

-- One-shot per tenant: once closed (ledger seq), never reopened (all roles).
ALTER TABLE bb.tenants ADD COLUMN adoption_closed_seq bigint CHECK (adoption_closed_seq > 0);
CREATE FUNCTION bb.guard_adoption_closed() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.adoption_closed_seq IS NOT NULL AND NEW.adoption_closed_seq IS DISTINCT FROM OLD.adoption_closed_seq THEN
    RAISE EXCEPTION 'the adoption window cannot be reopened' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER adoption_closed_guard BEFORE UPDATE ON bb.tenants FOR EACH ROW EXECUTE FUNCTION bb.guard_adoption_closed();

-- Every inserted row starts pending, for every role, and
-- records its initial expiry and the inserting transaction.
CREATE FUNCTION bb.guard_grant_insert() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  NEW.expires_at_initial := NEW.expires_at;
  NEW.created_seq := NULL;
  NEW.staged_xact := pg_catalog.pg_current_xact_id();
  RETURN NEW;
END $$;
CREATE TRIGGER grant_insert_guard BEFORE INSERT ON bb.grants FOR EACH ROW EXECUTE FUNCTION bb.guard_grant_insert();

-- Revocation guard (0003) extended: the initial expiry is immutable and
-- creation happens once (NULL → seq, never changed afterwards).
CREATE OR REPLACE FUNCTION bb.guard_revocation() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF TG_TABLE_NAME = 'grants' THEN
    IF (NEW.tenant_id, NEW.id, NEW.asset_id, NEW.room_id, NEW.membership_id, NEW.actions, NEW.policy_id, NEW.expires_at_initial,
        NEW.staged_xact)
       IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.asset_id, OLD.room_id, OLD.membership_id, OLD.actions, OLD.policy_id, OLD.expires_at_initial,
        OLD.staged_xact)
       OR (NEW.expires_at IS DISTINCT FROM OLD.expires_at
           AND (NEW.expires_at IS NULL OR (OLD.expires_at IS NOT NULL AND NEW.expires_at > OLD.expires_at))) THEN
      RAISE EXCEPTION 'grants are immutable except revocation and shortening expiry' USING ERRCODE = '42501';
    END IF;
    IF OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
      RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501';
    END IF;
    IF OLD.created_seq IS NOT NULL AND NEW.created_seq IS DISTINCT FROM OLD.created_seq THEN
      RAISE EXCEPTION 'grant creation is recorded once' USING ERRCODE = '42501';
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

-- Material digest, the detail of a grant.create entry: SHA-256 over the
-- canonical material, truncated to 160 bits, base32 (RFC 4648 alphabet,
-- lower case, no padding) = exactly 32 chars of the ledger's closed detail
-- alphabet ^[a-z0-9_]{0,32}$. The grantee's resolved identity (issuer, subject:
-- free text, so length-framed) is part of it, so re-pointing a membership or
-- editing a subject breaks the match. Must equal db.grantDigest (Go):
-- createGrantTx refuses a creation where the two differ. Session settings
-- (TimeZone, collation) do not affect it.
CREATE FUNCTION bb.grant_digest(p_tenant uuid, p_id uuid, p_asset uuid, p_room uuid, p_membership uuid,
                                p_issuer text, p_subject text, p_actions text[], p_expires timestamptz, p_policy uuid) RETURNS text
  LANGUAGE plpgsql IMMUTABLE
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  h pg_catalog.bytea;
  o pg_catalog.text := '';
  v pg_catalog.int4;
  b pg_catalog.int4;
BEGIN
  h := pg_catalog.sha256(pg_catalog.convert_to('grant.v2|' || p_tenant::pg_catalog.text || '|' || p_id::pg_catalog.text
       || '|' || coalesce(p_asset::pg_catalog.text, '') || '|' || coalesce(p_room::pg_catalog.text, '')
       || '|' || p_membership::pg_catalog.text
       || '|' || pg_catalog.octet_length(p_issuer)::pg_catalog.text || ':' || p_issuer
       || '|' || pg_catalog.octet_length(p_subject)::pg_catalog.text || ':' || p_subject
       || '|' || pg_catalog.array_to_string(ARRAY(SELECT DISTINCT x COLLATE "C" FROM pg_catalog.unnest(p_actions) x ORDER BY 1), ',')
       || '|' || coalesce((EXTRACT(epoch FROM p_expires) * 1000000)::pg_catalog.int8::pg_catalog.text, '')
       || '|' || coalesce(p_policy::pg_catalog.text, ''), 'UTF8'));
  FOR i IN 0..31 LOOP
    v := 0;
    FOR j IN 0..4 LOOP
      b := i * 5 + j; -- bit b of the digest, most significant first
      v := v * 2 + pg_catalog.get_bit(h, (b / 8) * 8 + 7 - b % 8);
    END LOOP;
    o := o || pg_catalog.substr('abcdefghijklmnopqrstuvwxyz234567', v + 1, 1);
  END LOOP;
  RETURN o;
END $$;

-- The grantee's resolved identity, for the decision's digest (bb_app has no
-- access to bb.subjects). Only memberships of the current tenant are visible.
CREATE FUNCTION bb.grantee(p_membership uuid) RETURNS TABLE (issuer text, subject text)
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT s.issuer, s.subject FROM bb.memberships m JOIN bb.subjects s ON s.id = m.subject_id WHERE m.id = p_membership
$$;

-- Digest of a stored grant as the rows say now.
CREATE FUNCTION bb.grant_row_digest(p_id uuid) RETURNS text
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT bb.grant_digest(g.tenant_id, g.id, g.asset_id, g.room_id, g.membership_id, i.issuer, i.subject, g.actions,
                         g.expires_at_initial, g.policy_id)
    FROM bb.grants g CROSS JOIN LATERAL bb.grantee(g.membership_id) i WHERE g.id = p_id
$$;

-- Step 1 of creation. The tenant comes from the scope, never from the caller.
-- Shared locks on the asset and membership serialize creation against their
-- tombstone/removal (bb.lock_target takes FOR UPDATE).
CREATE FUNCTION bb.stage_grant(p_asset uuid, p_room uuid, p_membership uuid, p_actions text[],
                               p_expires timestamptz, p_policy uuid)
  RETURNS TABLE (grant_id uuid, digest text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t pg_catalog.uuid := bb.current_tenant();
  s pg_catalog.text;
  g record;
BEGIN
  IF t IS NULL THEN
    RAISE EXCEPTION 'no tenant scope' USING ERRCODE = '42501';
  END IF;
  IF (SELECT x.state FROM bb.tenants x WHERE x.id = t) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'tenant is not active' USING ERRCODE = 'BB422';
  END IF;
  SELECT m.status INTO s FROM bb.memberships m WHERE m.id = p_membership FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION 'membership not found' USING ERRCODE = 'BB404'; END IF;
  IF s <> 'active' THEN RAISE EXCEPTION 'membership is %', s USING ERRCODE = 'BB422'; END IF;
  IF p_asset IS NOT NULL THEN
    SELECT a.lifecycle INTO s FROM bb.assets a WHERE a.id = p_asset FOR SHARE;
    IF NOT FOUND THEN RAISE EXCEPTION 'asset not found' USING ERRCODE = 'BB404'; END IF;
    IF s <> 'active' THEN RAISE EXCEPTION 'asset is %', s USING ERRCODE = 'BB422'; END IF;
  END IF;
  IF p_expires IS NOT NULL AND p_expires <= pg_catalog.now() THEN
    RAISE EXCEPTION 'expiry must be in the future (database clock)' USING ERRCODE = '22023';
  END IF;
  INSERT INTO bb.grants(tenant_id, asset_id, room_id, membership_id, actions, expires_at, policy_id)
  VALUES (t, p_asset, p_room, p_membership,
          ARRAY(SELECT DISTINCT x COLLATE "C" FROM pg_catalog.unnest(p_actions) x ORDER BY 1), p_expires, p_policy)
  RETURNING * INTO g;
  grant_id := g.id;
  digest := bb.grant_row_digest(g.id);
  RETURN NEXT;
END $$;

-- grant.create, grant.adopt and tenant.adoption_close join the state machine
-- of 0004; every other kind is unchanged.
ALTER FUNCTION bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) RENAME TO apply_kind_0004;
CREATE FUNCTION bb.apply_kind(p_kind text, p_target uuid, p_detail text, p_at timestamptz,
                              p_dry boolean, p_priv boolean, p_seq bigint) RETURNS text
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE g record;
BEGIN
  IF p_kind = 'tenant.adoption_close' THEN
    IF p_target <> bb.current_tenant() THEN RAISE EXCEPTION 'tenant mismatch' USING ERRCODE = '42501'; END IF;
    IF NOT p_priv THEN RAISE EXCEPTION 'closing adoption is privileged' USING ERRCODE = '42501'; END IF;
    IF (SELECT t.adoption_closed_seq FROM bb.tenants t WHERE t.id = p_target) IS NOT NULL THEN RETURN 'noop'; END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.tenants SET adoption_closed_seq = p_seq WHERE id = p_target;
    RETURN 'change';
  END IF;
  IF p_kind NOT IN ('grant.create', 'grant.adopt') THEN
    RETURN bb.apply_kind_0004(p_kind, p_target, p_detail, p_at, p_dry, p_priv, p_seq);
  END IF;
  SELECT * INTO g FROM bb.grants x WHERE x.id = p_target;
  IF NOT FOUND THEN RAISE EXCEPTION 'grant not found' USING ERRCODE = 'BB404'; END IF;
  IF g.created_seq IS NOT NULL THEN RAISE EXCEPTION 'grant already created' USING ERRCODE = 'BB409'; END IF;
  IF g.revoked_at IS NOT NULL THEN RAISE EXCEPTION 'grant is revoked' USING ERRCODE = 'BB422'; END IF;
  IF p_kind = 'grant.adopt' THEN
    -- a row recorded by migration 0006, while the tenant's adoption window is
    -- open, with the preconditions of bb.stage_grant at entry time
    IF NOT EXISTS (SELECT 1 FROM bb.grant_legacy_ids l WHERE l.grant_id = g.id AND l.tenant_id = g.tenant_id) THEN
      RAISE EXCEPTION 'only grants that existed when migration 0006 ran can be adopted' USING ERRCODE = '42501';
    END IF;
    IF (SELECT t.adoption_closed_seq FROM bb.tenants t WHERE t.id = g.tenant_id) IS NOT NULL THEN
      RAISE EXCEPTION 'the adoption window of this tenant is closed' USING ERRCODE = 'BB422';
    END IF;
    IF (SELECT t.state FROM bb.tenants t WHERE t.id = g.tenant_id) IS DISTINCT FROM 'active'
       OR (SELECT m.status FROM bb.memberships m WHERE m.id = g.membership_id) IS DISTINCT FROM 'active'
       OR (g.asset_id IS NOT NULL AND (SELECT a.lifecycle FROM bb.assets a WHERE a.id = g.asset_id) IS DISTINCT FROM 'active')
       OR g.expires_at_initial <= p_at THEN
      RAISE EXCEPTION 'legacy grant cannot be adopted: tenant, membership or asset not active, or expired' USING ERRCODE = 'BB422';
    END IF;
  ELSIF g.staged_xact IS DISTINCT FROM pg_catalog.pg_current_xact_id() THEN
    RAISE EXCEPTION 'grant was not staged in this transaction (pre-0006 rows: grant.adopt)' USING ERRCODE = '42501';
  END IF;
  IF p_detail IS DISTINCT FROM bb.grant_row_digest(g.id) THEN
    RAISE EXCEPTION 'grant material does not match the recorded digest' USING ERRCODE = '42501';
  END IF;
  IF p_dry THEN RETURN 'change'; END IF;
  UPDATE bb.grants SET created_seq = p_seq WHERE id = p_target;
  RETURN 'change';
END $$;

-- bb.access_allowed (0004) + the grant must have been created through the ledger.
CREATE OR REPLACE FUNCTION bb.access_allowed(p_asset uuid, p_membership uuid, p_action text) RETURNS boolean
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
       AND g.created_seq IS NOT NULL
       AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > pg_catalog.now())
       AND p_action = ANY (g.actions));
END $$;

REVOKE ALL ON FUNCTION bb.guard_grant_insert(), bb.deny_write(), bb.guard_adoption_closed(), bb.grant_digest(uuid, uuid, uuid, uuid, uuid, text, text, text[], timestamptz, uuid),
  bb.grantee(uuid), bb.grant_row_digest(uuid),
  bb.stage_grant(uuid, uuid, uuid, text[], timestamptz, uuid),
  bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) FROM PUBLIC;
