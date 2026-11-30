-- DATA-06 (review DATA-05 F2(a)): a membership's binding to a person is
-- ledgered. A membership becomes effective only with a membership.create entry
-- in the revocation ledger whose detail is the digest of (tenant, id, issuer,
-- subject, role) at creation. Design and limits:
-- docs/security/revocation-recovery.md §7.8.
--
-- Creation path (bb_app has no INSERT on bb.memberships any more):
--   1. bb.stage_membership(issuer, subject, role, display_name) inserts a
--      PENDING row (created_seq NULL) and returns its id and digest
--   2. bb.apply_entry('membership.create', id, digest) check → ledger append →
--      live: verifies the digest against the row and sets created_seq
-- Any other insert (owner SQL such as pool.redeem_invitation) also yields a
-- pending row; the API ledgers it in the same transaction
-- (db.Lifecycle.LedgerStagedMembershipTx). Rows that exist when this migration
-- runs are listed once in bb.membership_legacy_ids and can be ledgered with
-- membership.adopt until the tenant's membership adoption window is closed
-- (tenant.membership_adoption_close, itself a ledger entry).

-- Digests hash text as UTF-8 (convert_to). Go hashes the same strings as
-- UTF-8 bytes, so the database must store text as UTF-8 for the two to agree.
DO $$ BEGIN
  IF pg_catalog.current_setting('server_encoding') <> 'UTF8' THEN
    RAISE EXCEPTION 'blackbox requires a UTF8 database (found %)', pg_catalog.current_setting('server_encoding');
  END IF;
END $$;

ALTER TABLE bb.memberships
  ADD COLUMN created_seq bigint CHECK (created_seq > 0), -- ledger seq of membership.create/adopt; NULL = pending, never effective
  ADD COLUMN staged_xact xid8;                            -- transaction that inserted the row (trigger), immutable

-- The legacy set, recorded once: rows that exist now. The owner is bound by
-- FORCE RLS, so lift it for this one statement, inside the migration transaction.
CREATE TABLE bb.membership_legacy_ids (tenant_id uuid NOT NULL, membership_id uuid NOT NULL, PRIMARY KEY (tenant_id, membership_id));
ALTER TABLE bb.memberships NO FORCE ROW LEVEL SECURITY;
INSERT INTO bb.membership_legacy_ids SELECT tenant_id, id FROM bb.memberships;
ALTER TABLE bb.memberships FORCE ROW LEVEL SECURITY;
CREATE OR REPLACE FUNCTION bb.deny_write() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION '% is written only by its migration', TG_TABLE_NAME USING ERRCODE = '42501';
END $$;
CREATE TRIGGER deny_write BEFORE INSERT OR UPDATE OR DELETE ON bb.membership_legacy_ids FOR EACH ROW EXECUTE FUNCTION bb.deny_write();
CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON bb.membership_legacy_ids FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate();

-- One-shot per tenant, separate from the grant window (0006): a tenant that
-- already closed grant adoption can still adopt its pre-0009 memberships once.
ALTER TABLE bb.tenants ADD COLUMN membership_adoption_closed_seq bigint CHECK (membership_adoption_closed_seq > 0);
CREATE OR REPLACE FUNCTION bb.guard_adoption_closed() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (OLD.adoption_closed_seq IS NOT NULL AND NEW.adoption_closed_seq IS DISTINCT FROM OLD.adoption_closed_seq)
     OR (OLD.membership_adoption_closed_seq IS NOT NULL
         AND NEW.membership_adoption_closed_seq IS DISTINCT FROM OLD.membership_adoption_closed_seq) THEN
    RAISE EXCEPTION 'the adoption window cannot be reopened' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;

-- Every inserted membership starts pending, for every role, and records the
-- inserting transaction.
CREATE FUNCTION bb.guard_membership_insert() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  NEW.created_seq := NULL;
  NEW.staged_xact := pg_catalog.pg_current_xact_id();
  RETURN NEW;
END $$;
CREATE TRIGGER membership_insert_guard BEFORE INSERT ON bb.memberships FOR EACH ROW EXECUTE FUNCTION bb.guard_membership_insert();

-- Revocation guard (0003, 0006) extended for memberships: subject, role and
-- the staging transaction are immutable; creation is recorded once.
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
    IF (NEW.tenant_id, NEW.id, NEW.subject_id, NEW.role, NEW.staged_xact)
       IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.subject_id, OLD.role, OLD.staged_xact) THEN
      RAISE EXCEPTION 'membership identity is immutable' USING ERRCODE = '42501';
    END IF;
    IF OLD.status = 'removed' AND NEW.status <> 'removed' THEN
      RAISE EXCEPTION 'revocation is permanent' USING ERRCODE = '42501';
    END IF;
    IF OLD.created_seq IS NOT NULL AND NEW.created_seq IS DISTINCT FROM OLD.created_seq THEN
      RAISE EXCEPTION 'membership creation is recorded once' USING ERRCODE = '42501';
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

-- Membership digest, the detail of a membership.create/adopt entry: SHA-256
-- over 'membership.v1|tenant|id|len:issuer|len:subject|len:role', truncated
-- to 160 bits, base32 lower case without padding (32 chars of the ledger's
-- closed detail alphabet; same encoding as bb.grant_digest). Must equal
-- db.membershipDigest (Go).
CREATE FUNCTION bb.membership_digest(p_tenant uuid, p_id uuid, p_issuer text, p_subject text, p_role text) RETURNS text
  LANGUAGE plpgsql IMMUTABLE
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  h pg_catalog.bytea;
  o pg_catalog.text := '';
  v pg_catalog.int4;
  b pg_catalog.int4;
BEGIN
  h := pg_catalog.sha256(pg_catalog.convert_to('membership.v1|' || p_tenant::pg_catalog.text || '|' || p_id::pg_catalog.text
       || '|' || pg_catalog.octet_length(p_issuer)::pg_catalog.text || ':' || p_issuer
       || '|' || pg_catalog.octet_length(p_subject)::pg_catalog.text || ':' || p_subject
       || '|' || pg_catalog.octet_length(p_role)::pg_catalog.text || ':' || p_role, 'UTF8'));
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

-- Digest of a stored membership as the rows say now.
CREATE FUNCTION bb.membership_row_digest(p_id uuid) RETURNS text
  LANGUAGE sql STABLE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT bb.membership_digest(m.tenant_id, m.id, s.issuer, s.subject, m.role)
    FROM bb.memberships m JOIN bb.subjects s ON s.id = m.subject_id WHERE m.id = p_id
$$;

-- Step 1 of creation. The tenant comes from the scope, never from the caller;
-- the shared lock on the tenant serializes creation against offboarding.
CREATE FUNCTION bb.stage_membership(p_issuer text, p_subject text, p_role text, p_display_name text)
  RETURNS TABLE (membership_id uuid, digest text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t pg_catalog.uuid := bb.current_tenant();
  s pg_catalog.text;
  m pg_catalog.uuid;
BEGIN
  IF t IS NULL THEN
    RAISE EXCEPTION 'no tenant scope' USING ERRCODE = '42501';
  END IF;
  SELECT x.state INTO s FROM bb.tenants x WHERE x.id = t FOR SHARE;
  IF s IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'tenant is not active' USING ERRCODE = 'BB422';
  END IF;
  IF p_issuer IS NULL OR p_subject IS NULL OR p_issuer = '' OR p_subject = '' THEN
    RAISE EXCEPTION 'issuer and subject are required' USING ERRCODE = '22023';
  END IF;
  INSERT INTO bb.memberships(tenant_id, subject_id, role, display_name)
  VALUES (t, bb.resolve_subject(p_issuer, p_subject), p_role, p_display_name)
  RETURNING id INTO m;
  membership_id := m;
  digest := bb.membership_row_digest(m);
  RETURN NEXT;
END $$;

-- bb.stage_grant (0006) + the grantee membership must have been created
-- through the ledger: a grant is never staged for a pending membership.
CREATE OR REPLACE FUNCTION bb.stage_grant(p_asset uuid, p_room uuid, p_membership uuid, p_actions text[],
                                          p_expires timestamptz, p_policy uuid)
  RETURNS TABLE (grant_id uuid, digest text)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t pg_catalog.uuid := bb.current_tenant();
  s pg_catalog.text;
  c pg_catalog.int8;
  g record;
BEGIN
  IF t IS NULL THEN
    RAISE EXCEPTION 'no tenant scope' USING ERRCODE = '42501';
  END IF;
  IF (SELECT x.state FROM bb.tenants x WHERE x.id = t) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'tenant is not active' USING ERRCODE = 'BB422';
  END IF;
  SELECT m.status, m.created_seq INTO s, c FROM bb.memberships m WHERE m.id = p_membership FOR SHARE;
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
  -- checked after the INSERT so foreign or missing targets report as before (0006)
  IF c IS NULL THEN RAISE EXCEPTION 'membership is not ledgered (pending)' USING ERRCODE = 'BB422'; END IF;
  grant_id := g.id;
  digest := bb.grant_row_digest(g.id);
  RETURN NEXT;
END $$;

-- membership.create, membership.adopt and tenant.membership_adoption_close join
-- the state machine of 0004/0006; every other kind is unchanged.
ALTER FUNCTION bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) RENAME TO apply_kind_0006;
CREATE FUNCTION bb.apply_kind(p_kind text, p_target uuid, p_detail text, p_at timestamptz,
                              p_dry boolean, p_priv boolean, p_seq bigint) RETURNS text
  LANGUAGE plpgsql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE m record;
BEGIN
  IF p_kind = 'tenant.membership_adoption_close' THEN
    IF p_target <> bb.current_tenant() THEN RAISE EXCEPTION 'tenant mismatch' USING ERRCODE = '42501'; END IF;
    IF NOT p_priv THEN RAISE EXCEPTION 'closing adoption is privileged' USING ERRCODE = '42501'; END IF;
    IF (SELECT t.membership_adoption_closed_seq FROM bb.tenants t WHERE t.id = p_target) IS NOT NULL THEN RETURN 'noop'; END IF;
    IF p_dry THEN RETURN 'change'; END IF;
    UPDATE bb.tenants SET membership_adoption_closed_seq = p_seq WHERE id = p_target;
    RETURN 'change';
  END IF;
  IF p_kind NOT IN ('membership.create', 'membership.adopt') THEN
    RETURN bb.apply_kind_0006(p_kind, p_target, p_detail, p_at, p_dry, p_priv, p_seq);
  END IF;
  SELECT * INTO m FROM bb.memberships x WHERE x.id = p_target;
  IF NOT FOUND THEN RAISE EXCEPTION 'membership not found' USING ERRCODE = 'BB404'; END IF;
  IF m.created_seq IS NOT NULL THEN RAISE EXCEPTION 'membership already created' USING ERRCODE = 'BB409'; END IF;
  IF (SELECT t.state FROM bb.tenants t WHERE t.id = m.tenant_id) IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'tenant is not active' USING ERRCODE = 'BB422';
  END IF;
  IF p_kind = 'membership.adopt' THEN
    -- a row recorded by migration 0009, while the tenant's window is open
    IF NOT EXISTS (SELECT 1 FROM bb.membership_legacy_ids l WHERE l.tenant_id = m.tenant_id AND l.membership_id = m.id) THEN
      RAISE EXCEPTION 'only memberships that existed when migration 0009 ran can be adopted' USING ERRCODE = '42501';
    END IF;
    IF (SELECT t.membership_adoption_closed_seq FROM bb.tenants t WHERE t.id = m.tenant_id) IS NOT NULL THEN
      RAISE EXCEPTION 'the membership adoption window of this tenant is closed' USING ERRCODE = 'BB422';
    END IF;
    IF m.status = 'removed' THEN
      RAISE EXCEPTION 'a removed membership cannot be adopted' USING ERRCODE = 'BB422';
    END IF;
  ELSIF m.staged_xact IS DISTINCT FROM pg_catalog.pg_current_xact_id() THEN
    RAISE EXCEPTION 'membership was not staged in this transaction (pre-0009 rows: membership.adopt)' USING ERRCODE = '42501';
  ELSIF m.status <> 'active' THEN
    RAISE EXCEPTION 'membership is %', m.status USING ERRCODE = 'BB422';
  END IF;
  IF p_detail IS DISTINCT FROM bb.membership_row_digest(m.id) THEN
    RAISE EXCEPTION 'membership material does not match the recorded digest' USING ERRCODE = '42501';
  END IF;
  IF p_dry THEN RETURN 'change'; END IF;
  UPDATE bb.memberships SET created_seq = p_seq, version = version + 1 WHERE id = p_target;
  RETURN 'change';
END $$;

-- bb.access_allowed (0006) + the membership must have been created through the ledger.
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
       AND m.created_seq IS NOT NULL AND g.created_seq IS NOT NULL
       AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > pg_catalog.now())
       AND p_action = ANY (g.actions));
END $$;

REVOKE ALL ON FUNCTION bb.guard_membership_insert(), bb.membership_digest(uuid, uuid, text, text, text),
  bb.membership_row_digest(uuid), bb.stage_membership(text, text, text, text),
  bb.apply_kind(text, uuid, text, timestamptz, boolean, boolean, bigint) FROM PUBLIC;
