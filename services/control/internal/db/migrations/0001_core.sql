-- DATA-01 / DATA-02 core schema. Must be applied by a dedicated NON-superuser
-- owner role: PostgreSQL superusers bypass RLS even when FORCEd.
--
-- Tenant isolation, three layers:
--  1. Composite FKs (tenant_id, id): a row can only reference rows of its tenant.
--  2. RLS ENABLE + FORCE, a permissive tenant policy AND a RESTRICTIVE guard, so a
--     future permissive policy can never widen tenant scope.
--  3. The tenant scope is an HMAC-signed, expiring token in setting bb.scope,
--     verified inside the database by bb.current_tenant() with a key the runtime
--     role cannot read. SQL injection in the app can change settings but cannot
--     forge a scope for another tenant.
-- The runtime role (bb_app) owns nothing, is NOBYPASSRLS, and gets explicit
-- per-table privileges only (see db.GrantApp). It has no DELETE anywhere.

CREATE EXTENSION IF NOT EXISTS pgcrypto; -- hmac() for scope verification

CREATE SCHEMA bb;

-- Single-row scope key. No RLS (not tenant data); no privileges for bb_app.
-- ponytail: one active key, rotation = replace row + redeploy app key; add key ids when rotation must be hitless.
CREATE TABLE bb.scope_key (
  id   smallint PRIMARY KEY CHECK (id = 1),
  key  bytea NOT NULL CHECK (length(key) >= 32)
);

-- Returns the verified tenant or NULL (=> no rows). SECURITY DEFINER so it can
-- read bb.scope_key; search_path pinned. Policies call it as (SELECT ...) so it
-- runs once per statement, not per row.
CREATE FUNCTION bb.current_tenant() RETURNS uuid
  LANGUAGE plpgsql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
DECLARE
  s text := current_setting('bb.scope', true);
  p text[];
  k bytea;
BEGIN
  IF s IS NULL OR s !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[0-9]{1,12}\.[0-9a-f]{64}$' THEN
    RETURN NULL;
  END IF;
  p := string_to_array(s, '.');
  IF p[2]::bigint <= extract(epoch FROM now())::bigint THEN
    RETURN NULL; -- expired
  END IF;
  SELECT key INTO k FROM bb.scope_key WHERE id = 1;
  IF k IS NULL THEN
    RETURN NULL; -- not provisioned: fail closed
  END IF;
  IF public.hmac(convert_to(p[1] || '.' || p[2], 'UTF8'), k, 'sha256') <> decode(p[3], 'hex') THEN
    RETURN NULL;
  END IF;
  RETURN p[1]::uuid;
END $$;
REVOKE ALL ON FUNCTION bb.current_tenant() FROM PUBLIC;

CREATE TABLE bb.tenants (
  id          uuid PRIMARY KEY,
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  product     text NOT NULL CHECK (product IN ('enterprise', 'data_pool')),
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Identity as asserted by the IdP; no profile data. bb_app has NO table
-- privileges here; it resolves ids only through bb.resolve_subject().
CREATE TABLE bb.subjects (
  id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  issuer   text NOT NULL CHECK (length(issuer) <= 512),
  subject  text NOT NULL CHECK (length(subject) <= 512),
  UNIQUE (issuer, subject)
);

CREATE FUNCTION bb.resolve_subject(p_issuer text, p_subject text) RETURNS uuid
  LANGUAGE sql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, public
AS $$
  INSERT INTO bb.subjects(issuer, subject) VALUES (p_issuer, p_subject)
  ON CONFLICT (issuer, subject) DO UPDATE SET issuer = EXCLUDED.issuer
  RETURNING id
$$;
REVOKE ALL ON FUNCTION bb.resolve_subject(text, text) FROM PUBLIC;

CREATE TABLE bb.workspaces (
  tenant_id  uuid NOT NULL REFERENCES bb.tenants(id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE bb.memberships (
  tenant_id     uuid NOT NULL REFERENCES bb.tenants(id),
  id            uuid NOT NULL DEFAULT gen_random_uuid(),
  subject_id    uuid NOT NULL REFERENCES bb.subjects(id),
  role          text NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'auditor', 'guest')),
  display_name  text CHECK (length(display_name) <= 200),
  status        text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'removed')),
  version       integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, subject_id)
);

CREATE TABLE bb.devices (
  tenant_id      uuid NOT NULL REFERENCES bb.tenants(id),
  id             uuid NOT NULL DEFAULT gen_random_uuid(),
  membership_id  uuid NOT NULL,
  public_key     bytea NOT NULL CHECK (length(public_key) <= 4096),
  key_assurance  text NOT NULL CHECK (key_assurance IN ('tpm_attested', 'tpm_unattested', 'software')),
  state          text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'suspended', 'revoked')),
  version        integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, membership_id) REFERENCES bb.memberships(tenant_id, id)
);

CREATE TABLE bb.assets (
  tenant_id       uuid NOT NULL REFERENCES bb.tenants(id),
  id              uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id    uuid NOT NULL,
  owner_id        uuid NOT NULL,
  classification  text NOT NULL DEFAULT 'internal' CHECK (classification IN ('public', 'internal', 'confidential', 'restricted')),
  lifecycle       text NOT NULL DEFAULT 'active' CHECK (lifecycle IN ('active', 'archived', 'tombstoned', 'purged')),
  legal_hold      boolean NOT NULL DEFAULT false,
  version         integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES bb.workspaces(tenant_id, id),
  FOREIGN KEY (tenant_id, owner_id) REFERENCES bb.memberships(tenant_id, id),
  CHECK (NOT (legal_hold AND lifecycle = 'purged'))
);

-- Immutable content versions (STORAGE-03). object_key is random and opaque,
-- unique per tenant only (no cross-tenant existence oracle).
CREATE TABLE bb.asset_versions (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL DEFAULT gen_random_uuid(),
  asset_id       uuid NOT NULL,
  seq            integer NOT NULL CHECK (seq > 0),
  object_key     text NOT NULL CHECK (object_key ~ '^[0-9a-f]{64}$'),
  sha256         bytea NOT NULL CHECK (length(sha256) = 32),
  size_bytes     bigint NOT NULL CHECK (size_bytes >= 0),
  scan_state     text NOT NULL CHECK (scan_state IN ('opaque_unscanned', 'pending', 'clean', 'quarantined')),
  published_at   timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, asset_id, seq),
  UNIQUE (tenant_id, object_key),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES bb.assets(tenant_id, id)
);

CREATE TABLE bb.policies (
  tenant_id   uuid NOT NULL REFERENCES bb.tenants(id),
  id          uuid NOT NULL DEFAULT gen_random_uuid(),
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  version     integer NOT NULL DEFAULT 1,
  document    jsonb NOT NULL,
  PRIMARY KEY (tenant_id, id)
);

CREATE TABLE bb.rooms (
  tenant_id     uuid NOT NULL REFERENCES bb.tenants(id),
  id            uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id  uuid NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  state         text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'published', 'closed')),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES bb.workspaces(tenant_id, id)
);

-- Revocation sets revoked_at; rows are never deleted (audit, DATA-04).
CREATE TABLE bb.grants (
  tenant_id      uuid NOT NULL,
  id             uuid NOT NULL DEFAULT gen_random_uuid(),
  asset_id       uuid,
  room_id        uuid,
  membership_id  uuid NOT NULL,
  actions        text[] NOT NULL CHECK (actions <@ ARRAY['metadata', 'view', 'download', 'share', 'write']::text[] AND cardinality(actions) > 0),
  expires_at     timestamptz,
  revoked_at     timestamptz,
  policy_id      uuid,
  PRIMARY KEY (tenant_id, id),
  CHECK ((asset_id IS NULL) <> (room_id IS NULL)),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES bb.assets(tenant_id, id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  FOREIGN KEY (tenant_id, membership_id) REFERENCES bb.memberships(tenant_id, id),
  FOREIGN KEY (tenant_id, policy_id) REFERENCES bb.policies(tenant_id, id)
);

-- Invitation secret is never stored; only its SHA-256 (ROOM-02). Global
-- uniqueness is required for redemption lookup and is not an oracle: probing
-- it requires already holding the 256-bit token.
CREATE TABLE bb.invitations (
  tenant_id        uuid NOT NULL,
  id               uuid NOT NULL DEFAULT gen_random_uuid(),
  room_id          uuid NOT NULL,
  invited_email    text NOT NULL CHECK (length(invited_email) <= 320),
  token_sha256     bytea NOT NULL UNIQUE CHECK (length(token_sha256) = 32),
  expires_at       timestamptz NOT NULL,
  redeemed_by      uuid REFERENCES bb.subjects(id),
  redeemed_at      timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  CHECK ((redeemed_by IS NULL) = (redeemed_at IS NULL))
);

-- Transactional outbox (DATA-03, INGEST-04, AUDIT-02). uuid ids: no global
-- sequence leaking cross-tenant activity volume.
CREATE TABLE bb.outbox (
  tenant_id     uuid NOT NULL REFERENCES bb.tenants(id),
  id            uuid NOT NULL DEFAULT gen_random_uuid(),
  kind          text NOT NULL CHECK (kind ~ '^[a-z_]+\.[a-z_]+$'),
  payload       jsonb NOT NULL,
  idem_key      text NOT NULL CHECK (length(idem_key) BETWEEN 16 AND 128),
  created_at    timestamptz NOT NULL DEFAULT now(),
  leased_until  timestamptz,
  attempts      integer NOT NULL DEFAULT 0,
  done_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, kind, idem_key)
);

-- Legal hold (DATA-04): a held asset cannot be deleted, purged, or released by
-- anyone but the table owner (privileged, dual-approved path — THREAT-04).
CREATE FUNCTION bb.guard_legal_hold() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, public
AS $$
DECLARE
  held boolean;
BEGIN
  IF TG_TABLE_NAME = 'asset_versions' THEN
    SELECT a.legal_hold INTO held FROM bb.assets a WHERE a.tenant_id = OLD.tenant_id AND a.id = OLD.asset_id;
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
     AND current_user <> (SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = TG_RELID) THEN
    RAISE EXCEPTION 'legal hold can only be released by the privileged path' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER legal_hold_guard BEFORE UPDATE OR DELETE ON bb.assets
  FOR EACH ROW EXECUTE FUNCTION bb.guard_legal_hold();
CREATE TRIGGER legal_hold_guard BEFORE DELETE ON bb.asset_versions
  FOR EACH ROW EXECUTE FUNCTION bb.guard_legal_hold();

-- RLS on every tenant-scoped table: permissive tenant policy + restrictive guard.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['workspaces','memberships','devices','assets','asset_versions',
                           'policies','rooms','grants','invitations','outbox'] LOOP
    EXECUTE format('ALTER TABLE bb.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE bb.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_rows ON bb.%I AS PERMISSIVE USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()))', t);
    EXECUTE format('CREATE POLICY tenant_guard ON bb.%I AS RESTRICTIVE USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()))', t);
  END LOOP;
END $$;

ALTER TABLE bb.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE bb.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_read ON bb.tenants AS PERMISSIVE FOR SELECT USING (id = (SELECT bb.current_tenant()));
-- Provisioning only by the owner role, and only for the scope it signed.
CREATE POLICY tenant_provision ON bb.tenants AS PERMISSIVE FOR INSERT TO CURRENT_USER WITH CHECK (id = (SELECT bb.current_tenant()));
CREATE POLICY tenant_guard ON bb.tenants AS RESTRICTIVE USING (id = (SELECT bb.current_tenant())) WITH CHECK (id = (SELECT bb.current_tenant()));
