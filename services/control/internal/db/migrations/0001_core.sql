-- DATA-01 / DATA-02 core schema.
-- Tenant isolation, two independent layers:
--  1. Every tenant-scoped row carries tenant_id and every reference is a composite
--     FK (tenant_id, id) so a row can only point at rows of its own tenant.
--  2. RLS (ENABLE + FORCE) keyed on the transaction-local setting bb.tenant_id,
--     enforced for the runtime role bb_app, which owns nothing and has NOBYPASSRLS.
-- The application derives bb.tenant_id from verified membership, never from headers.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA bb;

-- Unset/empty setting yields NULL, so every policy evaluates to no rows.
CREATE FUNCTION bb.current_tenant() RETURNS uuid
  LANGUAGE sql STABLE
  AS $$ SELECT NULLIF(current_setting('bb.tenant_id', true), '')::uuid $$;

CREATE TABLE bb.tenants (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  product     text NOT NULL CHECK (product IN ('enterprise', 'data_pool')),
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Identity as asserted by the IdP; deliberately holds no profile data.
CREATE TABLE bb.subjects (
  id       uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  issuer   text NOT NULL,
  subject  text NOT NULL,
  UNIQUE (issuer, subject)
);

CREATE TABLE bb.workspaces (
  tenant_id  uuid NOT NULL REFERENCES bb.tenants(id),
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (id)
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
  UNIQUE (id),
  UNIQUE (tenant_id, subject_id)
);

CREATE TABLE bb.devices (
  tenant_id      uuid NOT NULL REFERENCES bb.tenants(id),
  id             uuid NOT NULL DEFAULT gen_random_uuid(),
  membership_id  uuid NOT NULL,
  public_key     bytea NOT NULL,
  key_assurance  text NOT NULL CHECK (key_assurance IN ('tpm_attested', 'tpm_unattested', 'software')),
  state          text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'approved', 'suspended', 'revoked')),
  version        integer NOT NULL DEFAULT 1,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (id),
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
  UNIQUE (id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES bb.workspaces(tenant_id, id),
  FOREIGN KEY (tenant_id, owner_id) REFERENCES bb.memberships(tenant_id, id),
  -- DATA-04: a held asset can never be purged.
  CHECK (NOT (legal_hold AND lifecycle = 'purged'))
);

-- Immutable content versions (STORAGE-03). object_key is opaque; never a path.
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
  UNIQUE (id),
  UNIQUE (tenant_id, asset_id, seq),
  UNIQUE (object_key),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES bb.assets(tenant_id, id)
);

CREATE TABLE bb.policies (
  tenant_id   uuid NOT NULL REFERENCES bb.tenants(id),
  id          uuid NOT NULL DEFAULT gen_random_uuid(),
  name        text NOT NULL,
  version     integer NOT NULL DEFAULT 1,
  document    jsonb NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (id)
);

CREATE TABLE bb.rooms (
  tenant_id     uuid NOT NULL REFERENCES bb.tenants(id),
  id            uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id  uuid NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
  state         text NOT NULL DEFAULT 'draft' CHECK (state IN ('draft', 'published', 'closed')),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (id),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES bb.workspaces(tenant_id, id)
);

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
  UNIQUE (id),
  CHECK ((asset_id IS NULL) <> (room_id IS NULL)),
  FOREIGN KEY (tenant_id, asset_id) REFERENCES bb.assets(tenant_id, id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  FOREIGN KEY (tenant_id, membership_id) REFERENCES bb.memberships(tenant_id, id),
  FOREIGN KEY (tenant_id, policy_id) REFERENCES bb.policies(tenant_id, id)
);

-- Invitation secret is never stored; only its SHA-256 (ROOM-02).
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
  UNIQUE (id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  CHECK ((redeemed_by IS NULL) = (redeemed_at IS NULL))
);

-- Transactional outbox (DATA-03, INGEST-04, AUDIT-02).
CREATE TABLE bb.outbox (
  tenant_id     uuid NOT NULL REFERENCES bb.tenants(id),
  id            bigint GENERATED ALWAYS AS IDENTITY,
  kind          text NOT NULL CHECK (kind ~ '^[a-z_]+\.[a-z_]+$'),
  payload       jsonb NOT NULL,
  idem_key      text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  leased_until  timestamptz,
  attempts      integer NOT NULL DEFAULT 0,
  done_at       timestamptz,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, kind, idem_key)
);

-- RLS on every tenant-scoped table.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['workspaces','memberships','devices','assets','asset_versions',
                           'policies','rooms','grants','invitations','outbox'] LOOP
    EXECUTE format('ALTER TABLE bb.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE bb.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_isolation ON bb.%I USING (tenant_id = bb.current_tenant()) WITH CHECK (tenant_id = bb.current_tenant())', t);
  END LOOP;
END $$;

ALTER TABLE bb.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE bb.tenants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_self ON bb.tenants USING (id = bb.current_tenant());
