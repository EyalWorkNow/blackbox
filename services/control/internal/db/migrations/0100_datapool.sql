-- Workstream D: Startup Data Pool + investor data rooms (POOL-01, ROOM-01,
-- ROOM-02, ROOM-04). Tables live in schema "pool" (the core catalog test pins
-- the table set of schema bb). Every tenant table follows the 0001 pattern:
-- tenant_id, composite FKs, ENABLE + FORCE RLS, permissive + RESTRICTIVE policy
-- on (SELECT bb.current_tenant()), TRUNCATE refused. Runtime privileges are in
-- db/privileges_datapool.go (no DELETE anywhere).
--
-- Two lookups cannot run under a tenant scope:
--   * invitation redemption by token hash (the caller has no tenant yet), and
--   * subject -> tenant ids (membership resolution after token validation).
-- Both use index tables WITHOUT RLS that bb_app cannot read
-- (pool.invitation_tokens, pool.subject_tenants), maintained by SECURITY
-- DEFINER triggers and exposed only through SECURITY DEFINER functions with a
-- pinned search_path that return the minimum needed.

CREATE SCHEMA pool;
REVOKE ALL ON SCHEMA pool FROM PUBLIC;

-- POOL-01 ---------------------------------------------------------------

CREATE TABLE pool.datasets (
  tenant_id     uuid NOT NULL REFERENCES bb.tenants(id),
  id            uuid NOT NULL DEFAULT gen_random_uuid(),
  workspace_id  uuid NOT NULL,
  name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 200 AND name !~ '[[:cntrl:]]'),
  description   text NOT NULL DEFAULT '' CHECK (length(description) <= 2000),
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, workspace_id, name),
  FOREIGN KEY (tenant_id, workspace_id) REFERENCES bb.workspaces(tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES bb.memberships(tenant_id, id)
);

-- A folder tree per dataset. A parent must be in the same dataset.
CREATE TABLE pool.folders (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL DEFAULT gen_random_uuid(),
  dataset_id  uuid NOT NULL,
  parent_id   uuid,
  name        text NOT NULL CHECK (length(name) BETWEEN 1 AND 200 AND name !~ '[[:cntrl:]/\\]'),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, dataset_id, id),
  UNIQUE NULLS NOT DISTINCT (tenant_id, dataset_id, parent_id, name),
  FOREIGN KEY (tenant_id, dataset_id) REFERENCES pool.datasets(tenant_id, id),
  FOREIGN KEY (tenant_id, dataset_id, parent_id) REFERENCES pool.folders(tenant_id, dataset_id, id)
);

-- Catalog metadata of a bb.assets row (owner + classification + lifecycle live
-- there). Names are display-only, never paths.
CREATE TABLE pool.asset_meta (
  tenant_id          uuid NOT NULL,
  asset_id           uuid NOT NULL,
  dataset_id         uuid NOT NULL,
  folder_id          uuid,
  name               text NOT NULL CHECK (length(name) BETWEEN 1 AND 255 AND name !~ '[[:cntrl:]/\\]'),
  content_type       text NOT NULL CHECK (length(content_type) <= 127 AND content_type ~ '^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$'),
  tags               text[] NOT NULL DEFAULT '{}' CHECK (cardinality(tags) <= 32 AND array_position(tags, NULL) IS NULL
                       AND array_to_string(tags, ' ') ~ '^([a-z0-9][a-z0-9_-]{0,31}( |$))*$'),
  provenance_source  text NOT NULL CHECK (provenance_source IN ('upload', 'import', 'connector', 'manual')),
  provenance_note    text NOT NULL DEFAULT '' CHECK (length(provenance_note) <= 500 AND provenance_note !~ '[[:cntrl:]]'),
  retention_until    date,
  created_at         timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, asset_id),
  FOREIGN KEY (tenant_id, dataset_id) REFERENCES pool.datasets(tenant_id, id),
  FOREIGN KEY (tenant_id, dataset_id, folder_id) REFERENCES pool.folders(tenant_id, dataset_id, id)
);
CREATE INDEX asset_meta_dataset ON pool.asset_meta (tenant_id, dataset_id, asset_id);
CREATE INDEX asset_meta_tags ON pool.asset_meta USING gin (tags);

-- ROOM-01 ---------------------------------------------------------------

CREATE TABLE pool.room_meta (
  tenant_id     uuid NOT NULL,
  room_id       uuid NOT NULL,
  template      text NOT NULL CHECK (template IN ('investor_standard', 'empty')),
  nda_required  boolean NOT NULL,
  created_by    uuid NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, room_id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  FOREIGN KEY (tenant_id, created_by) REFERENCES bb.memberships(tenant_id, id)
);

CREATE TABLE pool.room_folders (
  tenant_id  uuid NOT NULL,
  id         uuid NOT NULL DEFAULT gen_random_uuid(),
  room_id    uuid NOT NULL,
  key        text NOT NULL CHECK (key ~ '^[a-z][a-z0-9_]{0,31}$'),
  name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 200 AND name !~ '[[:cntrl:]]'),
  position   integer NOT NULL CHECK (position BETWEEN 0 AND 999),
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, room_id, id),
  UNIQUE (tenant_id, room_id, key),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id)
);

-- Versions of a room's document selection. At most one draft (published_at
-- NULL) per room. Publication sets published_at once; afterwards the version
-- and its items are immutable for every role (guard triggers below).
CREATE TABLE pool.room_versions (
  tenant_id     uuid NOT NULL,
  id            uuid NOT NULL DEFAULT gen_random_uuid(),
  room_id       uuid NOT NULL,
  seq           integer NOT NULL CHECK (seq > 0),
  created_at    timestamptz NOT NULL DEFAULT now(),
  published_at  timestamptz,
  published_by  uuid,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, room_id, id),
  UNIQUE (tenant_id, room_id, seq),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  FOREIGN KEY (tenant_id, published_by) REFERENCES bb.memberships(tenant_id, id),
  CHECK ((published_at IS NULL) = (published_by IS NULL))
);
CREATE UNIQUE INDEX room_versions_one_draft ON pool.room_versions (tenant_id, room_id) WHERE published_at IS NULL;

CREATE TABLE pool.room_items (
  tenant_id        uuid NOT NULL,
  room_id          uuid NOT NULL,
  room_version_id  uuid NOT NULL,
  asset_id         uuid NOT NULL,
  room_folder_id   uuid NOT NULL,
  removed_at       timestamptz,
  PRIMARY KEY (tenant_id, room_version_id, asset_id),
  FOREIGN KEY (tenant_id, room_id, room_version_id) REFERENCES pool.room_versions(tenant_id, room_id, id),
  FOREIGN KEY (tenant_id, room_id, room_folder_id) REFERENCES pool.room_folders(tenant_id, room_id, id)
);

CREATE FUNCTION pool.guard_room_version() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.published_at IS NOT NULL OR NEW.published_at IS NULL
     OR (NEW.tenant_id, NEW.id, NEW.room_id, NEW.seq, NEW.created_at)
        IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.room_id, OLD.seq, OLD.created_at) THEN
    RAISE EXCEPTION 'room version can only be published once' USING ERRCODE = 'BB409';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER room_version_guard BEFORE UPDATE ON pool.room_versions
  FOR EACH ROW EXECUTE FUNCTION pool.guard_room_version();

CREATE FUNCTION pool.guard_room_item() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  t pg_catalog.uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
  v pg_catalog.uuid := CASE WHEN TG_OP = 'DELETE' THEN OLD.room_version_id ELSE NEW.room_version_id END;
BEGIN
  -- FOR SHARE: serialize against a concurrent publication of the version.
  -- Lock the version row unconditionally (FOR SHARE conflicts with the publish
  -- UPDATE), then test published_at on the locked row.
  PERFORM 1 FROM pool.room_versions rv
    WHERE rv.tenant_id = t AND rv.id = v AND rv.published_at IS NULL FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'published room version is immutable' USING ERRCODE = 'BB409';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW.tenant_id, NEW.room_id, NEW.room_version_id, NEW.asset_id)
     IS DISTINCT FROM (OLD.tenant_id, OLD.room_id, OLD.room_version_id, OLD.asset_id) THEN
    RAISE EXCEPTION 'room item identity is immutable' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER room_item_guard BEFORE INSERT OR UPDATE OR DELETE ON pool.room_items
  FOR EACH ROW EXECUTE FUNCTION pool.guard_room_item();

-- ROOM-02 ---------------------------------------------------------------

CREATE TABLE pool.nda_acceptances (
  tenant_id      uuid NOT NULL,
  room_id        uuid NOT NULL,
  membership_id  uuid NOT NULL,
  invitation_id  uuid NOT NULL,
  accepted_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, room_id, membership_id, invitation_id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  FOREIGN KEY (tenant_id, membership_id) REFERENCES bb.memberships(tenant_id, id),
  FOREIGN KEY (tenant_id, invitation_id) REFERENCES bb.invitations(tenant_id, id)
);

-- ROOM-04 ---------------------------------------------------------------

-- Questions are private to the asking membership (and room admins).
CREATE TABLE pool.questions (
  tenant_id   uuid NOT NULL,
  id          uuid NOT NULL DEFAULT gen_random_uuid(),
  room_id     uuid NOT NULL,
  asset_id    uuid,
  asked_by    uuid NOT NULL,
  body        text NOT NULL CHECK (length(body) BETWEEN 1 AND 4000),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, room_id) REFERENCES bb.rooms(tenant_id, id),
  FOREIGN KEY (tenant_id, asked_by) REFERENCES bb.memberships(tenant_id, id)
);
CREATE INDEX questions_room ON pool.questions (tenant_id, room_id, asked_by);

-- Answers are invisible to the asker until approved.
CREATE TABLE pool.answers (
  tenant_id    uuid NOT NULL,
  id           uuid NOT NULL DEFAULT gen_random_uuid(),
  question_id  uuid NOT NULL,
  author_id    uuid NOT NULL,
  body         text NOT NULL CHECK (length(body) BETWEEN 1 AND 8000),
  created_at   timestamptz NOT NULL DEFAULT now(),
  approved_by  uuid,
  approved_at  timestamptz,
  PRIMARY KEY (tenant_id, id),
  FOREIGN KEY (tenant_id, question_id) REFERENCES pool.questions(tenant_id, id),
  FOREIGN KEY (tenant_id, author_id) REFERENCES bb.memberships(tenant_id, id),
  FOREIGN KEY (tenant_id, approved_by) REFERENCES bb.memberships(tenant_id, id),
  CHECK ((approved_by IS NULL) = (approved_at IS NULL))
);

CREATE FUNCTION pool.guard_answer() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF OLD.approved_at IS NOT NULL
     OR (NEW.tenant_id, NEW.id, NEW.question_id, NEW.author_id, NEW.body, NEW.created_at)
        IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.question_id, OLD.author_id, OLD.body, OLD.created_at) THEN
    RAISE EXCEPTION 'answer can only be approved once and is otherwise immutable' USING ERRCODE = 'BB409';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER answer_guard BEFORE UPDATE ON pool.answers
  FOR EACH ROW EXECUTE FUNCTION pool.guard_answer();

-- References to bb.assets ------------------------------------------------
-- Enforced by trigger, not by FOREIGN KEY: a pool FK onto bb.assets would turn
-- the core "TRUNCATE is refused with 42501" guarantee into a 0A000 FK error
-- (FK checks run before TRUNCATE triggers). The check runs as the caller, under
-- RLS, so the asset must exist in the current tenant; FOR KEY SHARE blocks a
-- concurrent delete (bb_app has no DELETE; purge is a privileged path).
CREATE FUNCTION pool.require_asset() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.asset_id IS NOT NULL THEN
    PERFORM 1 FROM bb.assets a WHERE a.tenant_id = NEW.tenant_id AND a.id = NEW.asset_id FOR KEY SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'asset not found in tenant' USING ERRCODE = '23503';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER require_asset BEFORE INSERT OR UPDATE OF tenant_id, asset_id ON pool.asset_meta
  FOR EACH ROW EXECUTE FUNCTION pool.require_asset();
CREATE TRIGGER require_asset BEFORE INSERT OR UPDATE OF tenant_id, asset_id ON pool.room_items
  FOR EACH ROW EXECUTE FUNCTION pool.require_asset();
CREATE TRIGGER require_asset BEFORE INSERT OR UPDATE OF tenant_id, asset_id ON pool.questions
  FOR EACH ROW EXECUTE FUNCTION pool.require_asset();

-- RLS on every tenant table ----------------------------------------------

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['datasets','folders','asset_meta','room_meta','room_folders','room_versions',
                           'room_items','nda_acceptances','questions','answers'] LOOP
    EXECUTE format('ALTER TABLE pool.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE pool.%I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant_rows ON pool.%I AS PERMISSIVE USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()))', t);
    EXECUTE format('CREATE POLICY tenant_guard ON pool.%I AS RESTRICTIVE USING (tenant_id = (SELECT bb.current_tenant())) WITH CHECK (tenant_id = (SELECT bb.current_tenant()))', t);
  END LOOP;
END $$;

-- Global lookup indexes (NOT tenant data: no RLS, no runtime privileges, like
-- bb.subjects). Written only by the SECURITY DEFINER triggers below.

-- token hash -> (tenant, invitation). Probing a row requires the 256-bit token.
CREATE TABLE pool.invitation_tokens (
  token_sha256   bytea PRIMARY KEY CHECK (length(token_sha256) = 32),
  tenant_id      uuid NOT NULL REFERENCES bb.tenants(id),
  invitation_id  uuid NOT NULL
);

-- subject -> tenants it has a membership row in (status is checked in-tenant).
CREATE TABLE pool.subject_tenants (
  subject_id  uuid NOT NULL REFERENCES bb.subjects(id),
  tenant_id   uuid NOT NULL REFERENCES bb.tenants(id),
  PRIMARY KEY (subject_id, tenant_id)
);

DO $$
DECLARE t text;
BEGIN
  FOR t IN SELECT c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'pool' AND c.relkind = 'r' LOOP
    EXECUTE format('CREATE TRIGGER deny_truncate BEFORE TRUNCATE ON pool.%I FOR EACH STATEMENT EXECUTE FUNCTION bb.deny_truncate()', t);
  END LOOP;
END $$;

CREATE FUNCTION pool.index_invitation_token() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO pool.invitation_tokens(token_sha256, tenant_id, invitation_id)
  VALUES (NEW.token_sha256, NEW.tenant_id, NEW.id);
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION pool.index_invitation_token() FROM PUBLIC;
CREATE TRIGGER pool_index_token AFTER INSERT ON bb.invitations
  FOR EACH ROW EXECUTE FUNCTION pool.index_invitation_token();

-- Identity, binding and expiry of an invitation never change after insert;
-- redemption happens once.
CREATE FUNCTION pool.guard_invitation() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF (NEW.tenant_id, NEW.id, NEW.room_id, NEW.invited_email, NEW.token_sha256, NEW.expires_at)
     IS DISTINCT FROM (OLD.tenant_id, OLD.id, OLD.room_id, OLD.invited_email, OLD.token_sha256, OLD.expires_at)
     OR OLD.redeemed_at IS NOT NULL THEN
    RAISE EXCEPTION 'invitation is immutable and single-use' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER pool_guard_invitation BEFORE UPDATE ON bb.invitations
  FOR EACH ROW EXECUTE FUNCTION pool.guard_invitation();

CREATE FUNCTION pool.index_subject_tenant() RETURNS trigger
  LANGUAGE plpgsql SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  INSERT INTO pool.subject_tenants(subject_id, tenant_id) VALUES (NEW.subject_id, NEW.tenant_id)
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION pool.index_subject_tenant() FROM PUBLIC;
CREATE TRIGGER pool_index_subject AFTER INSERT ON bb.memberships
  FOR EACH ROW EXECUTE FUNCTION pool.index_subject_tenant();

CREATE FUNCTION pool.freeze_membership_subject() RETURNS trigger
  LANGUAGE plpgsql
  SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
  IF NEW.subject_id IS DISTINCT FROM OLD.subject_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    RAISE EXCEPTION 'membership subject is immutable' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER pool_freeze_subject BEFORE UPDATE ON bb.memberships
  FOR EACH ROW EXECUTE FUNCTION pool.freeze_membership_subject();

-- Backfill the indexes from rows that existed before this migration.
INSERT INTO pool.subject_tenants(subject_id, tenant_id)
  SELECT m.subject_id, m.tenant_id FROM bb.memberships m ON CONFLICT DO NOTHING;
INSERT INTO pool.invitation_tokens(token_sha256, tenant_id, invitation_id)
  SELECT i.token_sha256, i.tenant_id, i.id FROM bb.invitations i ON CONFLICT DO NOTHING;

-- Tenant ids in which p_subject has a membership row. Ids only; the caller must
-- still read the membership under that tenant's scope (status, role).
CREATE FUNCTION pool.subject_tenant_ids(p_subject uuid) RETURNS SETOF uuid
  LANGUAGE sql STABLE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT st.tenant_id FROM pool.subject_tenants st WHERE st.subject_id = p_subject ORDER BY st.tenant_id LIMIT 64
$$;
REVOKE ALL ON FUNCTION pool.subject_tenant_ids(uuid) FROM PUBLIC;

-- Builds an audit.event (packages/contracts/audit-event.schema.json v1).
CREATE FUNCTION pool.audit_event(p_tenant uuid, p_actor_type text, p_actor uuid, p_action text,
                                 p_target_type text, p_target uuid, p_correlation text)
  RETURNS jsonb
  LANGUAGE sql VOLATILE
  SET search_path = pg_catalog, pg_temp
AS $$
  SELECT pg_catalog.jsonb_build_object(
    'event_id', public.gen_random_uuid(), 'schema_version', 1,
    'occurred_at', pg_catalog.to_char(pg_catalog.now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
    'tenant_id', p_tenant, 'actor', pg_catalog.jsonb_build_object('type', p_actor_type, 'id', p_actor),
    'action', p_action, 'target', pg_catalog.jsonb_build_object('type', p_target_type, 'id', p_target),
    'decision', 'allow', 'correlation_id', p_correlation)
$$;
REVOKE ALL ON FUNCTION pool.audit_event(uuid, text, uuid, text, text, uuid, text) FROM PUBLIC;

-- Single-use, identity-bound redemption (ROOM-02, E09). Succeeds only if the
-- token hash exists, the invitation is unredeemed and unexpired, the redeeming
-- subject's VERIFIED email equals the invited address, any existing membership
-- of the subject in that tenant is active, and (if the room requires it) the NDA
-- was accepted. Every failure up to the identity check returns zero rows (no
-- oracle for unknown/expired/used/wrong identity); 'nda_required' is returned
-- only to the rightful invitee and does not consume the invitation.
-- On success, atomically: invitation redeemed, guest membership (if none), room
-- grant {metadata, view}, NDA acceptance, audit events in bb.outbox.
--
-- The function scopes itself to the tenant named by the token index, with a
-- token bound to this backend and transaction exactly as Scoper.InTenant does.
-- The scope is set inside a sub-block: on error the sub-transaction rollback
-- reverts it, on normal exit the caller's previous scope is restored explicitly.
-- (A "SET bb.scope" function clause would be cleaner but needs superuser.)
CREATE FUNCTION pool.redeem_invitation(p_token_sha256 bytea, p_subject uuid, p_email text,
                                       p_email_verified boolean, p_nda_accepted boolean, p_correlation text)
  RETURNS TABLE (r_status text, r_tenant uuid, r_room uuid, r_membership uuid, r_invitation uuid)
  LANGUAGE plpgsql VOLATILE SECURITY DEFINER
  SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  prev  pg_catalog.text := COALESCE(pg_catalog.current_setting('bb.scope', true), '');
  idx   pool.invitation_tokens%ROWTYPE;
  inv   bb.invitations%ROWTYPE;
  k     pg_catalog.bytea;
  msg   pg_catalog.text;
  mem   bb.memberships%ROWTYPE;
  nda   pg_catalog.bool;
BEGIN
  IF p_token_sha256 IS NULL OR pg_catalog.length(p_token_sha256) <> 32 OR p_subject IS NULL
     OR p_email IS NULL OR pg_catalog.length(p_email) > 320 OR p_email_verified IS NOT TRUE
     OR p_correlation IS NULL OR p_correlation !~ '^[0-9a-f]{32}$' THEN
    RETURN;
  END IF;
  SELECT * INTO idx FROM pool.invitation_tokens t WHERE t.token_sha256 = p_token_sha256;
  IF NOT FOUND THEN
    RETURN;
  END IF;
  SELECT sk.key INTO k FROM bb.scope_key sk WHERE sk.id = 1;
  IF k IS NULL THEN
    RETURN;
  END IF;

  <<scoped>>
  BEGIN
    msg := idx.tenant_id::pg_catalog.text || '.' || (extract(epoch FROM pg_catalog.now())::pg_catalog.int8 + 30)::pg_catalog.text
           || '.' || pg_catalog.pg_backend_pid()::pg_catalog.text
           || '.' || (extract(epoch FROM pg_catalog.transaction_timestamp()) * 1000000)::pg_catalog.int8::pg_catalog.text;
    PERFORM pg_catalog.set_config('bb.scope',
      msg || '.' || pg_catalog.encode(public.hmac(pg_catalog.convert_to(msg, 'UTF8'), k, 'sha256'), 'hex'), true);

    SELECT * INTO inv FROM bb.invitations i
     WHERE i.id = idx.invitation_id AND i.token_sha256 = p_token_sha256
       AND i.redeemed_at IS NULL AND i.expires_at > pg_catalog.now()
       AND pg_catalog.lower(i.invited_email) = pg_catalog.lower(p_email)
     FOR UPDATE;
    IF NOT FOUND THEN
      EXIT scoped;
    END IF;
    SELECT * INTO mem FROM bb.memberships m WHERE m.subject_id = p_subject FOR UPDATE;
    IF FOUND AND mem.status <> 'active' THEN
      EXIT scoped;
    END IF;
    SELECT rm.nda_required INTO nda FROM pool.room_meta rm WHERE rm.room_id = inv.room_id;
    IF nda IS NOT FALSE AND p_nda_accepted IS NOT TRUE THEN
      r_status := 'nda_required';
      EXIT scoped;
    END IF;

    UPDATE bb.invitations SET redeemed_by = p_subject, redeemed_at = pg_catalog.now() WHERE id = inv.id;
    IF mem.id IS NULL THEN
      INSERT INTO bb.memberships(tenant_id, subject_id, role) VALUES (inv.tenant_id, p_subject, 'guest')
      RETURNING * INTO mem;
      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
      VALUES (inv.tenant_id, 'audit.event',
              pool.audit_event(inv.tenant_id, 'guest', mem.id, 'membership.create', 'membership', mem.id, p_correlation),
              'membership.create:' || mem.id::pg_catalog.text);
    END IF;
    INSERT INTO bb.grants(tenant_id, room_id, membership_id, actions)
    VALUES (inv.tenant_id, inv.room_id, mem.id, ARRAY['metadata', 'view']);
    IF nda IS NOT FALSE THEN
      INSERT INTO pool.nda_acceptances(tenant_id, room_id, membership_id, invitation_id)
      VALUES (inv.tenant_id, inv.room_id, mem.id, inv.id);
    END IF;
    INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)
    VALUES (inv.tenant_id, 'audit.event',
            pool.audit_event(inv.tenant_id, CASE WHEN mem.role = 'guest' THEN 'guest' ELSE 'user' END, mem.id,
                             'invitation.redeem', 'invitation', inv.id, p_correlation),
            'invitation.redeem:' || inv.id::pg_catalog.text);
    r_status := 'ok'; r_tenant := inv.tenant_id; r_room := inv.room_id; r_membership := mem.id; r_invitation := inv.id;
  EXCEPTION WHEN OTHERS THEN
    RAISE; -- the sub-transaction rollback has already reverted bb.scope
  END scoped;

  PERFORM pg_catalog.set_config('bb.scope', prev, true);
  IF r_status IS NOT NULL THEN
    RETURN NEXT;
  END IF;
END $$;
REVOKE ALL ON FUNCTION pool.redeem_invitation(bytea, uuid, text, boolean, boolean, text) FROM PUBLIC;
