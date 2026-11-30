-- POLICY track: Security Supervisor state (ADR 0009, docs/security/supervisor.md).
-- Schema sup is separate from bb: the supervisor, enforcer, admin and auditor
-- roles get no privilege on bb.* (documents, keys, scope key). Every write goes
-- through a SECURITY DEFINER function below; roles get EXECUTE on their own
-- functions only (supervisor.Grant). Functions are revoked from PUBLIC.
--
-- Review round 1: the capability row is DERIVED FROM THE SIGNED TOKEN in SQL
-- (register_capability takes the token, not field values), the sensitive
-- operation list is known to the database, one approval request backs at most
-- one capability, audit chains are per tenant, and enforcer roles are bound to
-- tenants.

CREATE SCHEMA sup;
-- PUBLIC EXECUTE on new functions cannot be revoked per schema (ALTER DEFAULT
-- PRIVILEGES IN SCHEMA only adds to the global defaults). Every sup function is
-- revoked from PUBLIC explicitly below, and TestPGNoPublicExecuteInSup fails if a
-- later migration adds one that is not.

-- Closed operation vocabulary; MUST equal supervisor.operations (tested).
CREATE FUNCTION sup.operation_sensitive(p_op text) RETURNS boolean
  LANGUAGE sql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
  SELECT CASE
    WHEN p_op IN ('fs.read', 'fs.write', 'net.connect', 'secret.use') THEN false
    WHEN p_op IN ('fs.delete', 'secret.disclose', 'key.release', 'perm.change', 'share.external', 'deploy.prod',
                  'system.setting', 'file.transfer.sensitive', 'payment', 'software.install', 'mode.unrestricted') THEN true
    ELSE NULL END
$$;

-- Approver keys: written by the admin path only.
CREATE TABLE sup.approver_keys (
  tenant_id   uuid NOT NULL,
  key_id      text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  subject     text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
  public_key  bytea NOT NULL CHECK (length(public_key) = 32),
  created_at  timestamptz NOT NULL DEFAULT now(),
  revoked_at  timestamptz,
  PRIMARY KEY (tenant_id, key_id)
);

-- Which login role may act as the enforcement point of which tenant (admin path).
CREATE TABLE sup.enforcer_bindings (
  role_name  name NOT NULL,
  tenant_id  uuid NOT NULL,
  PRIMARY KEY (role_name, tenant_id)
);

CREATE TABLE sup.requests (
  id          uuid PRIMARY KEY,
  tenant_id   uuid NOT NULL,
  requester   text NOT NULL CHECK (length(requester) BETWEEN 1 AND 512),
  subject     text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
  op_digest   bytea NOT NULL CHECK (length(op_digest) = 32),
  expires_at  timestamptz NOT NULL,
  used_by     uuid UNIQUE, -- the one capability this approval became
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sup.capabilities (
  id            uuid PRIMARY KEY,
  tenant_id     uuid NOT NULL,
  subject       text NOT NULL,
  operation     text NOT NULL,
  op_digest     bytea NOT NULL CHECK (length(op_digest) = 32),
  token_sha256  bytea NOT NULL UNIQUE CHECK (length(token_sha256) = 32),
  nonce         bytea NOT NULL UNIQUE CHECK (length(nonce) = 16),
  max_uses      integer NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
  uses          integer NOT NULL DEFAULT 0,
  not_before    timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  request_id    uuid UNIQUE REFERENCES sup.requests(id), -- one approval request → at most one capability
  approver      text,
  issued_at     timestamptz NOT NULL, -- clock_timestamp() after the scope lock, not the issuer's claim
  revoked_at    timestamptz,
  CHECK (uses BETWEEN 0 AND max_uses),
  CHECK (expires_at > not_before),
  CHECK ((request_id IS NULL) = (approver IS NULL)),
  CHECK (sup.operation_sensitive(operation) IS NOT NULL),
  CHECK (NOT sup.operation_sensitive(operation) OR (request_id IS NOT NULL AND max_uses = 1))
);

-- Per-tenant and per-agent control rows. Ordering: consume/register take SHARED
-- transaction advisory locks per tenant and per (tenant, subject); revoke_all and
-- kill take them EXCLUSIVE. Heavyweight locks queue fairly (a waiting kill blocks
-- new consumers), unlike FOR SHARE row locks, which starved the kill under load.
-- Times compared across these functions are clock_timestamp() taken AFTER the lock.
CREATE TABLE sup.tenant_state (
  tenant_id       uuid PRIMARY KEY,
  revoked_before  timestamptz,
  killed_at       timestamptz
);
CREATE TABLE sup.agent_state (
  tenant_id       uuid NOT NULL,
  subject         text NOT NULL,
  revoked_before  timestamptz,
  killed_at       timestamptz,
  PRIMARY KEY (tenant_id, subject)
);

-- Append-only audit, one hash chain PER TENANT (a flood in one tenant does not
-- serialize another). hash = sha256(prev_hash || uuid_send(tenant) || int8send(seq) || payload).
-- Verified by a separate tool (cmd/bbauditverify) that needs SELECT only.
CREATE TABLE sup.audit (
  tenant_id  uuid NOT NULL,
  seq        bigint NOT NULL CHECK (seq >= 0),
  payload    bytea NOT NULL,
  prev_hash  bytea NOT NULL CHECK (length(prev_hash) = 32),
  hash       bytea NOT NULL CHECK (length(hash) = 32),
  PRIMARY KEY (tenant_id, seq)
);
CREATE FUNCTION sup.audit_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN RAISE EXCEPTION 'sup.audit is append-only' USING ERRCODE = 'BB409'; END $$;
CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON sup.audit
  FOR EACH ROW EXECUTE FUNCTION sup.audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON sup.audit
  FOR EACH STATEMENT EXECUTE FUNCTION sup.audit_immutable();

-- Internal lock helper (lock keys are hashes: a collision only adds serialization).
CREATE FUNCTION sup.lock_scope(p_tenant uuid, p_subject text, p_exclusive boolean)
  RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF current_setting('transaction_isolation') <> 'read committed' THEN
    RAISE EXCEPTION 'sup functions require READ COMMITTED (fresh snapshot after the lock)' USING ERRCODE = 'BB403';
  END IF;
  IF p_exclusive AND p_subject IS NULL THEN
    PERFORM pg_advisory_xact_lock(727291, hashtext(p_tenant::text));
    RETURN;
  END IF;
  PERFORM pg_advisory_xact_lock_shared(727291, hashtext(p_tenant::text));
  IF p_subject IS NOT NULL THEN
    IF p_exclusive THEN
      PERFORM pg_advisory_xact_lock(727292, hashtext(p_tenant::text || '/' || p_subject));
    ELSE
      PERFORM pg_advisory_xact_lock_shared(727292, hashtext(p_tenant::text || '/' || p_subject));
    END IF;
  END IF;
END $$;

-- Internal: not granted to any role. Always the LAST lock a transaction takes.
CREATE FUNCTION sup.audit_append(p_kind text, p_tenant uuid, p_cap uuid, p_subject text, p_detail jsonb)
  RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  s bigint; prev bytea; pl bytea;
BEGIN
  IF p_tenant IS NULL THEN
    RAISE EXCEPTION 'audit event without tenant' USING ERRCODE = 'BB403';
  END IF;
  PERFORM pg_advisory_xact_lock(727290, hashtext(p_tenant::text)); -- one writer per tenant chain
  SELECT a.seq, a.hash INTO s, prev FROM sup.audit a WHERE a.tenant_id = p_tenant ORDER BY a.seq DESC LIMIT 1;
  IF s IS NULL THEN
    s := 0; prev := decode(repeat('00', 32), 'hex');
  ELSE
    s := s + 1;
  END IF;
  pl := convert_to(jsonb_build_object('kind', p_kind, 'tenant', p_tenant, 'cap', p_cap, 'subject', p_subject,
          'db_role', session_user, 'at', clock_timestamp(), 'detail', COALESCE(p_detail, '{}'::jsonb))::text, 'UTF8');
  INSERT INTO sup.audit(tenant_id, seq, payload, prev_hash, hash)
    VALUES (p_tenant, s, pl, prev, sha256(prev || uuid_send(p_tenant) || int8send(s) || pl));
  RETURN s;
END $$;

-- Decodes "<prefix><base64url(payload)>.<base64url(sig)>" to the payload JSON.
-- It does NOT verify the signature (PostgreSQL has no Ed25519); enforcement
-- points do, and they refuse non-canonical payloads, so their view equals this one.
CREATE FUNCTION sup.token_payload(p_token text, p_prefix text) RETURNS jsonb
  LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  parts text[]; b text;
BEGIN
  IF p_token IS NULL OR length(p_token) > 16384 OR left(p_token, length(p_prefix)) <> p_prefix THEN
    RAISE EXCEPTION 'malformed token' USING ERRCODE = 'BB403';
  END IF;
  parts := string_to_array(substr(p_token, length(p_prefix) + 1), '.');
  IF array_length(parts, 1) <> 2 OR parts[1] !~ '^[A-Za-z0-9_-]+$' THEN
    RAISE EXCEPTION 'malformed token' USING ERRCODE = 'BB403';
  END IF;
  b := translate(parts[1], '-_', '+/');
  b := b || repeat('=', (4 - length(b) % 4) % 4);
  RETURN convert_from(decode(b, 'base64'), 'UTF8')::jsonb;
END $$;

-- ---- admin path (human administration; not the supervisor) ----
CREATE FUNCTION sup.register_approver(p_tenant uuid, p_key_id text, p_subject text, p_pub bytea)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO sup.approver_keys(tenant_id, key_id, subject, public_key) VALUES (p_tenant, p_key_id, p_subject, p_pub);
  PERFORM sup.audit_append('approver.register', p_tenant, NULL, p_subject,
    jsonb_build_object('key_id', p_key_id, 'public_key', encode(p_pub, 'hex')));
END $$;

CREATE FUNCTION sup.revoke_approver(p_tenant uuid, p_key_id text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE sup.approver_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE tenant_id = p_tenant AND key_id = p_key_id;
  PERFORM sup.audit_append('approver.revoke', p_tenant, NULL, NULL, jsonb_build_object('key_id', p_key_id));
END $$;

CREATE FUNCTION sup.bind_enforcer(p_role name, p_tenant uuid)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  INSERT INTO sup.enforcer_bindings(role_name, tenant_id) VALUES (p_role, p_tenant) ON CONFLICT DO NOTHING;
  PERFORM sup.audit_append('enforcer.bind', p_tenant, NULL, NULL, jsonb_build_object('role', p_role));
END $$;

-- Lifting a kill is admin-only; it does NOT revive capabilities issued before the kill.
CREATE FUNCTION sup.unkill(p_tenant uuid, p_subject text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, true);
  IF p_subject IS NULL THEN
    UPDATE sup.tenant_state SET killed_at = NULL WHERE tenant_id = p_tenant;
  ELSE
    UPDATE sup.agent_state SET killed_at = NULL WHERE tenant_id = p_tenant AND subject = p_subject;
  END IF;
  PERFORM sup.audit_append('unkill', p_tenant, NULL, p_subject, NULL);
END $$;

-- ---- supervisor path ----
CREATE FUNCTION sup.create_request(p_id uuid, p_tenant uuid, p_requester text, p_subject text, p_digest bytea, p_expires timestamptz)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF p_expires <= now() OR p_expires > now() + interval '1 hour' THEN
    RAISE EXCEPTION 'approval request expiry out of range' USING ERRCODE = 'BB403';
  END IF;
  INSERT INTO sup.requests(id, tenant_id, requester, subject, op_digest, expires_at)
    VALUES (p_id, p_tenant, p_requester, p_subject, p_digest, p_expires);
  PERFORM sup.audit_append('approval.request', p_tenant, NULL, p_subject,
    jsonb_build_object('request_id', p_id, 'requester', p_requester, 'op_digest', encode(p_digest, 'hex')));
END $$;

-- Registers the signed capability token. Every stored field is taken FROM THE
-- TOKEN, so the row cannot say something the token does not (max_uses, expiry,
-- operation, approval). Second layer behind the Go checks: a sensitive operation
-- needs an open, unexpired, unused request matching the embedded approval's
-- claims (request id, tenant, subject, digest, requester), a registered,
-- unrevoked approver key for the claimed approver, approver ≠ requester ≠ subject,
-- max_uses = 1 and expiry ≤ the approval's. The approval SIGNATURE is not
-- verifiable here; it is recorded in the audit and checked by bbauditverify.
CREATE FUNCTION sup.register_capability(p_token text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  c jsonb; a jsonb; ts sup.tenant_state; ag sup.agent_state; r sup.requests;
  v_id uuid; v_tenant uuid; v_sub text; v_op text; v_digest bytea; v_nonce bytea; v_max int;
  v_nbf timestamptz; v_exp timestamptz; v_req uuid; v_sens boolean; v_now timestamptz;
BEGIN
  c := sup.token_payload(p_token, 'bbcap1.');
  BEGIN
    v_id := (c->>'id')::uuid; v_tenant := (c->>'tenant')::uuid; v_sub := c->>'sub'; v_op := c->>'op';
    v_digest := decode(c->>'op_digest', 'hex'); v_nonce := decode(c->>'nonce', 'hex'); v_max := (c->>'max_uses')::int;
    v_nbf := to_timestamp((c->>'nbf')::bigint); v_exp := to_timestamp((c->>'exp')::bigint); v_req := (c->>'approval_ref')::uuid;
  EXCEPTION WHEN OTHERS THEN
    RAISE EXCEPTION 'malformed capability payload' USING ERRCODE = 'BB403';
  END;
  v_sens := sup.operation_sensitive(v_op);
  IF (c->>'v') IS DISTINCT FROM '1' OR v_id IS NULL OR v_tenant IS NULL OR v_sub IS NULL OR v_sens IS NULL
     OR length(v_digest) IS DISTINCT FROM 32 OR length(v_nonce) IS DISTINCT FROM 16 THEN
    RAISE EXCEPTION 'malformed capability payload' USING ERRCODE = 'BB403';
  END IF;
  PERFORM sup.lock_scope(v_tenant, v_sub, false);
  v_now := clock_timestamp(); -- after the lock: ordered against revoke_all / kill
  SELECT * INTO ts FROM sup.tenant_state WHERE tenant_id = v_tenant;
  SELECT * INTO ag FROM sup.agent_state WHERE tenant_id = v_tenant AND subject = v_sub;
  IF ts.killed_at IS NOT NULL OR ag.killed_at IS NOT NULL THEN
    RAISE EXCEPTION 'kill switch engaged' USING ERRCODE = 'BB403';
  END IF;
  IF v_exp <= v_now OR v_exp > v_now + interval '24 hours' THEN
    RAISE EXCEPTION 'capability expiry out of range' USING ERRCODE = 'BB403';
  END IF;
  IF NOT v_sens THEN
    IF v_req IS NOT NULL OR c ? 'approval' THEN
      RAISE EXCEPTION 'approval on a non-sensitive capability' USING ERRCODE = 'BB403';
    END IF;
  ELSE
    IF v_req IS NULL OR NOT (c ? 'approval') OR v_max <> 1 THEN
      RAISE EXCEPTION 'sensitive operation without a single-use approval' USING ERRCODE = 'BB403';
    END IF;
    a := sup.token_payload(c->>'approval', 'bbapr1.');
    SELECT * INTO r FROM sup.requests WHERE id = v_req FOR UPDATE;
    IF r.id IS NULL OR r.tenant_id <> v_tenant OR r.subject <> v_sub OR r.op_digest <> v_digest
       OR r.used_by IS NOT NULL OR r.expires_at <= v_now
       OR (a->>'request_id') IS DISTINCT FROM v_req::text OR (a->>'tenant') IS DISTINCT FROM v_tenant::text
       OR (a->>'sub') IS DISTINCT FROM v_sub OR (a->>'op_digest') IS DISTINCT FROM (c->>'op_digest')
       OR (a->>'requester') IS DISTINCT FROM r.requester
       OR (a->>'approver') IS NULL OR a->>'approver' = r.requester OR a->>'approver' = v_sub
       OR (a->>'exp') IS NULL OR v_exp > to_timestamp((a->>'exp')::bigint)
       OR NOT EXISTS (SELECT 1 FROM sup.approver_keys k WHERE k.tenant_id = v_tenant AND k.key_id = a->>'key_id'
                      AND k.subject = a->>'approver' AND k.revoked_at IS NULL) THEN
      RAISE EXCEPTION 'approval does not match an open request' USING ERRCODE = 'BB403';
    END IF;
    UPDATE sup.requests SET used_by = v_id WHERE id = v_req;
  END IF;
  INSERT INTO sup.capabilities(id, tenant_id, subject, operation, op_digest, token_sha256, nonce, max_uses,
      not_before, expires_at, request_id, approver, issued_at)
    VALUES (v_id, v_tenant, v_sub, v_op, v_digest, sha256(convert_to(p_token, 'UTF8')), v_nonce, v_max,
      v_nbf, v_exp, v_req, a->>'approver', v_now);
  -- audit last: the audit lock is always the last lock a transaction takes (no lock cycles)
  IF v_sens THEN
    -- 'approve' carries the approval token so bbauditverify can check its signature.
    PERFORM sup.audit_append('approve', v_tenant, v_id, v_sub,
      jsonb_build_object('request_id', v_req, 'approver', a->>'approver', 'key_id', a->>'key_id',
                         'op_digest', c->>'op_digest', 'approval', c->>'approval'));
  END IF;
  PERFORM sup.audit_append('issue', v_tenant, v_id, v_sub,
    jsonb_build_object('op', v_op, 'op_digest', c->>'op_digest', 'max_uses', v_max, 'exp', v_exp,
                       'token_sha256', encode(sha256(convert_to(p_token, 'UTF8')), 'hex')));
END $$;

CREATE FUNCTION sup.revoke_capability(p_tenant uuid, p_id uuid)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE sup.capabilities SET revoked_at = COALESCE(revoked_at, clock_timestamp()) WHERE id = p_id AND tenant_id = p_tenant;
  PERFORM sup.audit_append('revoke.capability', p_tenant, p_id, NULL, NULL);
END $$;

-- Revokes every capability of the subject (or of the whole tenant when p_subject
-- is NULL) whose registration committed before this call took its lock. Later
-- issuance is allowed again (unlike kill).
CREATE FUNCTION sup.revoke_all(p_tenant uuid, p_subject text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE t timestamptz;
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, true);
  t := clock_timestamp();
  IF p_subject IS NULL THEN
    INSERT INTO sup.tenant_state(tenant_id, revoked_before) VALUES (p_tenant, t)
      ON CONFLICT (tenant_id) DO UPDATE SET revoked_before = t;
  ELSE
    INSERT INTO sup.agent_state(tenant_id, subject, revoked_before) VALUES (p_tenant, p_subject, t)
      ON CONFLICT (tenant_id, subject) DO UPDATE SET revoked_before = t;
  END IF;
  PERFORM sup.audit_append(CASE WHEN p_subject IS NULL THEN 'revoke.tenant' ELSE 'revoke.subject' END, p_tenant, NULL, p_subject, NULL);
END $$;

-- Kill switch: revokes everything issued so far AND blocks issuance and use until an admin lifts it.
CREATE FUNCTION sup.kill(p_tenant uuid, p_subject text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE t timestamptz;
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, true);
  t := clock_timestamp();
  IF p_subject IS NULL THEN
    INSERT INTO sup.tenant_state(tenant_id, revoked_before, killed_at) VALUES (p_tenant, t, t)
      ON CONFLICT (tenant_id) DO UPDATE SET revoked_before = t, killed_at = t;
  ELSE
    INSERT INTO sup.agent_state(tenant_id, subject, revoked_before, killed_at) VALUES (p_tenant, p_subject, t, t)
      ON CONFLICT (tenant_id, subject) DO UPDATE SET revoked_before = t, killed_at = t;
  END IF;
  PERFORM sup.audit_append('kill', p_tenant, NULL, p_subject, NULL);
END $$;

-- ---- enforcement-point path (roles bound to tenants via sup.enforcer_bindings) ----
CREATE FUNCTION sup.require_enforcer(p_tenant uuid) RETURNS void
  LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM sup.enforcer_bindings b WHERE b.role_name = session_user AND b.tenant_id = p_tenant) THEN
    RAISE EXCEPTION 'enforcer role is not bound to this tenant' USING ERRCODE = 'BB403';
  END IF;
END $$;

CREATE FUNCTION sup.approver_key(p_tenant uuid, p_key_id text, OUT subject text, OUT public_key bytea)
  LANGUAGE plpgsql SECURITY DEFINER STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM sup.require_enforcer(p_tenant);
  SELECT k.subject, k.public_key INTO subject, public_key FROM sup.approver_keys k
    WHERE k.tenant_id = p_tenant AND k.key_id = p_key_id AND k.revoked_at IS NULL;
END $$;

-- One atomic step: every online check, then uses+1. p_token_sha is the hash of the
-- token the enforcement point verified; the row was derived from that same token.
-- Returns 'ok' or the refusal reason; both are audited in the same transaction.
CREATE FUNCTION sup.consume(p_id uuid, p_tenant uuid, p_subject text, p_operation text, p_approval_ref uuid,
    p_token_sha bytea, p_resource text)
  RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  ts sup.tenant_state; ag sup.agent_state; c sup.capabilities; reason text; v_now timestamptz;
BEGIN
  PERFORM sup.require_enforcer(p_tenant);
  PERFORM sup.lock_scope(p_tenant, p_subject, false);
  SELECT * INTO ts FROM sup.tenant_state WHERE tenant_id = p_tenant;
  SELECT * INTO ag FROM sup.agent_state WHERE tenant_id = p_tenant AND subject = p_subject;
  SELECT * INTO c FROM sup.capabilities WHERE id = p_id FOR UPDATE;
  v_now := clock_timestamp(); -- after the locks
  reason := CASE
    WHEN c.id IS NULL THEN 'unknown capability'
    WHEN c.tenant_id <> p_tenant THEN 'capability is for another tenant'
    WHEN c.subject <> p_subject THEN 'capability is for another subject'
    WHEN c.operation <> p_operation THEN 'operation mismatch'
    WHEN c.token_sha256 <> p_token_sha THEN 'token differs from the registered one'
    WHEN c.request_id IS DISTINCT FROM p_approval_ref THEN 'approval reference mismatch'
    WHEN sup.operation_sensitive(c.operation) AND c.request_id IS NULL THEN 'sensitive capability without approval'
    WHEN ts.killed_at IS NOT NULL THEN 'tenant kill switch'
    WHEN ag.killed_at IS NOT NULL THEN 'agent kill switch'
    WHEN c.revoked_at IS NOT NULL THEN 'capability revoked'
    WHEN ts.revoked_before IS NOT NULL AND c.issued_at <= ts.revoked_before THEN 'tenant capabilities revoked'
    WHEN ag.revoked_before IS NOT NULL AND c.issued_at <= ag.revoked_before THEN 'agent capabilities revoked'
    WHEN v_now < c.not_before - interval '30 seconds' THEN 'not yet valid' -- issuer/DB clock skew allowance (not_before only)
    WHEN v_now >= c.expires_at THEN 'expired'
    WHEN c.uses >= c.max_uses THEN 'already used (replay)'
    ELSE NULL END;
  IF reason IS NULL THEN
    UPDATE sup.capabilities SET uses = uses + 1 WHERE id = p_id;
    PERFORM sup.audit_append('consume', p_tenant, p_id, p_subject,
      jsonb_build_object('op', p_operation, 'resource', left(p_resource, 512), 'use', c.uses + 1));
    RETURN 'ok';
  END IF;
  PERFORM sup.audit_append('deny', p_tenant, p_id, p_subject,
    jsonb_build_object('op', left(p_operation, 64), 'resource', left(p_resource, 512), 'reason', reason));
  RETURN reason;
END $$;

-- Offline refusals of SIGNATURE-VERIFIED tokens (scope, digest, expiry) are audited
-- through this. Unauthenticated garbage is never written to the chain (Verifier).
CREATE FUNCTION sup.log_deny(p_tenant uuid, p_cap uuid, p_subject text, p_reason text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM sup.require_enforcer(p_tenant);
  PERFORM sup.audit_append('deny', p_tenant, p_cap, left(p_subject, 512), jsonb_build_object('reason', left(p_reason, 512)));
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sup FROM PUBLIC;
-- operation_sensitive is used in CHECK constraints and by the sensitivity cross-check test.
GRANT EXECUTE ON FUNCTION sup.operation_sensitive(text) TO PUBLIC;
