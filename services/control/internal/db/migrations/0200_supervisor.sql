-- POLICY track: Security Supervisor state (ADR 0009, docs/security/supervisor.md).
-- Schema sup is separate from bb: the supervisor, enforcer, admin and auditor
-- roles get no privilege on bb.* (documents, keys, scope key). Every write goes
-- through a SECURITY DEFINER function below; roles get EXECUTE on their own
-- functions only (supervisor.Grant). Functions are revoked from PUBLIC at the end.

CREATE SCHEMA sup;

-- Approver keys: written by the admin path only. The supervisor can read, never write.
CREATE TABLE sup.approver_keys (
  tenant_id   uuid NOT NULL,
  key_id      text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9._-]{1,64}$'),
  subject     text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
  public_key  bytea NOT NULL CHECK (length(public_key) = 32),
  created_at  timestamptz NOT NULL DEFAULT now(),
  revoked_at  timestamptz,
  PRIMARY KEY (tenant_id, key_id)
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
  token_sha256  bytea NOT NULL CHECK (length(token_sha256) = 32),
  nonce         bytea NOT NULL UNIQUE CHECK (length(nonce) = 16),
  max_uses      integer NOT NULL CHECK (max_uses BETWEEN 1 AND 1000),
  uses          integer NOT NULL DEFAULT 0,
  not_before    timestamptz NOT NULL,
  expires_at    timestamptz NOT NULL,
  request_id    uuid UNIQUE REFERENCES sup.requests(id),
  approver      text,
  issued_at     timestamptz NOT NULL DEFAULT now(), -- database clock, not the issuer's claim
  revoked_at    timestamptz,
  CHECK (uses BETWEEN 0 AND max_uses),
  CHECK (expires_at > not_before),
  CHECK ((request_id IS NULL) = (approver IS NULL))
);

-- Per-tenant and per-agent control rows. Ordering: consume/register take SHARED
-- transaction advisory locks per tenant and per (tenant, subject); revoke_all and
-- kill take them EXCLUSIVE. Heavyweight locks queue fairly (a waiting kill blocks
-- new consumers), unlike FOR SHARE row locks, which starved the kill under load.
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

-- Append-only, hash-chained audit. hash = sha256(prev_hash || int8send(seq) || payload).
-- Verified by a separate tool (cmd/bbauditverify) that needs SELECT only.
CREATE TABLE sup.audit (
  seq        bigint PRIMARY KEY CHECK (seq >= 0),
  payload    bytea NOT NULL,
  prev_hash  bytea NOT NULL CHECK (length(prev_hash) = 32),
  hash       bytea NOT NULL CHECK (length(hash) = 32)
);
CREATE FUNCTION sup.audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'sup.audit is append-only' USING ERRCODE = 'BB409'; END $$;
CREATE TRIGGER audit_immutable BEFORE UPDATE OR DELETE ON sup.audit
  FOR EACH ROW EXECUTE FUNCTION sup.audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON sup.audit
  FOR EACH STATEMENT EXECUTE FUNCTION sup.audit_immutable();

-- Internal lock helpers (lock keys are hashes: a collision only adds serialization).
CREATE FUNCTION sup.lock_scope(p_tenant uuid, p_subject text, p_exclusive boolean)
  RETURNS void LANGUAGE plpgsql SET search_path = pg_catalog AS $$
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

-- Internal: not granted to any role.
CREATE FUNCTION sup.audit_append(p_kind text, p_tenant uuid, p_cap uuid, p_subject text, p_detail jsonb)
  RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  s bigint; prev bytea; pl bytea;
BEGIN
  PERFORM pg_advisory_xact_lock(727290); -- one writer at a time; released at commit
  SELECT a.seq, a.hash INTO s, prev FROM sup.audit a ORDER BY a.seq DESC LIMIT 1;
  IF s IS NULL THEN
    s := 0; prev := decode(repeat('00', 32), 'hex');
  ELSE
    s := s + 1;
  END IF;
  pl := convert_to(jsonb_build_object('kind', p_kind, 'tenant', p_tenant, 'cap', p_cap, 'subject', p_subject,
          'db_role', session_user, 'at', clock_timestamp(), 'detail', COALESCE(p_detail, '{}'::jsonb))::text, 'UTF8');
  INSERT INTO sup.audit(seq, payload, prev_hash, hash) VALUES (s, pl, prev, sha256(prev || int8send(s) || pl));
  RETURN s;
END $$;

-- ---- admin path (human administration; not the supervisor) ----
CREATE FUNCTION sup.register_approver(p_tenant uuid, p_key_id text, p_subject text, p_pub bytea)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  INSERT INTO sup.approver_keys(tenant_id, key_id, subject, public_key) VALUES (p_tenant, p_key_id, p_subject, p_pub);
  PERFORM sup.audit_append('approver.register', p_tenant, NULL, p_subject, jsonb_build_object('key_id', p_key_id));
END $$;

CREATE FUNCTION sup.revoke_approver(p_tenant uuid, p_key_id text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE sup.approver_keys SET revoked_at = COALESCE(revoked_at, now()) WHERE tenant_id = p_tenant AND key_id = p_key_id;
  PERFORM sup.audit_append('approver.revoke', p_tenant, NULL, NULL, jsonb_build_object('key_id', p_key_id));
END $$;

-- Lifting a kill is admin-only; it does NOT revive capabilities issued before the kill.
CREATE FUNCTION sup.unkill(p_tenant uuid, p_subject text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_subject IS NULL THEN
    UPDATE sup.tenant_state SET killed_at = NULL WHERE tenant_id = p_tenant;
  ELSE
    UPDATE sup.agent_state SET killed_at = NULL WHERE tenant_id = p_tenant AND subject = p_subject;
  END IF;
  PERFORM sup.audit_append('unkill', p_tenant, NULL, p_subject, NULL);
END $$;

-- ---- supervisor path ----
CREATE FUNCTION sup.create_request(p_id uuid, p_tenant uuid, p_requester text, p_subject text, p_digest bytea, p_expires timestamptz)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  IF p_expires <= now() OR p_expires > now() + interval '1 hour' THEN
    RAISE EXCEPTION 'approval request expiry out of range' USING ERRCODE = 'BB403';
  END IF;
  INSERT INTO sup.requests(id, tenant_id, requester, subject, op_digest, expires_at)
    VALUES (p_id, p_tenant, p_requester, p_subject, p_digest, p_expires);
  PERFORM sup.audit_append('approval.request', p_tenant, NULL, p_subject,
    jsonb_build_object('request_id', p_id, 'requester', p_requester, 'op_digest', encode(p_digest, 'hex')));
END $$;

-- Second layer behind the Go checks: even a supervisor that skips them cannot
-- register an approved capability without a matching, unused, unexpired request
-- and a registered approver who is not the requester; nor anything under a kill.
CREATE FUNCTION sup.register_capability(p_id uuid, p_tenant uuid, p_subject text, p_operation text, p_digest bytea,
    p_token_sha bytea, p_nonce bytea, p_max_uses integer, p_nbf timestamptz, p_exp timestamptz,
    p_request uuid, p_approver text, p_key_id text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  ts sup.tenant_state; ag sup.agent_state; r sup.requests;
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, false);
  SELECT * INTO ts FROM sup.tenant_state WHERE tenant_id = p_tenant;
  SELECT * INTO ag FROM sup.agent_state WHERE tenant_id = p_tenant AND subject = p_subject;
  IF ts.killed_at IS NOT NULL OR ag.killed_at IS NOT NULL THEN
    RAISE EXCEPTION 'kill switch engaged' USING ERRCODE = 'BB403';
  END IF;
  IF p_exp <= now() OR p_exp > now() + interval '24 hours' THEN
    RAISE EXCEPTION 'capability expiry out of range' USING ERRCODE = 'BB403';
  END IF;
  IF p_request IS NOT NULL THEN
    SELECT * INTO r FROM sup.requests WHERE id = p_request FOR UPDATE;
    IF r.id IS NULL OR r.tenant_id <> p_tenant OR r.subject <> p_subject OR r.op_digest <> p_digest
       OR r.used_by IS NOT NULL OR r.expires_at <= now() OR p_max_uses <> 1
       OR p_approver IS NULL OR p_approver = r.requester OR p_approver = p_subject
       OR NOT EXISTS (SELECT 1 FROM sup.approver_keys k WHERE k.tenant_id = p_tenant AND k.key_id = p_key_id
                      AND k.subject = p_approver AND k.revoked_at IS NULL) THEN
      RAISE EXCEPTION 'approval does not match an open request' USING ERRCODE = 'BB403';
    END IF;
    UPDATE sup.requests SET used_by = p_id WHERE id = p_request;
  END IF;
  INSERT INTO sup.capabilities(id, tenant_id, subject, operation, op_digest, token_sha256, nonce, max_uses,
      not_before, expires_at, request_id, approver)
    VALUES (p_id, p_tenant, p_subject, p_operation, p_digest, p_token_sha, p_nonce, p_max_uses, p_nbf, p_exp, p_request, p_approver);
  -- audit last: the audit lock is always the last lock a transaction takes (no lock cycles)
  IF p_request IS NOT NULL THEN
    PERFORM sup.audit_append('approve', p_tenant, p_id, p_subject,
      jsonb_build_object('request_id', p_request, 'approver', p_approver, 'key_id', p_key_id, 'op_digest', encode(p_digest, 'hex')));
  END IF;
  PERFORM sup.audit_append('issue', p_tenant, p_id, p_subject,
    jsonb_build_object('op', p_operation, 'op_digest', encode(p_digest, 'hex'), 'max_uses', p_max_uses, 'exp', p_exp));
END $$;

CREATE FUNCTION sup.revoke_capability(p_tenant uuid, p_id uuid)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  UPDATE sup.capabilities SET revoked_at = COALESCE(revoked_at, now()) WHERE id = p_id AND tenant_id = p_tenant;
  PERFORM sup.audit_append('revoke.capability', p_tenant, p_id, NULL, NULL);
END $$;

-- Revokes every capability of the subject (or of the whole tenant when p_subject
-- is NULL) issued up to now. Later issuance is allowed again (unlike kill).
CREATE FUNCTION sup.revoke_all(p_tenant uuid, p_subject text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, true);
  IF p_subject IS NULL THEN
    INSERT INTO sup.tenant_state(tenant_id, revoked_before) VALUES (p_tenant, now())
      ON CONFLICT (tenant_id) DO UPDATE SET revoked_before = now();
  ELSE
    INSERT INTO sup.agent_state(tenant_id, subject, revoked_before) VALUES (p_tenant, p_subject, now())
      ON CONFLICT (tenant_id, subject) DO UPDATE SET revoked_before = now();
  END IF;
  PERFORM sup.audit_append(CASE WHEN p_subject IS NULL THEN 'revoke.tenant' ELSE 'revoke.subject' END, p_tenant, NULL, p_subject, NULL);
END $$;

-- Kill switch: revokes everything issued so far AND blocks issuance and use until an admin lifts it.
CREATE FUNCTION sup.kill(p_tenant uuid, p_subject text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, true);
  IF p_subject IS NULL THEN
    INSERT INTO sup.tenant_state(tenant_id, revoked_before, killed_at) VALUES (p_tenant, now(), now())
      ON CONFLICT (tenant_id) DO UPDATE SET revoked_before = now(), killed_at = now();
  ELSE
    INSERT INTO sup.agent_state(tenant_id, subject, revoked_before, killed_at) VALUES (p_tenant, p_subject, now(), now())
      ON CONFLICT (tenant_id, subject) DO UPDATE SET revoked_before = now(), killed_at = now();
  END IF;
  PERFORM sup.audit_append('kill', p_tenant, NULL, p_subject, NULL);
END $$;

-- ---- enforcement-point path ----
-- One atomic step: every online check, then uses+1. Returns 'ok' or the refusal
-- reason; both are audited in the same transaction.
CREATE FUNCTION sup.consume(p_id uuid, p_tenant uuid, p_subject text, p_operation text, p_digest bytea,
    p_token_sha bytea, p_resource text)
  RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
  ts sup.tenant_state; ag sup.agent_state; c sup.capabilities; reason text;
BEGIN
  PERFORM sup.lock_scope(p_tenant, p_subject, false);
  SELECT * INTO ts FROM sup.tenant_state WHERE tenant_id = p_tenant;
  SELECT * INTO ag FROM sup.agent_state WHERE tenant_id = p_tenant AND subject = p_subject;
  SELECT * INTO c FROM sup.capabilities WHERE id = p_id FOR UPDATE;
  reason := CASE
    WHEN c.id IS NULL THEN 'unknown capability'
    WHEN c.tenant_id <> p_tenant THEN 'capability is for another tenant'
    WHEN c.subject <> p_subject THEN 'capability is for another subject'
    WHEN c.operation <> p_operation OR c.op_digest <> p_digest THEN 'operation mismatch'
    WHEN c.token_sha256 <> p_token_sha THEN 'token differs from the registered one'
    WHEN ts.killed_at IS NOT NULL THEN 'tenant kill switch'
    WHEN ag.killed_at IS NOT NULL THEN 'agent kill switch'
    WHEN c.revoked_at IS NOT NULL THEN 'capability revoked'
    WHEN ts.revoked_before IS NOT NULL AND c.issued_at <= ts.revoked_before THEN 'tenant capabilities revoked'
    WHEN ag.revoked_before IS NOT NULL AND c.issued_at <= ag.revoked_before THEN 'agent capabilities revoked'
    WHEN now() < c.not_before - interval '30 seconds' THEN 'not yet valid' -- issuer/DB clock skew allowance (not_before only)
    WHEN now() >= c.expires_at THEN 'expired'
    WHEN c.uses >= c.max_uses THEN 'already used (replay)'
    ELSE NULL END;
  IF reason IS NULL THEN
    UPDATE sup.capabilities SET uses = uses + 1 WHERE id = p_id;
    PERFORM sup.audit_append('consume', p_tenant, p_id, p_subject,
      jsonb_build_object('op', p_operation, 'resource', p_resource, 'use', c.uses + 1));
    RETURN 'ok';
  END IF;
  PERFORM sup.audit_append('deny', p_tenant, p_id, p_subject,
    jsonb_build_object('op', p_operation, 'resource', p_resource, 'reason', reason));
  RETURN reason;
END $$;

-- Offline refusals (bad signature, scope, digest) are audited through this.
CREATE FUNCTION sup.log_deny(p_tenant uuid, p_cap uuid, p_subject text, p_reason text)
  RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
  PERFORM sup.audit_append('deny', p_tenant, p_cap, left(p_subject, 512), jsonb_build_object('reason', left(p_reason, 512)));
END $$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sup FROM PUBLIC;
