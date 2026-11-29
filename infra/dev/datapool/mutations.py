"""DEV-ONLY mutation harness for the POOL security controls (workstream D).

Each mutation removes one control from the source, runs the integration tests
against the PostgreSQL named by BLACKBOX_TEST_PG_OWNER_DSN (+ S3 env, see the
Makefile integration target) and restores the file. KILLED = a test failed.
Usage: python3 -I infra/dev/datapool/mutations.py <repo-root> [M1 M2 ...]
"""
import subprocess, sys, os
root = sys.argv[1]
os.chdir(root)
env = dict(os.environ)
C = "services/control/"
muts = [
 ("M1 guest revoke not ledgered", C+"internal/pool/lifecycle.go", '\t\ta.track(ledger.GrantRevoke, g, "")\n', '\t\t_ = g\n'),
 ("M2 step-up always satisfied", C+"internal/auth/auth.go", 'func (s StepUp) Satisfied(p Principal, now time.Time) bool {\n', 'func (s StepUp) Satisfied(p Principal, now time.Time) bool {\n\treturn true\n'),
 ("M3 rate limiter never limits", C+"internal/pool/limit.go", '\treturn time.Duration(waitMS) * time.Millisecond, nil\n', '\treturn 0, nil\n'),
 ("M4 no deny audit for mutations", C+"internal/pool/service.go", '\tcode := errCode(cause)\n\tif rt.action', '\tcode := errCode(cause)\n\treturn\n\tif rt.action'),
 ("M5 no deny audit for redemptions (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)\n      SELECT inv.tenant_id, 'audit.event', e, 'deny:' || (e ->> 'event_id')\n        FROM pool.audit_deny(inv.tenant_id, CASE WHEN mem.role IS NULL OR mem.role = 'guest' THEN 'guest' ELSE 'user' END,\n                             coalesce(mem.id, who.subject), 'invitation.redeem', 'invitation', inv.id, reason, p_correlation) e;\n", ''),
 ("M6 invitation not single-use (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "      WHEN inv.redeemed_at IS NOT NULL THEN 'INVITATION_USED'\n", ''),
 ("M7 invitation never expires (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "      WHEN inv.expires_at <= pg_catalog.now() THEN 'INVITATION_EXPIRED'\n", ''),
 ("M8 no fail-closed authz check", C+"internal/pool/service.go", '\t\t\tif !ready {\n\t\t\t\treturn db.ErrAuthzPending\n\t\t\t}\n', ''),
 ("M9 tombstone/restore not applied", C+"internal/pool/lifecycle.go", '\ta.track(kind, id, "")\n', ''),
 ("M10 retention floor not set", C+"internal/pool/catalog.go", '\ta.track(ledger.AssetRetention, id, micros(floor))\n', '\t_, _ = floor, ledger.AssetRetention\n'),
 ("M11 member removal not applied", C+"internal/pool/lifecycle.go", '\ta.track(ledger.MembershipState, id, "removed")\n', ''),
 ("M12 SQL ignores step-up (Go still challenges)", C+"internal/db/migrations/0103_pool_review.sql", "      WHEN who.strong_auth IS NOT TRUE THEN 'STEP_UP_REQUIRED'\n", ''),
 ("M13 membership-inactive check dropped (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "      WHEN mem.id IS NOT NULL AND mem.status <> 'active' THEN 'MEMBERSHIP_INACTIVE'\n", ''),
 ("M15 redeem leaves its self-signed scope behind (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "  PERFORM pg_catalog.set_config('bb.scope', prev, true);\n", ''),
 ("M14 admin check dropped on guest revoke", C+"internal/pool/lifecycle.go", 'func (s *Service) revokeGuest(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {\n\tif err := requireAdmin(a); err != nil {\n\t\treturn err\n\t}\n', 'func (s *Service) revokeGuest(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {\n'),
 ("M16 R1 principal assertion MAC not checked (SQL)", C+"internal/db/migrations/0102_pool_principal_ratelimit.sql", "     <> pg_catalog.decode(p[9], 'hex') THEN\n    RETURN;\n", "     <> pg_catalog.decode(p[9], 'hex') THEN\n    NULL;\n"),
 ("M17 R1 principal assertion not bound to the transaction (SQL)", C+"internal/db/migrations/0102_pool_principal_ratelimit.sql", "    RETURN; -- signed for another transaction\n", "    NULL;\n"),
 ("M18 rate limiter per process (key salted per process)", C+"internal/pool/limit.go", [('var errBadLimit = errors.New("pool: invalid rate limit")\n', 'var errBadLimit = errors.New("pool: invalid rate limit")\n\nvar procSalt = strconv.FormatInt(time.Now().UnixNano(), 10)\n'), ('\th := sha256.Sum256([]byte("bb-ratelimit-v1\\x00" + key))\n', '\th := sha256.Sum256([]byte("bb-ratelimit-v1\\x00" + key + procSalt))\n')], None),
 ("M19 actor membership not share-locked", C+"internal/auth/membership.go", " AND m.status = 'active' FOR SHARE OF m`", " AND m.status = 'active'`"),
 ("M20 invitation revocation ignored (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "      WHEN EXISTS (SELECT 1 FROM pool.invitation_revocations x WHERE x.tenant_id = inv.tenant_id AND x.invitation_id = inv.id) THEN 'INVITATION_REVOKED'\n", ''),
 ("M21 closed room not checked (SQL)", C+"internal/db/migrations/0103_pool_review.sql", "      WHEN rstate IS DISTINCT FROM 'draft' AND rstate IS DISTINCT FROM 'published' THEN 'ROOM_CLOSED'\n", ''),
 ("M22 guest limiter not applied", C+"internal/pool/service.go", '\t\tif guest && s.limited(', '\t\tif guest && false && s.limited('),
 ("M23 redeem limiter fails open", C+"internal/pool/limit.go", '\tcase err != nil && l.FailOpen:\n', '\tcase err != nil:\n'),
 ("M24 tracked change not pre-checked/applied in the request tx (OpTx skipped)", C+"internal/pool/service.go", '\t\t\t\tif _, err := s.Life.OpTx(ctx, tx, tid, op.kind, op.target, op.detail); err != nil {\n', '\t\t\t\tif _, err := op.kind, error(nil); err != nil {\n'),
 ("M25 unledgered asset grant counts (created_seq filter dropped)", C+"internal/pool/catalog.go", "\t  AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL", "\t  AND g.revoked_at IS NULL"),
 ("M26 unledgered room grant counts (created_seq filter dropped in roomAccess)", C+"internal/pool/rooms.go", [("\t\t            AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) AND 'view' = ANY (g.actions)))))`,", "\t\t            AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) AND 'view' = ANY (g.actions)))))`,")], None),
 ("M27 auth-failure bucket checked before verification (valid tokens throttled)", C+"internal/pool/service.go", '\tp, err := s.Verifier.Verify(r.Context(), auth.BearerToken(r))\n', '\tif s.limited(w, r, "authfail|"+s.clientAddr(r), s.AuthFailPerAddr, false) {\n\t\treturn auth.Principal{}, "", false\n\t}\n\tp, err := s.Verifier.Verify(r.Context(), auth.BearerToken(r))\n'),
 ("M28 trusted proxies ignored", C+"internal/pool/limit.go", '\tif s.trusted(ip) {\n', '\tif false && s.trusted(ip) {\n'),
 ("M29 guest limiter inside the request transaction (second connection)", C+"internal/pool/service.go", [('\t\tif guest && s.limited(', '\t\tif guest && false && s.limited('), ('\t\t\tresp = &buffered{h: http.Header{}}\n', '\t\t\tif m.Role == "guest" {\n\t\t\t\tif _, err := s.limiter().Take(ctx, "guest|"+tid+"|"+sub+"|"+rt.pattern, s.GuestPerSubject, true); err != nil {\n\t\t\t\t\treturn fail(apierr.DependencyUnavailable)\n\t\t\t\t}\n\t\t\t}\n\t\t\tresp = &buffered{h: http.Header{}}\n')], None),
 ("M30 folder.create not audited", C+"internal/pool/catalog.go", '\tif err := audit(ctx, tx, a, "folder.create", "tenant", a.TenantID); err != nil {', '\tif err := error(nil); err != nil {'),
 ("M31 asset creation into a hidden dataset", C+"internal/pool/catalog.go", "FROM pool.datasets d WHERE d.id = $3 AND `+datasetVisible,", "FROM pool.datasets d WHERE d.id = $3 AND ($1::uuid IS NOT NULL OR $2::bool)`,"),
 ("M32 failed request's grant not abandoned", C+"internal/pool/service.go", '\t\t\ts.abandon(ctx, tid, fx.created, corrID(w))\n', ''),
 ("M33 migrate accepts a superuser owner", C+"cmd/control/datapool.go", '\tif super || bypass {\n', '\tif false && (super || bypass) {\n'),
 ("M34 runtime keeps UPDATE on bb.invitations", C+"internal/db/privileges_datapool.go", '"REVOKE UPDATE ON bb.invitations FROM "+r, ', ''),
]
only = sys.argv[2:] 
for name, f, old, new in muts:
    if only and name.split()[0] not in only: continue
    src = open(f).read()
    mut = src
    for o, n in (old if isinstance(old, list) else [(old, new)]):  # one or several (old, new) edits
        assert mut.count(o) == 1, (name, mut.count(o))
        mut = mut.replace(o, n)
    open(f, "w").write(mut)
    try:
        cmd = ["go", "test", "-count=1", "-tags", "integration", "-run", "TestDataPoolE2E|TestPoolRestore|TestPoolRedeemR1Adversarial|TestPoolRateLimiterDistributed|TestPoolLimiterFailsClosed|TestPoolRemovalOrdered|TestPoolConcurrency|TestPoolGrantWithoutLedgerEntryDenies|TestPoolFailedGrant|TestPoolScopeAndPrincipal|TestPoolAuthFailureLimit|TestPoolGuestLimiterDoesNot|TestMigrateRefuses|TestStepUp", "-timeout", "300s", "./services/control/cmd/control/", "./services/control/internal/auth/"]
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)
        out = p.stdout + p.stderr
        fails = [l.strip() for l in out.splitlines() if l.strip().startswith("--- FAIL")]
        status = "KILLED" if p.returncode != 0 and fails else ("SURVIVED" if p.returncode == 0 else "ERROR")
        print(f"{name}: {status} (exit {p.returncode})")
        for l in fails[:4]: print("   ", l)
        if status == "ERROR": print(out[-1500:])
    finally:
        open(f, "w").write(src)
