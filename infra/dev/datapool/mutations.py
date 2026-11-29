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
 ("M3 rate limiter never limits", C+"internal/pool/limit.go", '\tif b.tokens < 1 {\n\t\treturn false, time.Duration((1 - b.tokens) * float64(lim.Every))\n\t}\n\tb.tokens--', '\tb.tokens--'),
 ("M4 no deny audit for mutations", C+"internal/pool/service.go", '\tcode := errCode(cause)\n\tif rt.action', '\tcode := errCode(cause)\n\treturn\n\tif rt.action'),
 ("M5 no deny audit for redemptions (SQL)", C+"internal/db/migrations/0101_pool_lifecycle.sql", "      INSERT INTO bb.outbox(tenant_id, kind, payload, idem_key)\n      SELECT inv.tenant_id, 'audit.event', e, 'deny:' || (e ->> 'event_id')\n        FROM pool.audit_deny(inv.tenant_id, CASE WHEN mem.role IS NULL OR mem.role = 'guest' THEN 'guest' ELSE 'user' END,\n                             coalesce(mem.id, p_subject), 'invitation.redeem', 'invitation', inv.id, reason, p_correlation) e;\n", ''),
 ("M6 invitation not single-use (SQL)", C+"internal/db/migrations/0101_pool_lifecycle.sql", "      WHEN inv.redeemed_at IS NOT NULL THEN 'INVITATION_USED'\n", ''),
 ("M7 invitation never expires (SQL)", C+"internal/db/migrations/0101_pool_lifecycle.sql", "      WHEN inv.expires_at <= pg_catalog.now() THEN 'INVITATION_EXPIRED'\n", ''),
 ("M8 no fail-closed authz check", C+"internal/pool/service.go", '\t\t\t\tif !ready {\n\t\t\t\t\treturn db.ErrAuthzPending\n\t\t\t\t}\n', ''),
 ("M9 tombstone/restore not applied", C+"internal/pool/lifecycle.go", '\ta.track(kind, id, "")\n', ''),
 ("M10 retention floor not set", C+"internal/pool/catalog.go", '\ta.track(ledger.AssetRetention, id, micros(floor))\n', '\t_, _ = floor, ledger.AssetRetention\n'),
 ("M11 member removal not applied", C+"internal/pool/lifecycle.go", '\ta.track(ledger.MembershipState, id, "removed")\n', ''),
 ("M12 SQL ignores step-up (Go still challenges)", C+"internal/db/migrations/0101_pool_lifecycle.sql", "      WHEN p_strong_auth IS NOT TRUE THEN 'STEP_UP_REQUIRED'\n", ''),
 ("M13 membership-inactive check dropped (SQL)", C+"internal/db/migrations/0101_pool_lifecycle.sql", "      WHEN mem.id IS NOT NULL AND mem.status <> 'active' THEN 'MEMBERSHIP_INACTIVE'\n", ''),
 ("M15 redeem leaves its self-signed scope behind (SQL)", C+"internal/db/migrations/0101_pool_lifecycle.sql", "  PERFORM pg_catalog.set_config('bb.scope', prev, true);\n", ''),
 ("M14 admin check dropped on guest revoke", C+"internal/pool/lifecycle.go", 'func (s *Service) revokeGuest(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {\n\tif err := requireAdmin(a); err != nil {\n\t\treturn err\n\t}\n', 'func (s *Service) revokeGuest(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {\n'),
]
only = sys.argv[2:] 
for name, f, old, new in muts:
    if only and name.split()[0] not in only: continue
    src = open(f).read()
    assert src.count(old) == 1, (name, src.count(old))
    open(f, "w").write(src.replace(old, new))
    try:
        cmd = ["go", "test", "-count=1", "-tags", "integration", "-run", "TestDataPoolE2E|TestPoolRestore|TestPoolRedeemFunctionAdversarial|TestStepUp", "-timeout", "300s", "./services/control/cmd/control/", "./services/control/internal/auth/"]
        p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=600)
        out = p.stdout + p.stderr
        fails = [l.strip() for l in out.splitlines() if l.strip().startswith("--- FAIL")]
        status = "KILLED" if p.returncode != 0 and fails else ("SURVIVED" if p.returncode == 0 else "ERROR")
        print(f"{name}: {status} (exit {p.returncode})")
        for l in fails[:4]: print("   ", l)
        if status == "ERROR": print(out[-1500:])
    finally:
        open(f, "w").write(src)
