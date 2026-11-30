#!/usr/bin/env python3
"""Mutations for the web-app routes and the web-app server (workstream D UI).
Each mutation breaks one protection, runs its killing test, then restores the
file. KILLED = the test failed with the protection removed.
Usage: python3 -I infra/dev/datapool/mutations_ui.py <repo> [integration env from the Makefile]
Unit mutations need nothing; integration ones need BLACKBOX_TEST_PG_OWNER_DSN."""
import os, subprocess, sys

repo = sys.argv[1]
P = "services/control/internal/pool/manage.go"
W = "services/control/cmd/control/web.go"
U = "./services/control/internal/pool/"
C = "./services/control/cmd/control/"
IT = ["-tags", "integration", "-run", "TestPoolUIPurgeExpiryAndRoles"]
E2E = ["-tags", "integration", "-run", "TestDataPoolE2E"]
S = "services/control/internal/pool/security.go"
D = "services/control/internal/pool/dpop.go"
UP = "services/control/internal/pool/upload.go"
CAT = "services/control/internal/pool/catalog.go"
SV = "services/control/internal/pool/service.go"
UT = ["-tags", "integration", "-run", "TestPoolProtectedUpload|TestPoolUploadPurge|TestPoolUploadRecheck|TestPoolUploadStepUp"]
M = "services/control/internal/db/migrations/0202_sup_tenant_roles.sql"
DT = ["-tags", "integration", "-run", "TestPoolDPoP"]
MUT = [
    ("U1 account code MAC not checked", P, "|| !hmac.Equal([]byte(parts[2]), []byte(s.accountMAC(parts[0], parts[1])))", "", [U, "-run", "TestAccountCode"]),
    ("U2 CSV formula neutralisation dropped", P, 'strings.ContainsRune("=+-@\\t\\r", rune(v[0]))', "false", [U, "-run", "TestAuditCSV"]),
    ("U3 web CSP header dropped", W, 'h.Set("Content-Security-Policy", a.csp)', "_ = a.csp", [C, "-run", "TestWebApp"]),
    ("U4 web asset name allowlist dropped", W, "if !assetName.MatchString(name) {", "if false {", [C, "-run", "TestWebApp"]),
    ("U5 audit export open to every role", P, 'if !a.IsAdmin() && a.Role != "auditor" {', "if false {", [C] + IT),
    ("U6 admin may add admins (owner-only check dropped)", P, 'if in.Role == "admin" && a.Role != "owner" {', "if false {", [C] + IT),
    ("U7 LIKE metacharacters not escaped", "services/control/internal/pool/catalog.go", 'strings.NewReplacer(`\\`, `\\\\`, `%`, `\\%`, `_`, `\\_`).Replace(name)', "name", [C] + IT),
    ("U8 guest expiry may be lengthened (pre-check dropped)", P, "if x.Exp != nil && in.ExpiresAt.After(*x.Exp) {", "if false {", [C] + IT),
    ("D1 DPoP proof replay not checked", D, "if err := d.Replay.Use(p.Issuer+\"\\x00\"+p.Subject, p.JKT, jti, exp, now); err != nil {", "if false {", [C] + DT),
    ("D2 DPoP proof optional (stolen token alone accepted)", D, "\tproofs := r.Header.Values(\"DPoP\")\n", "\tproofs := r.Header.Values(\"DPoP\")\n\tif len(proofs) == 0 {\n\t\treturn nil\n\t}\n", [C] + DT),
    ("D3 DPoP key not bound to cnf.jkt (kascap.CheckProof)", "services/control/internal/kascap/kascap.go", "err != nil || wantJKT == \"\" || base64.RawURLEncoding.EncodeToString(tp) != wantJKT", "err != nil", [C] + DT),
    ("S4 step-up never required", "services/control/internal/pool/service.go", "\tif !a.stepUp {\n\t\treturn errStepUp\n\t}", "", [C] + IT),
    ("S5 SQL chain check always ok", M, "      ok := false; bad_seq := r.seq; RETURN;", "      NULL;", [C] + E2E),
    ("S6 startup check ignores role memberships", S, "\"role membership\": member,", "\"role membership\": false,", [C] + E2E),
    ("S7 startup check allows extra EXECUTE", S, "\t\t\tbad = append(bad, \"EXECUTE on \"+h)", "\t\t\t_ = h", [C] + E2E),
    ("S8 step-up challenge not in the DPoP scheme", "services/control/internal/pool/service.go", "\t\tc = \"DPoP\" + strings.TrimPrefix(c, \"Bearer\")", "\t\t_ = c", [C] + IT),
    ("P1 upload: policy tenant not checked", UP, "c.Tenant != a.TenantID || ", "", [C] + UT),
    ("P2 upload: policy asset not checked", UP, " || c.Asset != asset {", " {", [C] + UT),
    ("P3 upload: KAS allowlist ignored", UP, "tdfcheck.ValidateContainer(f, size, cfg.KASURLs)", "tdfcheck.ValidateContainer(f, size, append(cfg.KASURLs, \"https://evil.example/kas\"))", [C] + UT),
    ("P4 upload: another admin's reservation accepted", UP, "if uploader != a.MembershipID || !live {", "if !live {", [C] + UT),
    ("P5 upload: size/hash not checked", UP, "if err != nil || n != u.size || !bytes.Equal(h.Sum(nil), u.sum) {", "if err != nil {", [C] + UT),
    ("P6 download: no access decision for non-admins", UP, "\tif !a.IsAdmin() {\n\t\tok, err := s.Life.AccessAllowedAsTx", "\tif false {\n\t\tok, err := s.Life.AccessAllowedAsTx", [C] + UT),
    ("P7 upload: workspace ingestion mode not checked", UP, "if lifecycle != \"active\" || mode != \"opaque\" {", "if lifecycle != \"active\" {", [C] + UT),
    ("P9 failed upload leaves its stored object", UP, "\ta.fx.onFail = append(a.fx.onFail, func() {", "\t_ = append(a.fx.onFail, func() {", [C] + UT),
    ("P10 reaper disabled", UP, "\tif err := s.reapUploads(ctx, tx, a, cfg); err != nil {", "\tif err := error(nil); err != nil {", [C] + UT),
    ("H1 zip must start at offset 0 (polyglot)", UP, "!bytes.Equal(head, []byte(\"PK\\x03\\x04\"))", "false", [C] + UT),
    ("H2 zip comment allowed", UP, " || zr.Comment != \"\"", "", [C] + UT),
    ("H3 plaintext-payload heuristics skipped", UP, "\tif err := checkCiphertext(f, size); err != nil {", "\tif false {", [C] + UT),
    ("H4 any client may reserve", UP, "\tif !cfg.clientAllowed(a.AZP) {\n\t\treturn errDenied // uploads come", "\tif false {\n\t\treturn errDenied // uploads come", [C] + UT),
    ("H5 second PUT on a claimed reservation", UP, "if state != \"reserved\" || published", "if published", [C] + UT),
    ("H6 stored key differs from bb.purge_target", UP, "func objectPath(tenant, key string) string { return tenant + \"/\" + key }", "func objectPath(tenant, key string) string { return \"t/\" + tenant + \"/\" + key + \".blackbox\" }", [C] + UT),
    ("H7 open reservations not capped", UP, "\tif open >= maxOpen {", "\tif false {", [C] + UT),
    ("H8 one admin may take every upload slot", UP, "busy >= limit || mine >= max(1, limit/2)", "busy >= limit", [C] + UT),
    ("H9 step-up freshness not re-judged at publish", SV, "\t\t\tstrong = s.actionStepUp().Satisfied(p, time.Now())\n", "", [C] + UT),
    ("H10 guest catalog without the access decision", CAT, "\t\tif allowed {\n\t\t\tok = append(ok, id)", "\t\tif allowed || true {\n\t\t\tok = append(ok, id)", [C] + UT),
    ("H11 claim-phase refusals not audited", SV, "\t\t\t\ts.auditDenial(ctx, rt, tid, claimer, r, err)\n", "", [C] + UT),
    ("H12 upload body failures not audited", SV, "\t\t\t\ts.auditRefusal(context.WithoutCancel(ctx), rt, tid, claimer, r, errCode(err))\n", "", [C] + UT),
    ("H13 member listing without can_open decision", CAT, "\t\tif open && !a.IsAdmin() {", "\t\tif false {", [C] + UT),
    ("R1 device relay without step-up", "services/control/internal/pool/devices_relay.go", "\tif err := requireStepUp(a); err != nil {\n\t\treturn err\n\t}\n\t// The call to the device authority", "\t// The call to the device authority", [C, "-tags", "integration", "-run", "TestPoolDeviceStateRelay"]),
    ("R2 device relay accepts bearer sessions", "services/control/internal/pool/devices_relay.go", "if scheme != \"DPoP\" || a.JKT == \"\" {", "if false {", [C, "-tags", "integration", "-run", "TestPoolDeviceStateRelay"]),
    ("R3 device relay for members", "services/control/internal/pool/devices_relay.go", "func (s *Service) setDeviceState(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {\n\tif err := requireAdmin(a); err != nil {\n\t\treturn err\n\t}", "func (s *Service) setDeviceState(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {", [C, "-tags", "integration", "-run", "TestPoolDeviceStateRelay"]),
    ("I1 ingestion mode for any role", CAT, "\tif a.Role != \"owner\" {\n\t\treturn errDenied\n\t}\n\tid, err := pathID(r, \"id\")", "\tid, err := pathID(r, \"id\")", [C, "-tags", "integration", "-run", "TestPoolIngestionModeAPI"]),
    ("I2 ingestion mode without step-up", CAT, "\tif err := requireStepUp(a); err != nil {\n\t\treturn err\n\t}\n\tvar old string", "\tvar old string", [C, "-tags", "integration", "-run", "TestPoolIngestionModeAPI"]),
    ("I4 back to scanned during an upload", "services/control/internal/db/migrations/0105_pool_ingestion_mode.sql", "  IF p_mode = 'scanned' AND EXISTS (", "  IF false AND EXISTS (", [C, "-tags", "integration", "-run", "TestPoolIngestionModeAPI"]),
    ("I5 stale claims block the switch", "services/control/internal/db/migrations/0105_pool_ingestion_mode.sql", "\n          AND u.claimed_at > pg_catalog.now() - pg_catalog.make_interval(secs => p_transfer_secs)) THEN", ") THEN", [C, "-tags", "integration", "-run", "TestPoolIngestionModeAPI"]),
    ("I6 no-op recorded as a change", CAT, "\tif old != in.Mode {\n\t\tresult = \"changed\"", "\tif true {\n\t\tresult = \"changed\"", [C, "-tags", "integration", "-run", "TestPoolIngestionModeAPI"]),
    ("U10 kill switch open to every role", S, "\tif err := requireAdmin(a); err != nil {\n\t\treturn err\n\t}\n\tvar in struct {\n\t\tSubject", "\tvar in struct {\n\t\tSubject", [C] + E2E),
    ("U11 account code expiry not checked", P, "if now.Unix() >= exp || time.Unix(exp, 0).Sub(now) > accountCodeTTL {", "if false {", [U, "-run", "TestAccountCode"]),
    ("S1 tenant_kill without tenant binding (SQL)", M, "  PERFORM sup.require_tenant_role(p_tenant, 'kill');\n", "", [C] + E2E),
]
only = os.environ.get("ONLY", "")
for name, f, old, new, args in MUT:
    if only and not name.startswith(only):
        continue
    path = os.path.join(repo, f)
    src = open(path).read()
    if src.count(old) != 1:
        print(f"{name}: ERROR pattern not found once"); continue
    open(path, "w").write(src.replace(old, new))
    try:
        d = subprocess.run(["git", "diff", "--stat", f], cwd=repo, capture_output=True, text=True).stdout.strip()
        r = subprocess.run(["go", "test", "-count=1", "-timeout", "30m"] + args, cwd=repo, capture_output=True, text=True)
        print(f"{name}: {'KILLED' if r.returncode != 0 else 'SURVIVED'} (diff: {d})", flush=True)
    finally:
        open(path, "w").write(src)
