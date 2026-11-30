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
MUT = [
    ("U1 account code MAC not checked", P, "!ok || !validUUID(sub) || !hmac.Equal([]byte(mac), []byte(s.accountMAC(sub)))", "!ok || !validUUID(sub)", [U, "-run", "TestAccountCode"]),
    ("U2 CSV formula neutralisation dropped", P, 'strings.ContainsRune("=+-@\\t\\r", rune(v[0]))', "false", [U, "-run", "TestAuditCSV"]),
    ("U3 web CSP header dropped", W, 'h.Set("Content-Security-Policy", a.csp)', "_ = a.csp", [C, "-run", "TestWebApp"]),
    ("U4 web asset name allowlist dropped", W, "if !assetName.MatchString(name) {", "if false {", [C, "-run", "TestWebApp"]),
    ("U5 audit export open to every role", P, 'if !a.IsAdmin() && a.Role != "auditor" {', "if false {", [C] + IT),
    ("U6 admin may add admins (owner-only check dropped)", P, 'if in.Role == "admin" && a.Role != "owner" {', "if false {", [C] + IT),
    ("U7 LIKE metacharacters not escaped", "services/control/internal/pool/catalog.go", 'strings.NewReplacer(`\\`, `\\\\`, `%`, `\\%`, `_`, `\\_`).Replace(name)', "name", [C] + IT),
    ("U8 guest expiry may be lengthened (pre-check dropped)", P, "if x.Exp != nil && in.ExpiresAt.After(*x.Exp) {", "if false {", [C] + IT),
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
