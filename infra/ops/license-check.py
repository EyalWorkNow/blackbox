"""License policy check over CycloneDX SBOMs (docs/ops/supply-chain.md §License).

Usage: python3 -I infra/ops/license-check.py <sbom.cdx.json>...
  DENY   (exit 1): strong copyleft / source-available terms that conflict with commercial
         closed distribution: GPL, AGPL, SSPL, BUSL, Elastic, Commons Clause.
  REVIEW (printed, exit 0): no license detected, LGPL, or anything not on the allow list.
         These need a human decision (docs/legal/); the script never waives them.
Expressions: "A OR B" passes if any alternative passes, "A AND B" only if all do.
This is an automated aid, not legal advice; detection relies on the SBOM generators.
"""
import json, re, sys

ALLOW = {"MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "0BSD", "Zlib", "CC0-1.0",
         "Unlicense", "BlueOak-1.0.0", "Unicode-3.0", "Unicode-DFS-2016", "BSL-1.0", "MPL-2.0", "CDLA-Permissive-2.0"}
DENY = re.compile(r"^(A?GPL|SSPL|BUSL|Elastic|Commons-Clause)", re.I)
OWN = "github.com/EyalWorkNow/blackbox"

def verdict(expr):
    expr = re.sub(r"\s+WITH\s+[\w.-]+", "", expr.strip().strip("()"))
    if " OR " in expr:
        vs = [verdict(e) for e in expr.split(" OR ")]
        return "allow" if "allow" in vs else ("review" if "review" in vs else "deny")
    if " AND " in expr:
        vs = [verdict(e) for e in expr.split(" AND ")]
        return "deny" if "deny" in vs else ("review" if "review" in vs else "allow")
    if expr in ALLOW:
        return "allow"
    if DENY.match(expr) and not expr.upper().startswith("LGPL"):
        return "deny"
    return "review"

def licenses(c):
    out = []
    for l in c.get("licenses", []) + c.get("evidence", {}).get("licenses", []):
        lic = l.get("license", {})
        v = l.get("expression") or lic.get("id") or lic.get("name")
        if v:
            out.append(v)
    return out

def walk(cs):
    for c in cs:
        yield c
        yield from walk(c.get("components", []))

deny = review = total = 0
for path in sys.argv[1:]:
    with open(path) as f:
        bom = json.load(f)
    for c in walk(bom.get("components", [])):
        name = c.get("purl") or c.get("name", "?")
        if OWN in name:
            continue
        total += 1
        ls = licenses(c)
        v = "review" if not ls else min((verdict(x) for x in ls), key=["allow", "review", "deny"].index)
        if v == "deny":
            deny += 1
            print(f"DENY   {path}: {name} {ls}")
        elif v == "review":
            review += 1
            print(f"REVIEW {path}: {name} {ls or 'no license detected'}")
print(f"license check: {total} components, {deny} denied, {review} need review")
sys.exit(1 if deny else 0)
