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

RANK = {"allow": 0, "review": 1, "deny": 2}

def leaf(lic):
    lic = lic.rstrip("+")
    if lic in ALLOW:
        return "allow"
    if DENY.match(lic) and not lic.upper().startswith("LGPL"):
        return "deny"
    return "review"

def verdict(expr):
    """SPDX license expression -> allow|review|deny.
    Grammar (SPDX 2.3 Annex D): or := and ("OR" and)* ; and := with ("AND" with)* ;
    with := atom ["WITH" exception] ; atom := license | "(" or ")". AND binds tighter than OR.
    OR: the most permissive alternative wins; AND: the most restrictive part wins.
    A WITH exception never relaxes the verdict of the license it modifies. Malformed -> review."""
    toks = re.findall(r"\(|\)|[^\s()]+", expr)
    pos = 0
    def peek():
        return toks[pos] if pos < len(toks) else None
    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]
    def p_or():
        vs = [p_and()]
        while peek() is not None and peek().upper() == "OR":
            take(); vs.append(p_and())
        return min(vs, key=RANK.get)
    def p_and():
        vs = [p_with()]
        while peek() is not None and peek().upper() == "AND":
            take(); vs.append(p_with())
        return max(vs, key=RANK.get)
    def p_with():
        v = p_atom()
        if peek() is not None and peek().upper() == "WITH":
            take()
            if peek() in (None, "(", ")"):
                raise ValueError("WITH without exception")
            take()
        return v
    def p_atom():
        t = peek()
        if t is None or t == ")" or t.upper() in ("AND", "OR", "WITH"):
            raise ValueError("unexpected token %r" % t)
        take()
        if t == "(":
            v = p_or()
            if take() != ")":
                raise ValueError("unbalanced parentheses")
            return v
        return leaf(t)
    try:
        v = p_or()
        if pos != len(toks):
            raise ValueError("trailing tokens")
        return v
    except (ValueError, IndexError):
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

def component_verdict(c):
    # Every declared and detected license applies: the MOST restrictive one decides.
    ls = licenses(c)
    return ("review" if not ls else max((verdict(x) for x in ls), key=RANK.get)), ls

def main(paths):
    deny = review = total = 0
    for path in paths:
        with open(path) as f:
            bom = json.load(f)
        for c in walk(bom.get("components", [])):
            name = c.get("purl") or c.get("name", "?")
            if OWN in name:
                continue
            total += 1
            v, ls = component_verdict(c)
            if v == "deny":
                deny += 1
                print(f"DENY   {path}: {name} {ls}")
            elif v == "review":
                review += 1
                print(f"REVIEW {path}: {name} {ls or 'no license detected'}")
    print(f"license check: {total} components, {deny} denied, {review} need review")
    return 1 if deny else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
