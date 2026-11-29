# Risk register

Likelihood/impact: L/M/H. Residual risks from master plan §Product contract are permanent entries.

| ID | Risk | L | I | Mitigation / control | Owner | Status |
|---|---|---|---|---|---|---|
| R-001 | Plaintext already viewed cannot be recalled after revocation | H | M | Short leases, watermark attribution, honest product copy | SEC | Accepted residual |
| R-002 | Physical camera capture of screen | H | M | Dynamic watermark (WATER-01); optional camera deterrence | SEC | Accepted residual |
| R-003 | Compromised endpoint or privileged insider | M | H | Managed-device tier, MDM/EDR guidance, audit | SEC | Accepted residual |
| R-004 | Screenshot prevention overclaimed in UI/sales | M | H | THREAT-03 tier labels; VIEW-04 publishes real pass/fail matrix | SEC/UX | Open |
| R-005 | Single human reviewer → no separation of duties | H | H | OPEN-002/003; AI review labelled as AI; external pentest before G4 | Product owner | Open |
| R-006 | Upstream candidate (OpenTDF etc.) fails a core invariant late | M | H | OSS-01/02 qualification before building on it; adapter boundary | ARCH | Open |
| R-007 | Integration tests can't run locally (disk) → reliance on mocks | H | M | OPEN-001; mocks never counted as integration evidence | OPS | Open |
| R-008 | Supply-chain compromise via dependency or action | M | H | SHA-pinned actions, go.sum, govulncheck, gitleaks, Dependabot; SUPPLY-* | OPS | Partially mitigated |
| R-009 | Newly released toolchains (rustc 1.100.1 released 2026-11-25) carry regressions | L | L | Pin; bump deliberately | OPS | Open |
