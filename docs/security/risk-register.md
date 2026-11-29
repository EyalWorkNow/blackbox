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
| R-010 | Exposure window after revocation: open or offline viewer keeps decrypting until lease expiry (T-015/T-016) | H | M | Bounded lease TTL, revoke push, no offline grace by default (POLICY-04); TTL number in OPEN-006 | SEC/BE | Open |
| R-011 | Parser/render 0-day in trusted-ingest or guest render worker → plaintext of other jobs/tenants (T-024) | M | H | Non-root, no network, seccomp, ephemeral scratch, one tenant per worker instance, job-scoped creds (INGEST-02); fuzzing (QA-02) | SEC/BE | Open |
| R-012 | Server-rendered / trusted-ingest modes expose plaintext to the server operator; no zero-knowledge (T-029) | H | M | Tenant opt-in, `server_plaintext` field, disclosure (INGEST-01, THREAT-03), audited support grants (ADMIN-04) | SEC/UX | Accepted residual (disclosed) |
| R-013 | Shared KAS key pair across SaaS tenants widens blast radius of KAS key compromise | M | H | Prefer per-tenant KAS keys or KMS-held KAS keys (CRYPTO-03); confirm feasibility in OSS-01 | SEC | Open |
| R-014 | SaaS provider operator holding both KMS admin and KAS host could decrypt tenant data (T-043) | L | H | Separation of KMS and KAS admin roles, JIT + audit (OPS-04), BYOK and on-prem options (CRYPTO-03) | SEC/OPS | Open |
| R-015 | Devices without TPM hold copyable software keys; device binding weak (T-006) | M | M | `desktop_unattested` tier, policy `min_view_tier` (DEVICE-01, THREAT-03) | SEC/DESK | Open |
| R-016 | Dual approval cannot be satisfied with a single human on provider side (OPEN-002/003) or in single-admin tenants | H | H | Operations unavailable rather than bypassed; second custodian required at onboarding (ADMIN-02); staffing decision | Product owner | Open |
| R-017 | Single-device recovery path abused by social engineering (T-063) | M | H | Custodian quorum, delay, notifications, recovery authorises only one enrollment (DEVICE-04) | SEC | Open |
| R-018 | Release signing key compromise → malicious update to all desktops/clusters (T-052) | L | H | HSM/keyless CI signing, dual control, trust revocation procedure (SUPPLY-02/04) | OPS/SEC | Open |
| R-019 | Restore from backup resurrects revoked grants/devices or purged data (T-048) | M | H | Revocation journal in separate append-only sink replayed before traffic (DATA-04, OPS-02); E13 | OPS/SEC | Open |
| R-020 | Metadata leakage via search snippets, facets, counts, filenames, error differences (T-023) | M | M | Authorization before aggregation, generic not-found, metadata-only default (POOL-03, API-01) | BE | Open |
| R-021 | Stolen refresh token usable until rotation reuse is detected (T-037) | M | M | Rotation + family revocation, OS vault, membership-removal revocation (IAM-03) | SEC | Open |
| R-022 | Malware scanning has signature gaps; scanner (ClamAV, GPL-2.0) must run as separate process (T-026) | H | M | Quarantine-until-scan, fail closed, record scanner version, never claim "safe" (INGEST-03, THREAT-03 MR-6) | BE/SEC | Accepted residual (partial) |
| R-023 | Container manifest may carry plaintext metadata (KAS URL, policy identifiers) visible to anyone with the ciphertext | M | L | Minimise manifest fields, no filenames/classification labels in clear unless required (CRYPTO-01); confirm in OSS-01 | SEC | Open |
| R-024 | Threat model relies on unconfirmed upstream behaviour (OpenTDF wrap/rewrap/policy binding, Keycloak token rotation, Windows capture exclusion) | M | H | Each marked "confirm OSS-01/03"; threat rows re-reviewed after qualification (OSS-01..03, VIEW-04) | SEC/ARCH | Open |
| R-025 | Malicious tenant admin can read and exfiltrate own tenant's content (data controller) (T-041) | M | M | Attribution via audit admins cannot alter; dual approval only for destructive acts (AUDIT-02, abuse-and-recovery §3) | Tenant | Accepted residual |
| R-026 | Threat model and tier definitions are AI-authored without human SEC review (OPEN-003) | H | H | Mark AI_AUTHORED; human SEC review before G0 | Product owner | Open |
| R-027 | OpenTDF patent exposure: licence has no patent grant (OPEN-008) | M | H | Counsel opinion before G1; adapter boundary + Tink/KMS fallback | Product owner | Open |
| R-028 | Repository is public: threat model, architecture and gaps are visible to attackers before controls exist | H | M | No secrets/customer data in repo (gitleaks + push protection); security by design not obscurity; reconsider visibility before customer pilots | Product owner | Accepted (owner decision) |
