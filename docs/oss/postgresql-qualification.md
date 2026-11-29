# PostgreSQL qualification (OSS-03, database subset)

- Task: OSS-03 (database part). Feeds: DATA-01..04, INFRA-02/03, OPS-02.
- Status: **desk qualification only**, nothing deployed or tested here. Evidence goes in `docs/work/evidence/OSS-03.md` once the checks in §5 have run.
- Evidence date: all sources checked **2026-11-29** unless stated. "UNVERIFIED" marks unconfirmed claims.
- Engineering analysis, not legal advice.

## 1. Version to pin

| Major | Current minor | First release | EOL | Source |
|---|---|---|---|---|
| 19 | 19.0 | 2026-11-19 | 2031-11-19 | https://www.postgresql.org/support/versioning/ |
| 18 | 18.7 | 2025-09-25 | 2030-11-14 | same |
| 17 | 17.12 | 2024-09-26 | 2029-11-08 | same |
| 16 | 16.16 | 2023-09-14 | 2028-11-09 | same |

Upstream policy: 5 years of support per major; minor releases at least quarterly, plus out-of-band security releases (same source). The `REL_18_7` and `REL_19_0` tags exist in the mirror (`gh api repos/postgres/postgres/tags`).

**Recommendation: pin PostgreSQL 18, minimum 18.7**, and track minors (a minor upgrade is a binary swap and a restart).
- 18.7 contains the latest RLS-related security fixes (see §2).
- 19.0 is 10 days old. Wait for at least two minor releases and for 19 support in our HA operator, extension set and managed-cloud offering before moving. Re-evaluate at that point (expected 2027; date UNVERIFIED).
- SaaS: use the cloud provider's managed PostgreSQL on major 18 if it offers 18.7-equivalent patch levels (managed-service version availability is UNVERIFIED and must be checked for the chosen cloud).

**Licence:** PostgreSQL Licence ("Portions Copyright © 1996-2026, The PostgreSQL Global Development Group"), a permissive BSD/MIT-style licence. No copyleft, no friction for SaaS or on-prem redistribution beyond keeping the notice (https://www.postgresql.org/about/licence/). The GitHub API reports `NOASSERTION` only because the file is not a recognised SPDX template.

## 2. RLS maturity for our tenant-isolation approach

DATA-02 says: derive tenant from verified membership in the application; add RLS as **defence in depth** with a **non-bypass** application role. That is the right framing, and the evidence below supports it.

Documented semantics (https://www.postgresql.org/docs/18/ddl-rowsecurity.html):
- "Superusers and roles with the `BYPASSRLS` attribute always bypass the row security system."
- "Table owners normally bypass row security as well, though a table owner can choose to be subject to row security with ALTER TABLE ... FORCE ROW LEVEL SECURITY."
- With RLS enabled and no policy, "a default-deny policy is used".
- "Referential integrity checks … always bypass row security" — a covert-channel risk (e.g. probing another tenant's unique keys).
- Permissive policies combine with OR, restrictive with AND.

Recent RLS-relevant CVEs (https://www.postgresql.org/support/security/):

| CVE | Fixed in | Issue |
|---|---|---|
| CVE-2026-120154 | 18.7 / 17.12 / 16.16 / 15.20 | `INSERT ... ON CONFLICT` can read rows despite row security policies |
| CVE-2026-116311 | 18.7 / … | `DROP OWNED` can remove restrictive row security policies from non-owned tables |
| CVE-2026-116327 | 18.7 / … | security_barrier analysis can expose hidden values via indirect expressions |
| CVE-2026-16237 | 18.7 / … | `ON CONFLICT` bypasses auto-updatable view WHERE |
| CVE-2026-14666 | 18.6 / … | row security caching disregards role modifications |
| CVE-2024-10976 | 17.1 / … | RLS below subqueries disregards user-ID changes |

The CVE identifiers are copied as shown on the PostgreSQL security page on 2026-11-29; I did not cross-check them against the NVD (UNVERIFIED there).

Reading: RLS has been in core since 9.5 and is widely used, but bugs keep turning up in edge paths (ON CONFLICT, role changes, security barriers). That fits "defence in depth, never the only control", and requires fast minor-version patching.

Design rules this implies for DATA-01/02 (to be tested, not yet implemented):
1. Migrations run as an owner role. The application connects as a separate role that is `LOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`, and **not the table owner**. Also set `FORCE ROW LEVEL SECURITY` on every tenant table, so a future ownership mistake fails closed.
2. Tenant context: `SET LOCAL app.tenant_id = …` inside each transaction (works with transaction-mode pooling; plain `SET` does not). Policies use `current_setting('app.tenant_id', false)`, so a missing setting raises an error instead of matching NULL.
3. Use one `RESTRICTIVE` tenant policy per table (AND-combined) plus permissive role policies, so that adding a permissive policy later cannot widen tenant scope.
4. Every tenant table carries `tenant_id` in composite primary and foreign keys (DATA-01 acceptance: "tenant-scoped foreign keys"), so RI checks cannot cross tenants.
5. Watch for `ON CONFLICT`, views (`security_invoker = true`), `SECURITY DEFINER` functions and non-`LEAKPROOF` operators in policies. Each needs a two-tenant negative test (DATA-02 acceptance).
6. A CI check fails if any table in the tenant schema lacks RLS + FORCE, or if the app role gains BYPASSRLS.

## 3. HA for on-prem

| Option | Licence | Activity / latest | Supply chain | Fit |
|---|---|---|---|---|
| **CloudNativePG** (K8s operator) | Apache-2.0 | v1.30.2, 2026-11-17; active daily (`gh api repos/cloudnative-pg/cloudnative-pg`) | release has `checksums.txt.sig`, `sigstore.json`, per-artefact SBOM + `.sig` (`gh api …/releases/latest`) | matches the Helm-based on-prem profile; built-in streaming replication, failover, WAL archiving to S3 + PITR (feeds OPS-02) |
| **Patroni** | MIT | v4.1.5, 2026-08-12; repo active 2026-11-27 (`gh api repos/patroni/patroni`) | no release assets (source/PyPI) | for VM/bare-metal installs without Kubernetes; needs etcd/Consul + backup tooling (e.g. pgBackRest) assembled by us |

CloudNativePG security track record: 4 advisories in 2026, including two critical, all with fixed versions. GHSA-423p-g724-fr39 / CVE-2026-44477 (metrics exporter → superuser and OS RCE, fixed 1.28.3/1.29.1); GHSA-x8c2-3p4r-v9r6 / CVE-2026-55769 (privilege escalation, fixed 1.28.4/1.29.2); GHSA-w3gf-xc94-wvmj (cleartext passwords in `pg_stat_statements`); GHSA-7qwx-x8ff-3px9 (status-server endpoints relied on network isolation; fixed 1.30.0). Source: `gh api repos/cloudnative-pg/cloudnative-pg/security-advisories`. Pin **≥ 1.30.2**, restrict operator RBAC, and network-isolate instance-manager ports.

The CloudNativePG supported-releases page moved and returned empty content today; the supported K8s/PG version matrix is **UNVERIFIED** and must be checked before pinning.

**Recommendation**
- SaaS: managed PostgreSQL 18 (provider HA, PITR, encryption at rest with KMS). Fallback: CloudNativePG on our own Kubernetes.
- On-prem (Helm profile): **CloudNativePG ≥ 1.30.2 running PostgreSQL 18.7+**, 3 instances, synchronous replication for the control-plane database, WAL archive to the on-prem object store (bucket separate from customer ciphertext). Fallback for non-Kubernetes customers: Patroni + etcd + pgBackRest (more assembly; not in the first on-prem release unless a customer requires it).
- Revisit if: CloudNativePG has another critical advisory without a timely fix, if a customer segment mandates non-Kubernetes installs, or once PostgreSQL 19 reaches maturity (above).

## 4. Scores (0–5, desk judgement)

| Criterion | PostgreSQL 18 | CloudNativePG | Patroni |
|---|---|---|---|
| Functional completeness | 5 | 5 | 4 |
| Security architecture | 4 | 3 | 3 |
| Commercial licensing | 5 | 5 | 5 |
| Maintenance activity | 5 | 5 | 4 |
| Known vulnerabilities (handling) | 4 | 3 | ? (none published on GitHub) |
| Upstream test coverage | 5 | 4 | 4 |
| Documentation | 5 | 4 | 4 |
| Deployment maturity | 5 | 4 | 5 |
| Upgrade strategy | 4 (major = pg_upgrade/logical) | 4 | 3 |
| Supply-chain security | 3 (signed source tarballs/packages — UNVERIFIED today) | 5 | 2 |
| Integration complexity | 4 | 4 | 3 |
| Long-term maintenance cost | 4 | 4 | 3 |

## 5. Checks to produce evidence (not done in this task)

1. Integration test DB in INFRA-01 compose pinned to `postgres:18.7` by digest.
2. RLS harness: two tenants, app role without ownership/BYPASSRLS, and a negative test for each pattern in §2 (incl. `INSERT … ON CONFLICT`, view access, missing `app.tenant_id`).
3. CloudNativePG on kind: failover drill, PITR restore drill (OPS-02), verify cosign signatures of operator and operand images.
