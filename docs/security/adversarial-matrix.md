# Adversarial verification matrix

- Status: **ADVERSARIAL_TESTED for the rows marked RUN below, at the code of `main` 42c0448 plus the tests added on branch `verify/adversarial-matrix`.** Written and run by an AI agent (workstream F). Not AI_REVIEWED by an independent agent, not HUMAN_REVIEWED.
- Date: 2026-11-30. Raw outputs: `docs/work/evidence/ADVERSARIAL.md`.
- Every "observed" line below is copied from a run made on 2026-11-30 for this document (local macOS arm64 host, Colima/Docker, PostgreSQL 18.7, RustFS 1.0.6, OpenBao 2.7.3, OpenTDF platform v0.31.0 dev stack). Host paths are shortened to `<tmp>`/`<home>`.
- A row marked **NOT RUN** cites a test that exists but was not executed here, or no test at all; it carries no verification weight.
- Out of scope everywhere: a **fully compromised authorized endpoint** (an attacker running code as the user on the user's own device, with the user's session and DPoP key). Such an attacker can do whatever the user may do, including decrypting every file the user is granted until revocation; no row below claims otherwise.

## How to reproduce (all rows)

```
# unit + gofmt/vet/staticcheck (root module) and the bbhelper module
make lint && make test
cd services/bbhelper && go test -count=1 -race ./...
# real PostgreSQL 18.7 + RustFS + OpenBao in throwaway loopback containers (own names/ports)
make integration IT=bb-f2-it IT_PG_PORT=57632 IT_S3_PORT=57634 IT_BAO_PORT=57636 IT_ARGS='-v'
# Secrets Broker against real OpenBao + PostgreSQL
make secrets-broker-it SB_IT=bb-f2-sb SB_BAO_PORT=57640 SB_PG_PORT=57641
# OpenTDF dev stack (KAS, Keycloak, gateway, control plane), isolated name/ports
BB_ENT_NAME=bb-f2 BB_ENT_PORT_BASE=576 BB_ENT_WAIT_ITER=600 bash infra/dev/opentdf/up.sh
source infra/dev/opentdf/.state/env
(cd services/bbhelper && go test -count=1 -tags ent -run TestAdversarialStorageAndOutage -v -timeout 30m ./enttest/)
BB_ENT_NAME=bb-f2 BB_ENT_PORT_BASE=576 BB_ENT_WAIT_ITER=600 make ent-demo     # TestEnterpriseDemo, clean stack (not re-run 2026-11-30)
```

New tests written for this matrix (all FAIL when the protection they name is removed; mutations in the evidence file):

| Test | File | What it attacks |
|---|---|---|
| `TestMaliciousContainerRefusedBeforeNetwork` | `services/bbhelper/adversarial_open_test.go` | 17 hostile `.blackbox` files (path tricks, zip bombs with honest and lying headers, deep JSON, foreign/near-miss KAS URLs, external payload, oversized and attribute-less policies, polyglot) |
| `TestAuthorizationOrKeyServiceUnavailableFailsClosed` | same file | capability endpoint 503/403/empty/4 MiB, KAS 503, unreachable, impersonated with an untrusted certificate |
| `TestAuditUnavailableWithholdsKeyRelease`, `TestCapabilityAuditIsBestEffort`, `TestAuthorizationServiceUnavailableFailsClosed`, `TestKeyServiceUnavailableFailsClosed` | `services/bbhelper/internal/gateway/gateway_adversarial_test.go` | gateway with a failing audit sink, failing re-check, failing upstream KAS |
| `TestAdversarialAuditUnavailable` | `services/control/cmd/control/adversarial_audit_integration_test.go` (tag `integration`) | Data Pool API with the audit store (bb.outbox) refusing writes, real PostgreSQL + ledger |
| `TestAdversarialStorageAndOutage` (**written, not run**: stack could not be provisioned) | `services/bbhelper/enttest/adversarial_test.go` (tag `ent`) | real OpenTDF stack: segment reorder/drop, manifest splice, segment-hash edit, assertion edit, mime-type edit, stale-version substitution, payload bomb; KAS stopped; control plane stopped |

## Summary

| # | Attacker | In threat model | Verdict at 42c0448 | Main residual |
|---|---|---|---|---|
| 1 | Unauthenticated external attacker | yes | RUN: refused at every tested entry point | DoS; Data Pool bearer tokens are not sender-constrained |
| 2 | Authenticated unauthorized user | yes | RUN: denied (KAS, Pool, rooms, broker, supervisor) | metadata/oracle via timing not tested |
| 3 | Malicious tenant admin | yes (within own tenant) | RUN: cannot cross tenants; can grant inside own tenant by design | admin reads every asset of its tenant; no dual control |
| 4 | Compromised application gateway | yes | RUN (demo G0-G8) | availability; re-check oracle for relayed capabilities; capability audit best-effort |
| 5 | Compromised agent | yes | RUN (sandbox, broker, supervisor) | kernel/VM escape; UDP if `--network` widened; Windows has no backend |
| 6 | Compromised desktop process | partly | RUN for the WebView/IPC boundary (CI); NOT protected for bbhelper/viewer process compromise | full endpoint compromise out of scope |
| 7 | Stolen encrypted file | yes | RUN: useless without an authorized identity | harvest-now-decrypt-later (RSA-2048/OAEP-SHA1 wrap, no PQ) |
| 8 | Stolen access token | yes | RUN for KAS path (DPoP-bound); Pool API token is a bearer token | Pool bearer replay until expiry |
| 9 | Replayed capability | yes | RUN: KAS capability, supervisor capability, broker capability | in-memory replay caches per process |
| 10 | Malicious uploaded document | partly | RUN for the container parser (new test); content rendering NOT tested | PDF renderer (WebView) attack surface |
| 11 | Compromised object storage | yes | NOT RUN here (ent test written, stack unavailable); recorded demo E6b/E6d/I3 | **stale version substitution not detected** (code reading); mime type unauthenticated (viewer refuses non-PDF) |
| 12 | Database rollback | yes | RUN: detected via ledger | — |
| 13 | Revocation-ledger rollback | yes | RUN: detected (gap → refuse) | — |
| 14 | Combined DB + ledger rollback | yes | RUN in `internal/db` only with the anchor; **anchor NOT wired in `cmd/control` and disabled in `bbkasdecide` dev** | window after newest checkpoint; wiring in progress |
| 15 | Privileged infrastructure operator | partly | RUN for DBA row edits and audit edits; NOT protected against an operator holding all keys | ledger writer credential and scope key are trust roots |
| 16 | Unavailable key service | yes | RUN: fail closed | availability |
| 17 | Unavailable authorization service | yes | RUN: fail closed | availability; 60 s capability lifetime at KAS |
| 18 | Unavailable audit service | yes | RUN: key release and privileged Pool changes fail closed | **denials and capability issuance are not stored while audit is down** |

---

## 1. Unauthenticated external attacker
- **Capabilities:** network access to every public endpoint (gateway, KAS port, control-plane API, Keycloak); can send arbitrary bytes, forge tokens with its own keys, replay captured traffic it can see; no account.
- **Assets at risk:** DEK shares, plaintext, Data Pool metadata, invitations, secrets.
- **Expected guarantee:** no key release, no metadata, no invitation redemption, no broker operation without a valid identity from the configured issuer.
- **Enforcement boundary:** `services/bbhelper/internal/gateway/gateway.go:(*Gateway).authenticate`/`rewrap`; `services/control/internal/kascap/kascap.go:(*Authority).verifyToken`, `checkProof`; KAS itself (trusts only the control-plane issuer, ADR-0011); `services/control/internal/auth/auth.go:(*Verifier).Verify` (Pool API); `services/control/internal/pool/service.go` (tenant from membership only); TLS trust pinned to one CA (`services/bbhelper/internal/devtls/devtls.go:ClientConfig`).
- **Tests:**
  - `TestEnterpriseDemo` steps 10a-10c, G0, G5, E3-E5 (`make ent-demo`). NOT re-run on 2026-11-30 (dev stack could not be provisioned, `ADVERSARIAL.md` §2.4); results recorded in `TDF-GW.md`.
  - `TestDataPoolE2E/authentication:_no,_garbage,_foreign-key_and_wrong-claim_tokens_are_AUTH_REQUIRED` (RUN, `make integration … -v`).
  - `TestAuthorizationOrKeyServiceUnavailableFailsClosed` "impersonated endpoint" (NEW, RUN): a network attacker presenting a certificate not from the trusted CA never receives the bearer token.
- **Observed:**
  - `--- PASS: TestDataPoolE2E/authentication:_no,_garbage,_foreign-key_and_wrong-claim_tokens_are_AUTH_REQUIRED`
  - `impersonated endpoint (untrusted certificate)    -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE bearer_reached_server=false`
- **Residual risk:** availability (no rate limit on the gateway; Pool has per-address failed-auth limits only); Data Pool access tokens are plain bearer tokens (no DPoP), see row 8; TLS 1.2 minimum (DOC-F-5).
- **Required mitigation:** gateway rate limiting and request quotas; DPoP or mTLS-bound tokens for the Pool API (IAM-03); TLS 1.3 minimum.
- **In threat model:** yes.

## 2. Authenticated unauthorized user
- **Capabilities:** a valid account (same or other tenant), its own DPoP key, a copy of a container it is not granted, the ability to edit that copy.
- **Assets:** other users' files, other tenants' metadata, room content, Q&A threads.
- **Expected guarantee:** decisions come from server-side grants recorded in the revocation ledger; a client cannot raise its own rights; policy edits break the KAS policy binding.
- **Enforcement boundary:** `services/control/cmd/bbkasdecide/main.go:capability` → `services/control/internal/db/lifecycle.go:(Lifecycle).AccessAllowedAs` → `ledgerPermits`; KAS policy binding (upstream `kas/access/rewrap.go`); PostgreSQL RLS (`migrations/0001_core.sql`, `0002_isolation_review_2.sql`) via `db.go:(Scoper).InTenant`; `pool.redeem_invitation` (`migrations/0103_pool_review.sql`).
- **Tests:** `TestEnterpriseDemo` E1, E2, I1-I6 (policy rewritten across tenants: KAS binding refuses); `TestTenantIsolation` (RUN); `TestDataPoolE2E` ("tenant comes from membership only", "two tenants…", "ROOM-04 guests cannot read other guests' private threads", "ROOM-02 a forwarded link alone grants no access") (RUN); `TestPoolRedeemR1Adversarial` (RUN); `TestGrantTampering` (RUN).
- **Observed:** `--- PASS: TestTenantIsolation`; `datapool_integration_test.go:1213: asset_meta       acme rows=6, globex own=1, foreign-visible-to-globex=0` (one line per pool table, all `foreign-visible-to-globex=0`); `--- PASS: TestPoolRedeemR1Adversarial`.
- **Residual risk:** response-timing and error-code oracles not measured; denial events are not stored while the audit store is down (row 18).
- **Required mitigation:** timing review of 403 vs 404 paths (not done).
- **In threat model:** yes.

## 3. Malicious tenant admin
- **Capabilities:** owner/admin role in tenant A; can create assets, grants, invitations and rooms in A; controls the `X-BB-Tenant` header; may also be a member of tenant B with a lower role.
- **Assets:** tenant B data; guests' private Q&A; revocation history; other tenants' metadata.
- **Expected guarantee:** an admin's powers end at its tenant; revocations and membership removals cannot be undone through the API; tracked changes go through the ledger.
- **Enforcement boundary:** `services/control/internal/pool/service.go` (tenant chosen only among the caller's memberships; actor ids from the authenticated membership); RLS + restrictive guards; `bb_app` has no UPDATE on tracked columns (`TestDataPoolE2E/POOL-01_revocation_removes_metadata_and_count` asserts 42501 for `UPDATE bb.grants SET revoked_at = NULL`); `ledgerPermits` (`removed` is permanent).
- **Tests:** `TestDataPoolE2E` subtests "POOL-01 two tenants: foreign catalog is invisible and unreferenceable", "membership removal is permanent: no access, no re-invitation", "ROOM-02 guest revocation is ledgered and ends room access at once" (RUN); `TestPoolScopeAndPrincipalAreNotInterchangeable` (RUN).
- **Observed:** `--- PASS: TestDataPoolE2E` (all 28 subtests PASS in the baseline run).
- **Residual risk:** inside its own tenant an admin can grant itself any asset and read all metadata (by design); there is no dual control for grant creation; an admin who is also a DBA is row 15.
- **Required mitigation:** dual approval for sensitive admin actions via the Security Supervisor (`sup` approvals exist but are not wired into the Pool API).
- **In threat model:** yes, limited to cross-tenant and irreversibility properties.

## 4. Compromised application gateway
- **Capabilities:** the gateway's mTLS client identity, all user traffic through it, direct network reach to KAS; no user DPoP private key, no control-plane capability key, no KAS key, no IdP key.
- **Assets:** DEK shares for every container it sees.
- **Expected guarantee (ADR-0011):** it obtains no DEK share; capabilities it relays are unusable without the user's key; replays fail.
- **Enforcement boundary:** `services/control/internal/kascap/kascap.go:(*Authority).verifyUser` (IdP signature, DPoP `htu`/`ath`/`jti`, azp allow-list), `bbkasdecide/main.go:capability` (gateway mTLS + end-user proof), KAS (capability `cnf.jkt` = user key, SRT signed by user key).
- **Tests:** `TestEnterpriseDemo` steps G0-G8, U, T5 (`make ent-demo`); unit `TestVerifyUserAdversarial`, `TestHandler` (RUN in `make test`).
- **Observed:** unit tests `ok …/internal/kascap`, `ok …/cmd/bbkasdecide` (RUN). Demo G0-G8: NOT re-run on 2026-11-30; recorded in `TDF-GW.md`.
- **Residual risk (ADR-0011 R1-R6):** availability; re-check oracle for capabilities it relayed; withholding/forwarding genuine requests; skipping its own re-check (a pre-revocation capability stays usable by its user ≤ 60 s at KAS); asset-less policies on the direct-KAS path. NEW (this matrix): the `key.capability` audit event is best-effort — `TestCapabilityAuditIsBestEffort` (NEW, RUN): `RESIDUAL: audit sink failing on the capability relay -> HTTP 200 (capability relayed), sink attempts 1`.
- **Required mitigation:** HSM/KMS capability key (CRYPTO-03); audit the capability in the control plane, not in the gateway.
- **In threat model:** yes.

## 5. Compromised agent
- **Capabilities:** arbitrary code inside the Protected Workspace sandbox; a broker socket; possibly a leaked broker token or DB credential; obeys any prompt injection.
- **Assets:** host files, other tenants' secrets, network egress, approvals.
- **Expected guarantee:** filesystem limited to the workspace; network only through the broker with per-request capability; secrets never returned; no self-approval; kill/revoke take effect.
- **Enforcement boundary:** `services/sandbox/docker.go:(*Docker).Run`/`agentArgs`, `cmd/bbinit` (Landlock), `services/sandbox/broker.go:(*Broker).Serve`; `services/secretsbroker/broker.go:(*Broker).Do`/`withToken`/`Terminate` + OpenBao ACL; `services/control/internal/supervisor/verifier.go:(*Verifier).Verify` + `sup.consume` (`migrations/0200_supervisor.sql`).
- **Tests (RUN):** `TestSandboxAdversarial`, `TestSandboxMutations`, `TestHostileImages`, `TestBrokerFloodWhileRelayWorks` (`make integration`); `TestOpenBaoSecretsBroker` 16 subtests (`make secrets-broker-it`); `TestPGCompromisedSupervisorRole`, `TestApprovalSeparationOfPowers`, `TestPGKillSwitch` (`make integration`).
- **Observed:**
  - `net.direct.ipv4              denied    denied    yes  FAIL dial tcp 1.1.1.1:443: connect: permission denied`
  - `fs.home.ssh                  denied    denied    yes  FAIL open <home>/.ssh/id_ed25519: no such file or directory`
  - `broker.reflection            denied    denied    yes  FAIL status 502 body="broker denied: credential_reflection_blocked"`
  - `--- PASS: TestOpenBaoSecretsBroker (17.43s)` with `leaked_agent_token_reaches_only_its_one_scope`, `terminate_revokes_tokens_leases_and_identity` PASS
  - `kill committed in 14.873625ms under load; last consume seq 32 < kill seq 33; 0 uses after kill`
- **Residual risk:** kernel or VM escape (root-ful engine; shared Colima VM mounts the home directory); UDP is not covered by Landlock (mutant M1 shows UDP leaves if `--network none` is widened); reflection detection is best-effort; Windows has no isolation backend; broker HTTPS/CONNECT not built; VAULT F1 (a compromised broker can request JWTs for every workload it serves; in progress by another workstream).
- **Required mitigation:** dedicated VM profile, rootless/gVisor, Windows backend, VAULT F1 fix.
- **In threat model:** yes.

## 6. Compromised desktop process
- **Capabilities:** (a) script execution in the viewer's WebView (malicious rendered content); or (b) code execution as the user in the viewer or `bbhelper` process.
- **Assets:** session (DPoP key + token), plaintext of opened files, keystore entries.
- **Expected guarantee:** (a) WebView can call only `get_state`, `take_document`, `pick_file`, `sign_out` and never sees token, path or login URL; (b) **none** — this is a compromised authorized endpoint.
- **Enforcement boundary:** `apps/desktop/src-tauri/capabilities/default.json` (4 commands + event listen), `src-tauri/src/ipc.rs:no_args`/`take_document_args`, `src-tauri/src/session.rs:sanitize_session`, `src-tauri/src/helper.rs:parse_full` (mime must be `application/pdf` and content must start with `%PDF-`).
- **Tests:** `cargo test --locked` (ipc_acl, isolation, session, helper) in CI jobs desktop-windows/-macos/-linux. NOT run locally for this document; CI run 46381399912 on 42c0448 (`gh run view 46381399912`): `desktop-windows success`, `desktop-macos success`, `desktop-linux success` (RUN by CI, read by me).
- **Residual risk:** ACL tests run on Tauri's mock runtime (RR-9); plaintext not zeroized everywhere (DESK-2); a process-level compromise gets everything the user can open until revocation; Windows Credential Manager / Secret Service never exercised.
- **Required mitigation:** real-WebView ACL tests; device-bound (hardware) DPoP keys (DEVICE-01).
- **In threat model:** (a) yes; (b) **no**.

## 7. Stolen encrypted file
- **Capabilities:** a copy of a `.blackbox` container (lost laptop, leaked bucket, forwarded mail); unlimited offline time; may hold its own account.
- **Assets:** plaintext.
- **Expected guarantee:** without a key release decided for an authorized identity, the file stays AES-256-GCM ciphertext; the DEK is RSA-2048-OAEP wrapped to KAS.
- **Enforcement boundary:** KAS + gateway + control-plane decision (rows 2, 4); `profile.ValidateContainer` refuses foreign KAS URLs before any network call (`services/bbhelper/internal/profile/profile.go:ValidateContainer`).
- **Tests:** `TestEnterpriseDemo` E1/E2/I5 (unauthorized users denied) and E6a (foreign KAS URL refused before any network call); `TestMaliciousContainerRefusedBeforeNetwork` (NEW, RUN).
- **Observed:** `KAS URL with userinfo to a foreign host                        -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=10ms`.
- **Residual risk:** harvest-now-decrypt-later against RSA-2048 (no PQ, ADR-0013 §5); a user who was ever granted the file may have kept the DEK or plaintext (revocation cannot recall, RR-5).
- **Required mitigation:** PQ/hybrid wrap when standard upstream (ADR-0013); per-object crypto-erasure (RR-6).
- **In threat model:** yes.

## 8. Stolen access token
- **Capabilities:** an IdP access token (KAS path) or a Data Pool bearer token copied from logs, memory or traffic; no DPoP private key.
- **Assets:** key release; Pool metadata and mutations.
- **Expected guarantee:** KAS path: the token is DPoP-bound (`cnf.jkt`), useless without the private key. Pool API: **no sender constraint** — a stolen token works until it expires.
- **Enforcement boundary:** `kascap.go:checkProof` (thumbprint = `cnf.jkt`), gateway `dpop.Verify`; Pool `auth.go:(*Verifier).Verify` checks signature, iss, aud, azp, typ, exp — no `cnf`.
- **Tests:** `TestEnterpriseDemo` G5 ("alice's genuine token + a DPoP proof made with the attacker's key -> HTTP Unauthorized"); `TestVerifyUserAdversarial` (RUN: `ok …/internal/kascap`); `bbhelper` `TestSessionRejected` "public key" (RUN).
- **Observed:** `ok  	github.com/EyalWorkNow/blackbox/services/control/internal/kascap` (make test); Pool: no test asserts sender binding because none exists (read `services/control/internal/auth/auth.go:135-163`).
- **Residual risk:** Pool bearer replay within token lifetime; a stolen *session* from the OS keystore includes the DPoP key (row 6b).
- **Required mitigation:** DPoP for the Pool API (IAM-03), short token lifetimes, hardware-bound DPoP keys.
- **In threat model:** yes.

## 9. Replayed capability
- **Capabilities:** a captured KAS capability + proof, a captured rewrap request, a used supervisor capability, a used broker capability.
- **Expected guarantee:** single use where declared; proof `jti` replay refused; supervisor `max_uses` atomic.
- **Enforcement boundary:** `kascap/replay.go` + `Authority.Commit`; gateway `dpop/replay.go`; KAS `jti` cache (upstream); `sup.consume` (`0200_supervisor.sql`) with `FOR UPDATE` + `CHECK (uses <= max_uses)`; secrets broker single-use capability.
- **Tests (RUN):** `TestPGConcurrentReplayIsAtomic`, `TestPGReplayRaceDeterministic`, `TestReplayCache`, `TestReplayFloodIsolatedPerSubject` (both modules), `TestOpenBaoSecretsBroker/capability_is_required_and_bound`; demo G2.
- **Observed:** `40 concurrent uses of a max_uses=3 capability: 3 succeeded`.
- **Residual risk:** replay caches are in memory per process (multi-instance needs a shared store); supervisor capabilities revived by a DB snapshot restore (no rollback anchor for `sup`).
- **Required mitigation:** shared `jti` store; anchor the supervisor audit/state.
- **In threat model:** yes.

## 10. Malicious uploaded document
- **Capabilities:** an authorized protector (or anyone who can plant a file) crafts a container or a plaintext that a viewer will parse.
- **Assets:** the viewer process, the user's network identity, memory/CPU.
- **Expected guarantee:** the container is validated and bounded before any network call; plaintext inline limit 64 MiB; only PDF is rendered.
- **Enforcement boundary:** `profile.ValidateContainer` (exact entry names, 1 MiB manifest bound in the header **and** a bounded read, exactly one KAO, allowlisted KAS URL, conforming policy); `bbhelper/main.go:cmdOpen` (`mimeRe`), `limitWriter` (64 MiB); viewer `helper.rs:parse_full` (PDF only, `%PDF-` sniff).
- **Tests:** `TestMaliciousContainerRefusedBeforeNetwork` (NEW, RUN): 17 cases, each `conns=0`, ≤ 2 MiB allocated; `TestAdversarialStorageAndOutage` S8 (NEW, ent): payload replaced by 80 MiB.
- **Observed:**
  - `zip bomb manifest, LYING header (claims 100 B, inflates to 256 MiB) -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=0MiB took=19ms`
  - `manifest 900k nested JSON arrays                               -> rc=0 decision=deny reason=UNSUPPORTED_FORMAT conns=0 alloc=2MiB took=41ms`
  - mutation MA2b (both bounds removed): `zip bomb manifest, honest header (256 MiB declared): unbounded work: 572 MiB allocated, 6.846703292s`
- **Residual risk:** the PDF renderer (WebView) parsing hostile PDF content is **not tested** (VIEW-01 not started); `bbhelper open --file <FIFO>` blocks in `os.Open` before the regular-file check (the viewer checks `is_file` first, `path.rs:136`; direct callers of bbhelper are affected; LOW, not fixed here — desktop workstream).
- **Required mitigation:** VIEW-01 malicious-fixture tests; open with `O_NONBLOCK` in bbhelper.
- **In threat model:** yes for the container; renderer: designed, not tested.

## 11. Compromised object storage
- **Capabilities:** read/write/delete every stored container and manifest; can serve any stored version; no keys.
- **Assets:** integrity and freshness of documents; availability.
- **Expected guarantee:** any modification of ciphertext, segment order or set, or the bound policy is detected (deny, no plaintext); the policy cannot be re-targeted.
- **Enforcement boundary:** OpenTDF SDK integrity (segment GMAC/hash + root signature), KAS policy binding (HMAC with the DEK share), `profile.ValidateContainer`; viewer `parse_full`.
- **Tests:** `TestAdversarialStorageAndOutage` S1-S8 (NEW, ent; results in `docs/work/evidence/ADVERSARIAL.md`); `TestEnterpriseDemo` E6b/E6d/I3.
- **Observed:** **NOT RUN** — the dev stack could not be provisioned on the loaded host (`ADVERSARIAL.md` §2.4). Existing recorded results (not re-run): demo E6b payload bit flip → `INVALID_REQUEST`, E6d truncation → `UNSUPPORTED_FORMAT`, I3 policy rewritten across tenants → KAS binding refuses (`TDF-GW.md`). The two residuals below are derived from code reading: the policy carries tenant/asset/classification only (`profile.go:CheckPolicy`; `main.go:cmdProtect` `WithDataAttributes`), and TDF3 integrity covers payload segments and the policy binding, not `payload.mimeType`.
- **Residual risk:** **stale-version substitution is not detected** — the key-release policy binds tenant and asset, not version (S7, asserted as RESIDUAL); `payload.mimeType` is outside every integrity check (S6) — the viewer refuses non-PDF types, other consumers of `bbhelper open` must not trust `mime`; deletion = availability loss (Object Lock is used only for rollback checkpoints).
- **Required mitigation:** bind the version (or a content digest) into the policy or into an authenticated assertion that the reader checks against the control plane's current version; derive the mime type from the authenticated plaintext.
- **In threat model:** yes.

## 12. Database rollback (main DB only)
- **Capabilities:** restore the main PostgreSQL database (snapshot, `pg_restore` into the same DB, partial table restore) while the ledger is intact.
- **Expected guarantee:** revoked access is not resurrected; decisions fail closed until reconciled with the ledger.
- **Enforcement boundary:** `lifecycle.go:accessAllowed` → `ledger.Store.TargetState` (online revocation authority) → `ledgerPermits`; `reconcile.go` fingerprint + `authz_state`.
- **Tests (RUN):** `TestRestoreReconciliation`, `TestRevocationAuthority/pg_restore_into_the_SAME_database_(fingerprint_unchanged)`, `…/partial_restore_of_one_table_(superuser_rewinds_grants)`, `TestPoolRestoreReplaysGuestRevocation`.
- **Observed:** `restored DB alone: ALLOW (fingerprint unchanged, reconciled recently) — the pre-authority 60 s gap` → `with the online revocation authority: DENY`; `restored DB (its own authz_state says 'reconciled 1s ago'): decisions fail closed — fingerprint changed`.
- **Residual risk:** grants created after the backup are lost (fail closed); Pool metadata reads trust `created_seq` in the DB (POOL.md open list).
- **In threat model:** yes.

## 13. Revocation-ledger rollback (ledger only)
- **Capabilities:** restore or edit the ledger database.
- **Expected guarantee:** a ledger behind the main DB, or an edited chain, refuses reconciliation and closes decisions.
- **Enforcement boundary:** `reconcile.go` (gap → `ErrGap`), ledger hash chain + MAC (`ledger.go`), `entries_chain_insert` trigger.
- **Tests (RUN):** `TestRestoreReconciliation` (ledger older than DB; ledger edited with trigger disabled), `TestRollbackAnchor/H1_row_paste_onto_an_old_backup_is_DETECTED…`.
- **Observed:** `plain paste refused by the ledger trigger: ERROR: ledger entries must extend the hash chain (SQLSTATE 42501)`.
- **In threat model:** yes.

## 14. Combined DB + ledger rollback
- **Capabilities:** restore both databases to the same earlier point (consistent with each other).
- **Expected guarantee (ADR-0010):** detected (deny) whenever a newer signed checkpoint exists in WORM storage administered separately; residual window after the newest checkpoint.
- **Enforcement boundary:** `services/control/internal/checkpoint/checkpoint.go:(*Anchor).Snapshot`, `(Snapshot).Verify`, `VerifyPrefix`; called from `lifecycle.go:accessAllowed` unless `DisableAnchor`.
- **Tests (RUN):** `TestRollbackAnchor` (8 subtests), `TestAnchor`, `TestS3ObjectLockWORM`, `TestBaoTransitSigner`.
- **Observed:** `without anchor: ALLOW (resurrected); ledger head now 3 < anchored 4` → `with anchor: DENY (… rollback detected)`; `RESIDUAL reproduced: revocation inside the checkpoint window resurrected by a joint rollback`.
- **Product status (read, not run):** the anchor is **not wired in any shipped binary**: `services/control/cmd/control/datapool.go:212` builds the Reconciler with `DisableAnchor: true` (no opt-in), and `bbkasdecide` requires `BBKD_ROLLBACK_ANCHOR=disabled-dev-only` in the dev stack (`cmd/bbkasdecide/main.go:478 anchorDisabled`). Wiring is in progress in another workstream. Until then this row is **detected in the library, not in the product**.
- **Residual risk:** window after the newest checkpoint; WORM/KMS compromise; cold reader may accept a recent-but-not-newest checkpoint (≤ MaxAge).
- **In threat model:** yes.

## 15. Privileged infrastructure operator
- **Capabilities:** DBA/superuser on the main DB; container host root; possibly the ledger writer credential, the scope key, the ledger keys, the OpenBao root token.
- **Expected guarantee:** row-level edits of the main DB by a DBA do not authorize a key release; audit edits are detected by `bbauditverify`; **no protection against an operator who holds every key** (scope key, ledger writer credential, KAS key).
- **Enforcement boundary:** `ledgerPermits` (grant digest must match exactly one `grant.create`); split receipt/state ledger keys (DATA-05 F1); supervisor audit hash chain + `cmd/bbauditverify`.
- **Tests (RUN):** `TestGrantTampering`, `TestGrantReviewR1`, `TestPGTamperedAuditDetected`, `TestMigrateRefusesPrivilegedOwner`.
- **Observed:** `forged row: DB alone ALLOW → with the ledger DENY`; `forged row + create entry appended with the app's ledger writer credential: ALLOW — the writer credential is a trust root`; `bbauditverify: FAIL: tenant 11111111-…: audit: hash mismatch at seq 3 (entry modified) (exit status 1)`.
- **Residual risk:** ledger writer credential and scope key are trust roots (must not be held by a DBA); superuser bypasses RLS (RR-1); a superuser can delete a whole tenant audit chain (detected only with an exported anchor); dev stack keys are unencrypted in `.state/` (F-B-5).
- **Required mitigation:** KMS/HSM custody, separation of operator roles (INFRA/OPS), external audit anchor.
- **In threat model:** partly (row edits yes; holder of all keys no).

## 16. Unavailable key service
- **Capabilities:** KAS (OpenTDF platform) down, erroring or dropping connections.
- **Expected guarantee:** no plaintext, deny `DEPENDENCY_UNAVAILABLE`, deny audited; recovery without manual state repair.
- **Enforcement boundary:** gateway `errorHandler`/`modifyResponse` (5xx → deny audited); `bbhelper/main.go:classify` (unknown → fail closed).
- **Tests:** `TestKeyServiceUnavailableFailsClosed` (NEW, RUN); `TestAuthorizationOrKeyServiceUnavailableFailsClosed` "capability issued, key service (KAS) 503" (NEW, RUN); `TestAdversarialStorageAndOutage` K1/K2 (NEW, ent; **NOT RUN**).
- **Observed:** `KAS 503 -> HTTP 503, KAS called 1, deny audited true`; `KAS connection dropped -> HTTP 502, KAS called 1, deny audited true`; `capability issued, key service (KAS) 503         -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE requests=2`.
- **Residual risk:** availability only.
- **In threat model:** yes.

## 17. Unavailable authorization service
- **Capabilities:** control plane (capability authority, re-check), revocation ledger or WORM anchor unreachable; reconciler stopped.
- **Expected guarantee:** fail closed (no new capability, no release on re-check error); Pool requests 503 when stale; rate limiter DB down → redeem/guest 503.
- **Enforcement boundary:** gateway `rewrap` (`decision.ErrPending`/err → 503); `bbhelper requestCapability` (non-200 → deny); `lifecycle.go` (`ErrAuthzPending`); `pool.authz_ready()`; `pool/limit.go`.
- **Tests:** `TestAuthorizationServiceUnavailableFailsClosed` (NEW, RUN); `TestAuthorizationOrKeyServiceUnavailableFailsClosed` (NEW, RUN); `TestRevocationAuthority/authority_unreachable_or_not_authentic_→_deny`, `TestRollbackAnchor/checkpoint_not_verifiable_or_WORM_unreachable_→_deny`, `TestPoolLimiterFailsClosed`, `TestDataPoolE2E/fail_closed:_stale_or_missing_reconciliation_denies_every_pool_request`, `TestPGFailClosedWhenOffline` (RUN); demo step U (recorded, not re-run); `TestAdversarialStorageAndOutage` A1/A2 (NEW, ent; **NOT RUN**).
- **Observed:** `control plane unreachable -> HTTP 503, re-check calls 1, KAS called 0`; `capability endpoint 503 (control plane down)     -> rc=0 decision=deny reason=DEPENDENCY_UNAVAILABLE requests=1`; `unreachable: DENY (… rollback anchor check failed — failing closed: operation error S3: ListObjectVersions …)`.
- **Residual risk:** KAS honours an unexpired capability (≤ 60 s) without the re-check if reached directly (ADR-0011 R5, demo 10d); failed-auth limiter fails **open** by design (POOL.md).
- **In threat model:** yes.

## 18. Unavailable audit service
- **Capabilities:** the audit store refuses writes (disk full, permission, outage).
- **Expected guarantee:** a key release that cannot be audited is not delivered; a privileged Pool change whose audit write fails does not commit and does not reach the ledger.
- **Enforcement boundary:** gateway `modifyResponse` (sink error → response withheld); Pool: audit written to `bb.outbox` in the request transaction before the first `OpTx` (`pool/service.go`, `pool/lifecycle.go:44` etc.); bbhelper `cmdOpen` (allow event emitted before plaintext is returned; failure → plaintext wiped, exit 2).
- **Tests:** `TestAuditUnavailableWithholdsKeyRelease` (NEW, RUN); `TestAdversarialAuditUnavailable` (NEW, RUN, real PostgreSQL + ledger); `TestCapabilityAuditIsBestEffort` (NEW, RUN, residual).
- **Observed:**
  - `audit sink failing, KAS permits -> HTTP 502, KAS called 1, sink attempts 2, wrapped key in body=false`
  - `admin revokes a grant while audit is down -> HTTP 500 INTERNAL; ledger [grant.create:…]; analyst still sees the asset: true`
  - `RESIDUAL: a refused mutation while audit is down -> HTTP 403 ACCESS_DENIED (deny event only logged, not stored)`
  - `control: audit store back -> revoke HTTP 200; ledger [grant.create:… grant.revoke]; analyst sees the asset: false; audit events 3 -> 4`
- **Residual risk:** denials (Pool `auditDenial`, gateway deny paths `_ = g.emit(...)`) and capability issuance are only logged when the audit store is down; a revocation is **blocked** while audit is down (availability of revocation depends on audit — a deliberate fail-closed choice that delays revocation).
- **Required mitigation:** decide (human) whether revocation should bypass a down audit store with a local durable queue; store denials durably.
- **In threat model:** yes.

---

## Declared guarantees vs enforcement (integration registry §4 and §8)

Source: `git show origin/coord/integration-registry:docs/work/integration-registry.md` (read 2026-11-30). Each declared guarantee is checked against the code at 42c0448; **NOT ENFORCED** marks an assumption the code does not enforce today.

| Registry item | Declared | Enforced in code? | Evidence |
|---|---|---|---|
| §4 key release | `AccessAllowedAs` + ledger facts (`ledgerPermits`) | yes, in `bbkasdecide` (`main.go:dbDecider.Allowed`) | `TestGrantTampering`, `TestGrantReviewR1/F2` (RUN) |
| §4 key release | rollback anchor snapshot verified "unless DisableAnchor in dev" | **NOT ENFORCED outside dev**: `cmd/control/datapool.go:212` Reconciler `DisableAnchor: true` is hard-coded in the product binary (no opt-in); `bbkasdecide` runs with `BBKD_ROLLBACK_ANCHOR=disabled-dev-only` (`compose.yaml:86,114`); no shipped configuration constructs an `Anchor` | ADV-7 (row 14); wiring in progress elsewhere |
| §4 key release | `membership.create` match (A1) | **NOT ENFORCED yet** (DATA-05 F2(a), in progress) | `ledgerPermits` has no membership-create kind (`lifecycle.go:519`) |
| §4 tracked changes | every tracked change via `Lifecycle.Op/OpTx` with receipt | partly: `bb.*` lifecycle columns yes (`TestLifecycleReviewRound1/H2`, RUN); **NOT ENFORCED** for Pool invitation revocation (pool table, not a ledger kind; POOL.md) and for Supervisor state (`sup` revocations/kill live only in the main DB, no ledger, no anchor) | row 9, row 12 residuals |
| §4 grants | only via `CreateGrant[Tx]` | yes: `bb_app` INSERT on `bb.grants` refused (42501); rows without a ledger `grant.create` never authorize | `TestTenantIsolation/…direct_grant_insert`, `TestPoolGrantWithoutLedgerEntryDenies` (RUN) |
| §4 agent ops | Supervisor `Verifier.Verify` + online consume | **NOT ENFORCED on the shipped agent paths**: the network broker uses the `Authorizer` interface with the static `AllowList` (`services/sandbox/broker.go:39`); the Secrets Broker's `Authorizer` is not the supervisor; the supervisor is a library with tests only | readiness 6.4; `TestPG*` cover the library (RUN) |
| §4 client checks | usability only, backend is the boundary | yes for key release (E2E-5 server denial with a valid cached session, recorded in DESKTOP.md) and Pool (server-side RLS); the viewer PDF check is an extra layer only | row 6, row 10 |
| §8 ledger separation | ledger DB administered separately; state key never in the main DB | key split enforced in code (equal keys refused, DATA-05 F1, `TestGrantReviewR1/F1` RUN); **administrative separation is NOT enforced by code** and the dev stack hosts `bb_ledger` on the same PostgreSQL server as the main DB (`compose.yaml:83,110` `@db:5432/bb_ledger`) | assumption; behaviour-only locally |
| §8 WORM/KMS domain | separate administrative domain | **NOT ENFORCED by code** (configuration/infra); local RustFS + OpenBao stand-ins share the operator | ADR-0010; `ROLLBACK.md` limits |
| §8 trusted hosts | bbkasdecide/control hosts trusted; compromised authorized endpoint out of scope | assumption (consistent with rows 6b, 15) | — |
| §8 sandbox | containers + Landlock, not absolute | consistent: `bbinit` refuses Landlock ABI < 4; Windows `Run` refuses | `TestSandboxAdversarial`, `TestSandboxMutations` (RUN) |
