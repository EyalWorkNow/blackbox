# Secrets architecture (VAULT track)

- Status: **DESIGNED** (this document) · prototype **IMPLEMENTED + INTEGRATION_TESTED** against real OpenBao 2.7.3 for the scope in §12 only · AI-authored, **not AI_REVIEWED, not HUMAN_REVIEWED, not SECURITY_APPROVED**. Backend selection is **PROPOSED** (ADR-0007).
- Inputs: master directive §3, §4, §6, §8, §10, §11; `threat-model.md`; ADR-0005 (key custody); `deletion-lifecycle.md` §4 (revocation ledger, branch `data-04-deletion-lifecycle`, PR #7, not merged); `docs/oss/secrets-vault-qualification.md`.
- Scope: API keys, OAuth access/refresh tokens, DB credentials, SSH credentials, certificates, service accounts, encryption keys — used by humans and by AI agents.

## 1. Security invariants
| ID | Invariant | Enforced by | Tested |
|---|---|---|---|
| S1 | An agent never receives a raw secret by default. | Broker exposes actions, not reads; raw release (tier 3) is a separate, policy-gated action | prototype: no `kv.read`/`export` action; agent token cannot read KV or export keys |
| S2 | Every broker call carries a capability bound to tenant, agent, session, task, action, target, parameter hash, policy version, nonce, expiry and use count, signed by the Approval service. | Broker verifies signature and every binding before any backend call | unit + integration |
| S3 | The broker acts **as the requesting agent's own vault identity** in the agent's tenant namespace, taken from the broker registry, never from the request. | Broker has no signing/reading identity of its own | integration: misconfigured registry still refused by OpenBao |
| S4 | Tenant isolation never rests on one layer. | broker tenant binding + per-tenant namespace + per-tenant ACL + (high tier) per-tenant cluster / namespace seal | integration: cross-tenant via header, path, traversal, tenant admin |
| S5 | Revocation of an agent stops new use at the vault, not only at the broker. | secret-id destroy + token-accessor revoke + broker kill flag | integration incl. a stale broker replica |
| S6 | No raw secret in model context, logs, chat history, terminal output, crash reports or metadata. | §6 controls; canaries | integration: canaries, tokens, secret-ids absent from broker logs/responses |
| S7 | Fail closed: unknown action, unreachable vault, unverifiable capability, stale policy, stale ledger ⇒ deny. | Broker | unit |
| S8 | Local OS stores are never treated as isolating against same-user processes. | Agent runs as a different OS user/sandbox (SANDBOX track) | design only |

## 2. Components and separation of storage and use
```
 Mobile (approve) ──E2EE──► Desktop Security Supervisor ──► Approval broker (signs capabilities)
                                     │ launches, per-agent channel (UDS / named pipe, peer creds)
                                     ▼
 Agent runtime (untrusted, own OS user/sandbox) ──request+capability──► Secrets Broker ──► OpenBao / cloud KMS
                                                                       │  (acts as agent's identity)
                                                                       └──► Network broker (injects credential
                                                                            into outbound request; agent never sees it)
```
- **Storage**: OpenBao (managed vault; SaaS + on-prem) or cloud KMS for KEKs (ADR-0005). Local desktop stores hold only the broker's *own* bootstrap material (e.g. the wrapped AppRole secret-id or a TPM/Secure-Enclave key used for JWT client assertion), never tenant secrets in bulk.
- **Use**: only the Secrets Broker and the Network broker talk to storage. The agent talks only to brokers over a channel the Supervisor created; the broker identifies the agent from OS peer credentials, not from anything the agent sends.
- The broker runs outside the agent's trust boundary (separate process, separate OS user, minimal privileges, no model in its decision path).

## 3. Mandatory order of preference
| Tier | Mechanism | Examples | Default |
|---|---|---|---|
| 1. **Brokered action** (secret never handed over) | broker performs the operation | Transit sign/encrypt/HMAC; Network broker adds `Authorization:` header to an allow-listed destination; broker runs `git push` with an SSH agent socket it owns; DB query via broker-held connection | **default** for every new integration |
| 2. **Ephemeral, scoped credential** | short-TTL, least-privilege, revocable credential issued per task | OpenBao database dynamic role (TTL ≤ task, ≤15 min default); SSH CA certificate valid minutes, bound principal; PKI cert with short TTL; OAuth token exchange to a down-scoped token | allowed when tier 1 is not possible; credential goes to a **tool process**, not to the model context |
| 3. **Raw secret** | the stored value is released | legacy tool that only accepts a static key | **denied unless** an explicit per-tenant policy lists the secret, the target tool and the destination, plus a fresh user approval (master directive §8, "secret disclosure" is a sensitive action); OpenBao control group as second approver for high tier; value delivered to a tool process via fd/pipe, never env var in a shell the model reads, never to the model |

A request for a lower tier when a higher tier exists for the same target is refused by policy (`tier_floor` per target).

## 4. Secrets Broker API (design)
Transport: local per-agent channel (Unix domain socket / named pipe, created by the Supervisor, peer credentials checked). Remote agents (SaaS runners) use mTLS with a workload identity; the identity → agent mapping lives in the broker registry.

```
POST /v1/actions/{action}           action ∈ registry, e.g. transit.sign, transit.encrypt,
                                     http.request (via Network broker), db.query, ssh.exec
  body: { "cap": SignedCapability, "input": <bytes|structured params> }
  200 : { result only (signature / ciphertext / HTTP status+body after response redaction) }
  403 : { "error": "<fixed public reason>" }       // no internal detail

POST /v1/credentials/{kind}          tier 2: kind ∈ db.dynamic, ssh.cert, pki.cert, oauth.downscope
  200 : { "handle": "<fd-passing ref>", "lease_id_hash": "...", "expires_at": ... }
        // value handed to the tool process over SCM_RIGHTS / inherited handle, not in JSON

POST /v1/raw/{secret_ref}            tier 3: same as above + requires approval.kind="secret_disclosure"

POST /v1/admin/revoke                Supervisor/Approval only (separate channel + separate identity)
```

**Capability** (`prototypes/vault/broker.go:Capability`, Ed25519 over a domain-separated canonical JSON):

| Field | Binding | Check at execution time |
|---|---|---|
| `tenant` | tenant id | equals registry tenant of the channel's agent |
| `agent` | agent identity | equals channel peer identity |
| `session`, `task` | the session and task the approval was for | session active and task active in Supervisor (design; prototype logs only) |
| `action`, `target` | exact operation and resource (key name, secret ref, destination host) | action in registry; target assigned to agent |
| `params_sha256` | hash of action ‖ target ‖ exact input | recomputed from the request; mismatch ⇒ deny (no post-approval parameter change) |
| `policy_version` | policy version under which approval was given | equals current tenant policy version (policy change invalidates outstanding approvals) |
| `nonce`, `max_uses` | single/limited use | use counter consumed **before** the backend call, never refunded |
| `not_after` | expiry | broker clock; short (≤ 2 min for tier 1/3) |
| (planned) `user`, `device`, `approval_id`, `ledger_seq` | master directive §8 | approval signature from the user's device key verified by the Approval broker; ledger freshness (§8) |

Races (directive §8): authorization is re-checked at execution; revocation wins over an in-flight approval because (a) the broker checks the kill flag after signature verification and (b) the vault identity itself is revoked (S5). An action already sent to the backend before revocation may complete; that window is the backend call latency and is logged.

## 5. Confused-deputy prevention
1. **No ambient authority**: the broker has no vault identity that can read or use tenant secrets. It logs in with the *agent's* AppRole/JWT identity for each request (or a cached ≤60 s token), so OpenBao evaluates the agent's own policy — tested: a broker registry wrongly granting `other-key` is still refused by OpenBao (`openbao_acl_is_independent_second_layer`).
2. **Caller identity from the channel**, not from the payload (a capability for agent-1 presented on agent-2's channel ⇒ `ErrWrongAgent`).
3. **Tenant and namespace from the registry**, never from the request. Request namespaces/paths are not accepted at all.
4. **Closed action set**; arbitrary vault paths are not proxied.
5. **Destination binding** for Network-broker injection: credential X can only be attached to requests to its registered origin(s) (prevents "send my token to attacker.example").
6. Separation of duties: provisioning identity (create roles/keys), revoker identity (revoke only — tested: cannot sign), agent identities (use only), auditor (read audit only). No identity combines two.

## 6. Keeping secrets out of context, logs, terminal, crash reports, metadata
| Channel | Control | Enforcement point | Verification |
|---|---|---|---|
| Model context / chat history | tier 1/2 results never contain secrets; tier 2/3 values are passed by fd to a tool process, the tool's stdout/stderr pass through the Terminal broker's redactor before reaching the model | Secrets + Terminal brokers | canary test per integration (planned AGENT/QA) |
| Logs (broker, supervisor, control plane) | structured logging with allow-listed fields only; a redacting writer scrubs every value the broker knows (secret-ids, role-ids, minted tokens, canaries) and token-shaped strings | logging sink wrapper (`redactingWriter`) | integration `no_secret_in_logs_or_responses` (canaries + tokens) |
| Vault audit log | OpenBao HMACs sensitive fields; audit devices declared in config only | OpenBao | D3 verified (API creation refused); HMAC'd content not yet tested (needs config-declared audit device) |
| Terminal output | Terminal broker redacts registered values + entropy/shape detector (gitleaks rules) before display or model ingestion | Terminal broker | planned |
| Crash reports / core dumps | broker processes: `RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0` (Linux), hardened runtime without `get-task-allow` (macOS), WER exclusion (Windows); crash reporter strips memory and redacts strings | Supervisor | planned (DESKTOP/SANDBOX) |
| Metadata (audit events, telemetry, ledger) | closed schemas: secret **refs** and `params_sha256` only, never values (`packages/contracts/audit-event.schema.json` already closed) | schema validation | contract tests |
| Environment variables | never used for secrets passed to agents (readable via `/proc/<pid>/environ` by same user, inherited by children) | broker/tool launcher | review |
| Canaries | per-tenant canary secrets planted in the vault and in honeytoken API keys; any appearance in logs, model transcripts, outbound traffic (Network broker) or crash bundles raises a security event | log pipeline + Network broker | prototype covers logs/responses |

## 7. Tenant isolation
- **SaaS standard tier:** one OpenBao cluster, one namespace per tenant, per-tenant mounts, key names and ACL policies; broker binds tenant from registry. Namespaces are a *second* layer only (repeated cross-namespace CVEs, qualification §2).
- **SaaS high tier / regulated:** per-tenant namespace seal (2.6.0+) or a dedicated OpenBao cluster.
- **On-prem:** one cluster per installation.
- Tested in prototype: agent token in tenant A cannot reach tenant B via namespace header, path prefix or `../` traversal; a tenant-B **admin** (`path "*"` in its namespace) cannot read tenant A's KV, export its key or read its role-id.

## 8. Rotation and revocation, wired to the revocation ledger
The revocation ledger (`deletion-lifecycle.md` §4) is the authoritative, hash-chained, HMAC'd append-only record whose replay after a restore re-applies revocations. Secrets lifecycle events become **new tracked kinds** (proposal for DATA; not implemented here):

| Ledger kind (proposed) | Target | Apply = | Replay after restore |
|---|---|---|---|
| `agent_identity.revoked` | agent id | broker kill flag + destroy secret-ids + revoke accessors | re-issue the vault revocations (idempotent) **before** serving; broker refuses the agent until applied |
| `secret.rotated` | secret ref + new version | KV new version / Transit `rotate` + `min_decryption_version` bump / DB root rotate | ensure vault version ≥ recorded; otherwise fail closed (restored vault older than ledger) |
| `secret.revoked` | secret ref / lease prefix | lease revoke(-prefix); KV `destroy` of versions | re-run revoke; credential stays dead |
| `credential.lease_revoked` | lease id hash | lease revoke | idempotent |
| `policy.version_bumped` | tenant | new policy version; outstanding capabilities invalid | broker loads version from ledger, not from DB |

Flows:
- **Rotation (scheduled):** provisioner rotates → ledger `secret.rotated` → brokers start using the new version → old version kept for `grace` then `min_decryption_version` raised / old KV versions destroyed (ledger entry each).
- **Revocation (kill switch, directive §11):** Supervisor or mobile kill → ledger `agent_identity.revoked` (receipt) → apply: broker flag (immediate, all replicas via ledger tail), secret-id destroy, token accessor revoke, lease revoke for every lease the agent holds. Measured in prototype: 78 ms for one agent on loopback. **D1:** deleting the AppRole role alone does *not* revoke issued tokens, so the flow never relies on role deletion.
- **Restore:** OpenBao snapshot restored to time T would resurrect secret-ids and tokens issued before T's revocations. The broker therefore (1) reconciles against the ledger at startup like the DB does, (2) re-applies all `*.revoked` after T, (3) fails closed if the ledger is unreachable or stale beyond `max_staleness`. Tokens have TTL ≤ 60 s/max 120 s, which bounds exposure from stale caches.
- **Offline desktop:** without the cloud ledger the local broker can still kill locally (flag + local vault revocation), but cannot learn of a remote revocation; its own capabilities expire in ≤ 2 min and the local vault tokens in ≤ 120 s. This limit must be shown to users (directive §11).

## 9. Break-glass
- Purpose: recover access when the normal approval path is unavailable (e.g. Approval broker down, all admin devices lost) — never to bypass tenant isolation.
- Mechanism: a sealed break-glass policy in the tenant namespace bound to a **control group** requiring *k* of *n* named approvers (OpenBao 2.7 control groups) plus our dual approval on separate devices; activation creates a wrapped, single-use, ≤15 min token; ledger entry `breakglass.activated` before use and `breakglass.closed` after; automatic rotation of every secret read during the session afterwards; security alert to all tenant admins.
- Root token: generated only for initial setup / disaster, via `generate-root` with key-share quorum, revoked immediately after (OpenBao revokes the transient root after declarative self-init — CHANGELOG 2.6.0). Unauthenticated rekey/generate-root endpoints disabled (`disable_unauthed_*`, fixed for standby forwarding in 2.7.3).
- Provider operators (SaaS) have **no** break-glass into tenant namespaces; operator access is to infrastructure only (AV-OPR).

## 10. Threat table
| # | Attacker | Capability | Mitigation | Residual | Test |
|---|---|---|---|---|---|
| V1 | Prompt-injected agent | asks broker to read/export a secret | no read/export action; tier 3 needs explicit policy + fresh approval | L | unit `raw read action`, `export action`; integ `agent_token_over_scope…` (kv read, export 403) |
| V2 | Prompt-injected agent | replays an approval | nonce + max_uses consumed before backend | L | integ `replay_of_single_use_capability_fails` (mutation-verified) |
| V3 | Prompt-injected agent | changes parameters after approval | `params_sha256` | L | unit/integ `params changed` |
| V4 | Agent | uses an approval from an old policy | `policy_version` must equal current | L | unit/integ `stale policy version` |
| V5 | Agent A | presents agent B's capability / acts in tenant B | channel identity; registry tenant | L | `other agent's capability`, `cross-tenant capability` |
| V6 | Agent with leaked vault token | over-scope (other key, policy write, child token, own secret-id, namespace create, audit device) | sign-only policy, no default policy, TTL 60 s | L | integ 15 probes, all ≥400 |
| V7 | Malicious tenant admin (AV-ADM, tenant B) | reach tenant A | namespace + ACL + broker binding | M (OpenBao cross-namespace CVE history) | integ `tenant_b_admin_cannot_reach_tenant_a` |
| V8 | Broker bug / misconfiguration (confused deputy) | broker grants target the agent should not have | broker acts as agent identity; OpenBao ACL independent | L | integ `openbao_acl_is_independent_second_layer` |
| V9 | Revoked agent / stale broker replica | keeps using credentials | secret-id destroy + accessor revoke; short TTL | L (in-flight call window) | integ `revocation_takes_effect` incl. stale replica |
| V10 | Operator of logs / support staff | reads secrets in logs | redacting writer, closed schemas, canaries | M (redaction is best-effort for unknown values) | integ `no_secret_in_logs_or_responses` |
| V11 | Same-user malware on desktop (AV-END) | reads keychain/DPAPI/Secret Service items, broker memory | agent in separate OS user/sandbox; hardware non-exportable keys; minimal local secret material | **H** (accepted: same-user malware defeats OS stores; qualification §5) | none possible; documented |
| V12 | Vault snapshot restore (AV-OPR) | resurrects revoked identities | ledger replay before serving; fail closed | M (until DATA implements kinds) | planned (`neg/restore_resurrects_secret_id`) |
| V13 | Network exfil by agent with tier-2 credential | sends DB creds to attacker | tool process gets credential, not model; Network broker destination allowlist; short TTL | M | planned |
| V14 | Supply chain (AV-SUP) | malicious OpenBao image / client | digest-pinned image, SBOM, patch SLA ≤7 days, client code review | M | `make vault-it` pins digest |
| V15 | Approval-key compromise | mint arbitrary capabilities | key in hardware (Secure Enclave/TPM) inside Supervisor; capabilities also need user-device signature (planned); vault ACL still bounds damage per agent | M | planned |

## 11. Open items
- O1 User/device approval signature and ledger freshness fields in the capability (POLICY/E2EE).
- O2 Dynamic DB credentials: **done as a tier-1 brokered `db.query`** in `services/secretsbroker` (see `vault.md`); tier-2 hand-out to a tool process via fd passing still open.
- O3 Config-declared audit device and a test that audit entries are HMAC'd (D3).
- O4 Ledger kinds in §8 implemented by DATA; broker reconcile-at-startup.
- O5 Network broker credential injection + destination allowlist.
- O6 Rust (`vaultrs`) review and OpenBao namespace compatibility test for the Desktop Supervisor.
- O7 Capability use counter is in-memory per broker; replicas need a shared single-use store (ledger or DB with unique constraint).

## 12. Prototype
- Code: `prototypes/vault/broker.go` (broker), `broker_test.go` (unit, runs in `make test`), `broker_vault_test.go` (build tag `vault`).
- Run: `make vault-it` (Docker/Colima; container `bb-vault-it`, `127.0.0.1:18300`, image `openbao/openbao:2.7.3@sha256:ba4b133e…`, root token from `openssl rand` per run).
- Result 2026-11-29: `--- PASS: TestOpenBaoBrokeredSecrets (1.82s)`, 11/11 subtests. Mutation spot-check: removing the tenant, policy-version or agent-channel check fails the unit test; removing the use counter fails the integration test.
- Not covered here: audit-device content, HA, namespace seal, performance. JWT workload identity and dynamic DB creds moved to `services/secretsbroker` (`vault.md`).
