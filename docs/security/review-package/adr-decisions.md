# ADR 0007-0014: decisions for the human approver

- Prepared 2026-11-30 by workstream F from the ADR texts on `main` 42c0448 and the code they describe. Every ADR here is **proposed**; none is accepted. This file asks for **separate yes/no answers**; it does not ask for, and must not be read as, a blanket approval.
- Answer format suggested: `ADR-00NN Qk: yes / no / yes with condition …`. A "no" on any question keeps the ADR proposed.
- "Tested" below means a test exists and was run on 2026-11-30 (`docs/work/evidence/ADVERSARIAL.md`); it never means "approved".

---

## ADR-0007: Secrets vault backend (OpenBao) and Secrets Broker
- **Decision:** OpenBao 2.7.x (MPL-2.0, pinned by digest) behind a broker interface; agents never talk to the vault; every operation needs a capability accepted by `Authorizer.Verify` before any identity request; the broker logs in per operation with a 60 s EdDSA workload JWT bound to one (tenant, agent, scope) and templated ACLs; brokered operations only (`db.query` with dynamic credentials, `http.call` with injected bearer); terminate = kill flag + accessor/prefix revoke + entity disable; rotation by a write-only identity; provisioning refuses tampered pre-existing state.
- **Alternatives rejected:** HashiCorp Vault ≥1.15 (BSL 1.1, namespaces enterprise-only); Infisical (key features in `ee/`); OS stores only (no same-user isolation); build our own.
- **Security consequences:** + capability binding stops replay, parameter swap, cross-agent and cross-tenant use (`TestOpenBaoSecretsBroker`, 16/16, run 2026-11-30); + vault-level revocation survives a stale broker. − The broker is a high-value component: today the `IdentitySource` signs a JWT for any registered workload the broker asks for (VAULT F1, open); operator identities are global, not per tenant; OpenBao JWT auth has no `jti` replay protection inside the 60 s lifetime; redaction is exact-value only.
- **Questions:**
  - Q1. Do you accept OpenBao 2.7.x (MPL-2.0) as the managed vault backend for SaaS and on-prem? (yes/no)
  - Q2. Do you accept that agents never receive raw secrets, and that a "raw secret" operation is out of scope until a separate ADR? (yes/no)
  - Q3. Is a 60 s per-operation workload JWT without `jti` replay protection acceptable, given ACL scoping to one role/secret? (yes/no)
  - Q4. Must VAULT F1 (issuer binds each JWT to a capability it verified) be fixed before any production use? (yes/no)
  - Q5. Do you accept global (not per-tenant) `lease-admin` and `rotator` operator identities for the first release? (yes/no)
  - Q6. Do you accept that the rotator can overwrite (not read) any registered KV secret (integrity/DoS, not disclosure)? (yes/no)

## ADR-0008: Mobile ↔ desktop E2EE protocol
- **Decision:** Noise rev 34 via `snow` 0.10.0 (`25519`/`ChaChaPoly`/`BLAKE2s` only); pairing `Noise_IKpsk1` with QR-carried static key, identity key and one-time PSK; sessions `Noise_KK` with pinned statics; negotiation bound into the prologue with `MIN_VERSION`; one session per purpose; device identity a hardware P-256 key certifying the X25519 static; HPKE `mode_auth` only for queued offline payloads.
- **Alternatives rejected:** XX + manual fingerprint; IKpsk2 (prototype showed msg1 accepted without PSK proof); MLS/OpenMLS (over-scoped); libsignal (AGPL); WireGuard/boringtun (IP tunnel); age; custom P-256 DH in Noise.
- **Security consequences:** + small analysable surface, adversarial unit tests (27 passed, `cargo test`, 2026-11-30). − `snow` has no formal audit; no post-quantum protection (recorded traffic); no post-compromise security beyond re-handshake; relay sees metadata; Noise static key is software (wrapped). Nothing is integrated: no relay, no app.
- **Questions:**
  - Q1. Do you accept Noise (rev 34) as the protocol family for live mobile↔desktop channels? (yes/no)
  - Q2. Do you accept `snow` 0.10.0 without a formal audit, given our own review cost (E2EE-Q2)? (yes/no)
  - Q3. Is the IKpsk1 pairing composition (QR static + identity key + one-time PSK) acceptable pending an external cryptographer's review? (yes/no)
  - Q4. Is a v1 without post-quantum protection acceptable (E2EE-Q3)? (yes/no)
  - Q5. Is a software X25519 static key wrapped by a hardware key acceptable (E2EE-Q4)? (yes/no)
  - Q6. Must an external cryptographer review the protocol before the status may move past DESIGNED? (yes/no)

## ADR-0009: Security Supervisor capabilities, approvals, revocation and kill switch
- **Decision:** capability = Ed25519-signed canonical JSON (closed operation enum, scope, digest of exact params, policy version, nbf/exp, max_uses, nonce, embedded approval); tenant-scoped issuer keys; sensitive operations need a human approval signed by a registered approver ≠ requester ≠ subject, re-verified at every enforcement point; online consume in PostgreSQL with the row derived from the token in SQL; kill/revoke via exclusive advisory locks; four DB roles (supervisor, enforcer, admin, auditor); per-tenant hash-chained audit verified by a keyless tool.
- **Alternatives rejected:** JWS/JWT library (algorithm agility foot-gun); Biscuit/macaroons (holder attenuation not needed); OPA/Cedar as the store (they are evaluators); supervisor-signed approvals (universal authority); FOR SHARE locks (kill starvation measured 8.5 s); offline-only verification.
- **Security consequences:** + an agent cannot forge, widen, replay or cross-tenant a capability; one approval backs exactly one single-use capability (`TestPGCompromisedSupervisorRole`, run 2026-11-30); a compromised supervisor cannot lift a kill or rewrite audit undetected. − It can issue non-sensitive capabilities freely and write an `approve` event with a forged approval (detected by `bbauditverify`, not prevented); approver keys are software Ed25519 in the prototype; supervisor and auditor roles are global; ~100-120 consumes/s; a DB snapshot restore revives unexpired revoked capabilities; not yet wired into the sandbox/broker `Authorizer`.
- **Questions:**
  - Q1. Do you accept Ed25519 over canonical JSON with a domain-separation prefix as the capability format (no JWT library)? (yes/no)
  - Q2. Do you accept software Ed25519 approver keys for a pilot, with hardware P-256 required for production? (yes/no)
  - Q3. Is "detect, not prevent" acceptable for forged `approve` events written by a compromised supervisor role? (yes/no)
  - Q4. Is the list of sensitive operations in `internal/supervisor/capability.go` (mirrored in `sup.operation_sensitive`) complete for the first release? (yes/no — if no, which to add)
  - Q5. Must the supervisor state get the same rollback anchor as the revocation ledger before production? (yes/no)
  - Q6. Is "no offline mode" (unreachable DB = deny) the intended behaviour for an offline desktop? (yes/no)

## ADR-0010: External rollback anchor for the revocation ledger
- **Decision:** a single writer stores signed checkpoints `{ledger_id, counter, seq, head_hash, time}` (non-exportable KMS key) put-once in WORM storage with compliance retention in a separate administrative domain; every decision and reconcile verifies the chain from genesis against the newest checkpoint and fails closed when behind, forked, forged, future-dated or older than `MaxAge` (60 s); the anchor is required unless explicitly disabled.
- **Alternatives rejected:** checkpoint in a third DB (same domain); HMAC with the ledger key (operators can forge); transparency log (heavier; reconsider for self-hosting); synchronous checkpoint per revocation (opt-in only); MinIO; skipping invalid newest objects.
- **Security consequences:** + joint DB+ledger rollback is detected back to the newest checkpoint, including row-paste restores (`TestRollbackAnchor`, run 2026-11-30). − Key release depends on WORM availability (bounded by `MaxAge`) and on the writer; a window after the newest checkpoint remains; anyone with WORM write access can force denials; NTP required. **Not wired in the shipped services today** (`cmd/control/datapool.go:212` `DisableAnchor: true`; `bbkasdecide` dev opt-out) — in progress elsewhere.
- **Questions:**
  - Q1. Do you accept signed checkpoints in WORM + KMS (not a transparency log) as the anchor for SaaS? (yes/no)
  - Q2. Is `MaxAge` = 60 s (key release continues on a cached checkpoint for up to 60 s while WORM is unreachable) acceptable? (yes/no)
  - Q3. Is a residual window "revocations after the newest checkpoint (normally ms, worst case the writer interval) can be resurrected by a joint rollback" acceptable? (yes/no)
  - Q4. Will INFRA provide a separate cloud account/administrator for the WORM bucket and KMS key (ADR consequence; nothing provisioned)? (yes/no)
  - Q5. For self-hosted deployments where one admin controls everything, is the anchor's protection to be documented as "none" until a third-party witness exists? (yes/no)
  - Q6. Must the anchor be wired (no `DisableAnchor` in any production binary) before release? (yes/no)

## ADR-0011: Key release needs an end-user-bound capability verified outside the gateway
- **Decision:** KAS trusts only the control-plane capability authority; the gateway holds no signing key; a capability (ES256 `at+jwt`, aud `bb-kas`, one tenant + one asset, asset classification, 60 s, `cnf.jkt` = the user's DPoP key, no roles) is minted only after the control plane verifies the end user's IdP token and DPoP proof itself and decides with `bb.access_allowed` + the ledger; the gateway forwards rewraps unchanged after its own checks and an execution-time re-check; `(jkt, jti)` replay caches with per-subject quotas.
- **Alternatives rejected:** keep the gateway minting and add a KAS-side PDP (`authorization.v2`) that re-verifies the user (KAS's PDP sees only the gateway-minted token unless the user token is forwarded; more upstream surface; deferred); control plane signs a KAS token bound to the *gateway's* DPoP key (gateway can still re-sign the SRT and swap the ephemeral key); the ADR-0006 design itself (gateway as sole issuer = the F-B-1 oracle).
- **Security consequences:** + a fully compromised gateway without a user's private key obtains no DEK share (demo G0-G8, mutations M6-M10 recorded in `TDF-GW.md`). − A user's own valid capability works directly at KAS for ≤ 60 s, skipping gateway checks and the re-check (10d, R5); the gateway can still deny service and ask the re-check endpoint about capabilities it relayed; capability key in memory, regenerated per start (no HA); replay caches per process; the control plane becomes a crypto-relevant trust anchor.
- **Questions:**
  - Q1. Do you accept moving the key-release trust anchor from the gateway to the control-plane capability authority? (yes/no)
  - Q2. Is a 60 s capability lifetime acceptable, given that revocation inside it is enforced only by an honest gateway's re-check? (yes/no)
  - Q3. Is it acceptable that a user can present her own capability directly to KAS (gateway profile checks and audit skipped on that path)? (yes/no)
  - Q4. Must the capability signing key live in an HSM/KMS with JWKS rotation before production (CRYPTO-03)? (yes/no)
  - Q5. Must gateway→KAS use mTLS (F-B-2) before production? (yes/no)
  - Q6. Is RSA-2048 OAEP-SHA1 key wrapping (upstream default, SEC-Q2, `opentdf-sha1.md`) acceptable for the first release? (yes/no)

## ADR-0012: Agent sandbox (Protected Workspace)
- **Decision:** primary boundary = an OCI container on a Linux kernel (Linux engine, or a Linux VM via Virtualization.framework on macOS), launched with no network, empty read-only image, allowlisted bind mounts, uid 65534, no capabilities, cgroup/rlimit limits, `bbinit` forced as PID 1 applying Landlock (fail closed below ABI 4); egress only through a relay to the network broker with per-request `Authorizer.Verify`, credential injection and reflection refusal; Seatbelt not a product boundary; gVisor optional; Windows design only.
- **Alternatives rejected:** bwrap on the host (no macOS); Seatbelt as macOS boundary (deprecated); per-sandbox microVMs (cost); Windows Sandbox (single-instance).
- **Security consequences:** + all 34 expected-denied cases of `TestSandboxAdversarial` denied in the 2026-11-30 run (macOS host, engine in the Colima Linux VM); hostile images refused (`TestHostileImages`). − Root-ful engine: a container escape is VM root (macOS) or host root (Linux); the default Colima VM mounts the user's home read-write; UDP not covered by Landlock (safe only with `--network none`); HTTP-only broker (real Claude Code/Codex cannot run yet); engine default seccomp; no Windows backend.
- **Questions:**
  - Q1. Do you accept "container on a Linux kernel (VM on macOS)" as the Protected Workspace boundary? (yes/no)
  - Q2. Must production use a dedicated VM profile that mounts only the workspace root (creates a second VM on user machines)? (yes/no)
  - Q3. Is a root-ful engine acceptable for a pilot, with rootless/userns-remap/gVisor required later? (yes/no)
  - Q4. Is the engine's default seccomp profile acceptable, or must BLACKBOX ship its own? (yes = default acceptable / no)
  - Q5. Is "no Windows agent isolation" acceptable for the first release (Windows agents unsupported)? (yes/no)
  - Q6. Is best-effort credential-reflection detection acceptable as a second layer behind "never inject into untrusted destinations"? (yes/no)

## ADR-0013: Crypto agility and post-quantum plan
- **Decision:** no experimental PQ now; adopt PQ only through a standard mechanism shipped by a vetted upstream after SEC approval; version formats instead of negotiating algorithms; key ids everywhere; routine rotation per key class; no non-standard change to clear a finding; planned v2 formats for scope tokens, ledger MACs, cursors, `subKey` (HKDF), capabilities and the `.blackbox` profile; staged TDF wrap migration (add new kid, interop gate, re-wrap or re-encrypt).
- **Alternatives rejected:** OpenTDF `hpqt`/`mlkem` preview flags; home-made hybrid combiner; ML-KEM-as-PSK inside Noise; private OAEP-SHA-256 fork.
- **Security consequences:** + no unreviewed crypto enters the product. − Harvest-now-decrypt-later exposure for long-lived TDF wrapped keys and recorded E2EE traffic remains until upstream ships standard PQ; current formats have no key ids (DOC-F-2), so rotation needs format changes first; the ledger MAC is symmetric (every verifier can forge, DOC-F-4).
- **Questions:**
  - Q1. Do you accept "no PQ until a standard upstream mechanism" for TDF key wrapping? (yes/no)
  - Q2. Which TDF wrap target do you choose: `rsa:4096` (same OAEP-SHA1) or the all-EC path once upstream marks it GA? (answer one)
  - Q3. For existing files after a KAS key change: re-wrap inside KAS as a privileged job (yes) or re-encrypt through the lifecycle (no)? (SEC-Q9)
  - Q4. Must the ledger MAC move to an asymmetric KMS signature so verifiers cannot forge (DOC-F-4)? (yes/no)
  - Q5. Do you accept the v2 format plan (key id + version inside the MAC) as a prerequisite before any key rotation? (yes/no)

## ADR-0014: Mobile architecture
- **Decision:** v1 = sign-in/enrolment, sensitive-action approval, device/session revocation and kill switch (viewing deferred); native Swift/Kotlin with one shared Rust core via UniFFI; identity and approval keys in Secure Enclave/StrongBox; attestation as a signal, not a gate; OIDC code + PKCE via system browser; DPoP with hardware keys; SPKI pinning for SaaS; memory-only plaintext; screen protections documented as deterrence.
- **Alternatives rejected:** cross-platform UI for key handling; embedded WebView login; PWA; native TDF decryption on day 1.
- **Security consequences:** + approvals become hardware-bound and biometric-gated; one reviewed core. − Depends on four unfinished tracks; paid accounts and macOS runners; attestation is operationally heavy; iOS cannot prevent screenshots. **Mobile is outside the current scope freeze**; nothing is implemented.
- **Questions:**
  - Q1. Do you accept the narrow v1 scope (no document viewing on mobile)? (yes/no)
  - Q2. Must approvals require a hardware-backed key (no software fallback) (ADR-0014 Q2)? (yes/no)
  - Q3. Are biometrics required for viewing as well as approvals (ADR-0014 Q3)? (yes/no)
  - Q4. Is SPKI pinning with a backup pin required for SaaS only, and not for self-hosted tenants (ADR-0014 Q4)? (yes/no)
  - Q5. Do you approve spending on Apple/Google developer accounts, push credentials and macOS CI runners (ADR-0014 Q5)? (yes/no — spending decision)
