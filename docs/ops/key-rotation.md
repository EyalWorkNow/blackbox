# Key rotation: what is supported, what is a gap

Inventory: `docs/security/crypto-inventory.md`. Statuses are about ROTATION, not about the key's use.
"Supported" means the code accepts a new key; nothing below was rotated in a production-like setting.

| Key | Where | Key id / multi-key? | Rotation today | Status |
|---|---|---|---|---|
| Scope key (`bb.scope_key`, `BLACKBOX_SCOPE_KEY_FILE`) | main DB row `id=1` + every API / reconciler process | **single key, no kid** | Overwrite possible (`control migrate` with a new file → `db.SetScopeKey` upserts row 1), but every process holding the old key fails all tenant-scoped queries until restarted with the new file (tokens are HMACed per transaction, TTL 30 s) | GAP OPS-K1: requires a maintenance window; no dual-key acceptance. Procedure below is DOCUMENTED, not tested |
| Ledger RECEIPT key (`ledger_key`, `bb.ledger_key`, `BLACKBOX_LEDGER_KEY_FILE`) | ledger DB + main DB + reconciler | **single key, no kid**; every entry's MAC is verified from genesis | Not supported: replacing it makes every existing entry fail verification (`ledger: hash chain broken`), decisions fail closed | GAP OPS-K2: needs a versioned key table + per-entry key id (design change, DATA track) |
| Ledger STATE key (`ledger_state_key`, `BBKD_LEDGER_STATE_KEY`) | ledger DB + decision process | single key | Answers are MACed per request (not stored), so an overwrite (`ledger.SetStateKey`) followed by restarting the decision processes works; requests between the two steps fail closed | Supported with a short fail-closed window; DOCUMENTED, not tested |
| Capability signing key (`kascap.Authority`, ES256) | in memory of `bbkasdecide`, regenerated at every start; kid = JWK thumbprint | one key per process | Rotation = restart. KAS re-fetches the JWKS (kid changes). Capabilities have TTL ≤ 5 min; in-flight ones become invalid at restart | Supported (by design); multi-instance HA is NOT (each instance has its own key, the JWKS serves one) → SPOF, see spof.md |
| KAS key-encryption keys (OpenTDF `kas-r1`, RSA-2048) | OpenTDF platform keyring (`infra/dev/opentdf/opentdf.yaml`) | upstream keyring supports multiple kids and `legacy` keys | Upstream mechanism: add `r2` as current, keep `r1` as legacy for decrypting existing TDFs; re-wrap is per object | UPSTREAM-SUPPORTED, NOT TESTED here (gap OPS-K3) |
| bbidissuer agent JWT key (`BLACKBOX_IDISSUER_AGENT_KEY_FILE`, Ed25519) and per-tenant issuer keys (`TENANTS_FILE`) | issuer process + OpenBao `auth/jwt-agent` (public key) | single key per file | replace file + OpenBao role public key + restart; overlap not designed | DOCUMENTED gap OPS-K4 (VAULT track) |
| Rollback-anchor checkpoint key (KMS P-256) | cloud KMS (design) | pinned public key in config | `docs/ops/rollback-anchor.md` | DESIGNED, anchor not wired |
| Dev TLS / mTLS certificates | `infra/dev/opentdf/.state/tls` | n/a | see certificate-rotation.md | documented |
| Database passwords | `infra/dev/datapool/secrets/*.env` (dev) | n/a | `ALTER ROLE … PASSWORD` + update DSNs + restart; dev stack regenerates nothing automatically | DOCUMENTED |
| Desktop code-signing keys | release environment secrets | n/a | `docs/ops/code-signing.md` | human-owned |
| Secrets-broker / OpenBao keys | `services/secretsbroker` | OpenBao native rotation (`rotate.go`) | VAULT track | see `docs/security/secrets-architecture.md` |

## Scope key rotation (maintenance window; DOCUMENTED, not tested)
1. Generate: `openssl rand -hex 32 > scope.key.new` (0600, same custody as the old one).
2. Stop API servers and the reconciler (requests fail anyway once the DB key changes).
3. `BLACKBOX_SCOPE_KEY_FILE=scope.key.new control migrate` (owner credentials) — upserts `bb.scope_key`.
4. Start the reconciler and API servers with `scope.key.new`; ops-listener `/readyz` must reach 200.
5. Destroy the old key file; it remains in old backups (backups are as sensitive as keys).
Note the cursor key is derived from the scope key (`subKey(key, "cursor")`): pagination cursors issued before
the rotation become invalid (clients restart pagination).

## After a suspected compromise
See incident-response.md §Key compromise. For OPS-K1/K2 the honest answer is: the ledger receipt key cannot
be rotated without re-founding the ledger (new ledger id, `control ledger-init`, reconcile from a fresh
genesis), which loses the cryptographic link to past entries.
