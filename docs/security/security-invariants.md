# Security invariants (2026-11-29)

Every invariant names its enforcement layers and the test that fails when it breaks. "Layers" counts independent mechanisms (directive §3: never a single layer for a critical operation). Status uses §16; none is HUMAN_REVIEWED.

| ID | Invariant | Enforcement (layers) | Test | Status |
|---|---|---|---|---|
| INV-T1 | No row of tenant A is readable or writable in tenant B's scope | FORCE RLS permissive + RESTRICTIVE; composite FKs; HMAC transaction-bound scope | `TestTenantIsolation`, `TestReview2TokenReplay` | IT · AIR |
| INV-T2 | No SECURITY DEFINER function resolves names through a caller-controlled schema | `search_path = pg_catalog, pg_temp` on every `bb` function; catalog test; TEMP revoked | `TestReview2Catalog`, `TestReview2DefinerTempShadowing` | IT · AIR (schema `pool` not yet covered) |
| INV-D1 | No concurrent policy edit is lost | privilege (no app UPDATE) + CAS function + version trigger | `TestTransactionBoundaries` | IT · AIR |
| INV-D2 | A revoked grant, removed membership or revoked device never becomes active again | `revocation_guard` trigger (all roles) + receipts | `TestSecuritySensitiveUpdates` | IT · AIR |
| INV-D3 | No tracked change bypasses the revocation ledger | no app UPDATE on tracked columns + `bb.apply_entry` requires an HMAC receipt + per-target seq order | `TestSecuritySensitiveUpdates/app_has_no_direct_path`, `TestLifecycleReviewRound1/H2` | IT · AIR-r1 |
| INV-D4 | **A key release is denied if the ledger records a revocation of anything involved, whatever the main-DB state** | online nonce-bound HMAC authority + DB decision; fail closed on ledger error | `TestRevocationAuthority` (real same-DB `pg_restore`, partial restore, phantom, race) | IT (not yet AI-reviewed) |
| INV-D5 | A restored or changed database answers no decision until reconciled | fingerprint (sysid, timeline, db oid) + staleness + integrity failures close immediately | `TestRestoreReconciliation` | IT · AIR |
| INV-D6 | Legal hold blocks purge; once destruction starts a hold is refused, never silently ignored | state machine + CHECK constraint (2 layers, shown by mutation) | `TestDeletionLifecycle` (15 real races) | IT · AIR |
| INV-D7 | Purge deletes every stored object version and never deletes a live or foreign object | DB-derived tenant-namespaced key + lifecycle check + transition trigger + post-delete verification | `TestDeletionLifecycle/purge…`, `…/M8` | IT · AIR |
| INV-D8 | The runtime cannot mark content clean or opaque | `scan_state_guard` + column grants + publish-time recheck | `TestSecuritySensitiveUpdates/scan_state…` | IT · AIR |
| INV-O1 | An event is written iff its state change commits; event content is immutable | same transaction + `outbox_guard` | `TestTransactionBoundaries`, `TestReview2OutboxRelay` | IT · AIR |
| INV-K1 | KAS releases a key only through the BLACKBOX gateway's decision | KAS trusts only gateway-issued, key-bound tokens | `make ent-demo` step 10 (reproduced by the main session) | IT (dev; not AI-reviewed) |
| INV-K2 | A key request after revocation is denied | gateway decision (today a JSON grant store → moving to INV-D4) | `make ent-demo` steps 7–9 | IT (dev) |
| INV-W1 | Untrusted web content cannot call privileged desktop commands | Tauri capability allowlist + isolation-frame allowlist + argument validation | `ipc_acl`, `capabilities` tests (mock runtime) | IT (CI) |
| INV-W2 | A denied or offline open never modifies the file | helper contract + hash check | `denied_open` tests | IT (CI) |
| — | Agent isolation, broker non-bypass, E2EE relay blindness, approval non-reuse, update authenticity | not built | — | NOT_STARTED |

### Explicitly NOT an invariant (stated limits)
- Superusers or DBAs of the main DB bypass RLS and can disable triggers (`data-guarantees.md` §0).
- A joint rollback of the main DB and the ledger is undetected (`revocation-recovery.md`).
- Outbox delivery is at-least-once, not exactly-once.
- No ordering guarantee exists for events.
- Revocation does not recall keys or plaintext already delivered.
