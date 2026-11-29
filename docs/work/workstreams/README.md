# Workstreams (2026-11-29)

| WS | Scope | Branch / PR | Base | State | Detail |
|---|---|---|---|---|---|
| A | Core security, database, authorization (DATA, later IAM/POLICY) | `data-03-tx-boundaries` #5, `data-04-deletion-lifecycle` #7 | main / #5 | #5 green, awaiting human review; #7 pushed after AI review r1 | `docs/work/evidence/DATA-03.md`, `DATA-04.md` |
| B | OpenTDF, crypto, protected-file lifecycle (OSS-01/02, CRYPTO-01, POLICY-03) | `ent/vertical-slice` #9 (draft) | main | real OpenTDF E2E demo, 29/29 checks | `B-opentdf.md` (on its branch) |
| C | Desktop viewer and endpoint security (DESKTOP-01..04) | `desk/windows-viewer` #6 (draft) | main | in progress | `C-desktop.md` (on its branch) |
| D | Startup Data Pool and investor rooms (POOL-01, ROOM-01/02/04) | `pool/vertical-slice` #8 (draft) | #5 | API slice, real PG + Keycloak, 12/12 mutations | `D-pool-rooms.md` (on its branch) |

## Blocked, waiting on a human (kept separate from active work)
| Item | Needs | Why it is not done automatically |
|---|---|---|
| Merge #5 → #7 → #8 | product owner (second reviewer impossible, OPEN-002) | never self-approve or bypass protection |
| gitleaks false positive in `desk/windows-viewer` history (fake test token, commit d253eee) fails `secrets` on every PR | product owner: rewrite that draft branch, or allowlist that one fingerprint | both actions were refused to the agents as security-control changes |
| Human SEC review of all SECURITY DEFINER functions, receipts and the ledger | human SEC (OPEN-003) | AI review ≠ human review |
| OpenTDF patent position | counsel (OPEN-008) | legal |

## Cross-workstream integration backlog (owned by A)
- Extend the catalog tests (search_path pin, TRUNCATE guard, table tripwire) to schema `pool` (D).
- D is stacked on #5 and predates DATA-04: on rebase, membership/asset updates must use `bb.apply_entry`, and new pool tables must join the tripwire.
- B: done on `ent/vertical-slice` (rev 2): the JSON grant store is replaced by the control-plane decision `bb.access_allowed` via `services/control/cmd/bbkasdecide` (fail closed when unreconciled), and revocation uses `db.Lifecycle.RevokeGrant`. Still open: audit to `bb.outbox`; ledgering grant *creation* (core DB change, owner A).
- C's helper interface must call B's gateway. No decryption path is implemented in C yet.
