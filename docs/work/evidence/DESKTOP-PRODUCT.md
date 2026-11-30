# DESKTOP-PRODUCT evidence: desktop product completion (viewer + bbhelper + device binding)

- Date: 2026-11-30 · Author: Claude (workstream C) · Branch `desk/product-completion` from main `42c0448`
- Evidence level: see the status table; nothing here is HUMAN_REVIEWED or AI_REVIEWED. Personal-data
  pre-commit check: clean.
- Claim categories (PREVENTION / BEST-EFFORT RESTRICTION / DETECTION / DETERRENCE / UNSUPPORTED) and the per-OS
  plaintext table: `docs/product/desktop-support-matrix.md`. Windows checklist (never performed yet):
  `docs/product/desktop-windows-manual-verification.md`.

## Status per item

| Item | Status | Category |
|---|---|---|
| File association `.blackbox` (config; macOS `RunEvent::Opened` → open; Win/Linux single-instance plugin forwards argv) | IMPLEMENTED; config + URL→path UNIT_TESTED; shell double-click and single-instance **not observed** (manual) | usability |
| Protected file opening E2E | INTEGRATION_TESTED (macOS, real stack) | PREVENTION (server) |
| Device enrollment (device key in OS keystore → `bbhelper enroll` → gateway → `bbkasdecide` → `bb.devices` pending) | INTEGRATION_TESTED (macOS real stack + Postgres/ledger integration test) | PREVENTION (server) |
| Key release requires approved, non-revoked device (`BBKD_DEVICE_BINDING=required`; row AND last ledger `device.state` = approved; also enforced in the gateway's execution-time re-check) | ADVERSARIAL_TESTED (unit + integration + E2E; mutations MD1–MD5b killed) | PREVENTION |
| Denial UI: cat SVG (original), distinct copy for no access / revoked / expired session / sign-in / offline / device not enrolled / not approved / revoked / grant expired; enrollment screen | UNIT_TESTED (vitest/jsdom); codes observed from the real stack in E2E-8 | usability |
| Revocation (grant → `ACCESS_REVOKED`; device → `DEVICE_REVOKED`) | INTEGRATION_TESTED (macOS) | PREVENTION for future key releases; does **not** recall plaintext already shown |
| Session expiration (`SESSION_EXPIRED` / `AUTH_REQUIRED`), restart (10-min client reuse cap, device key kept) | UNIT_TESTED | PREVENTION (server expiry) + BEST-EFFORT client cap |
| Network disconnection → `OFFLINE`, fail closed, no offline cache | INTEGRATION_TESTED (gateway container frozen, `docker pause`) | PREVENTION |
| Temp files / plaintext exposure | INTEGRATION_TESTED (macOS scans, unchanged forensic tests) | BEST-EFFORT RESTRICTION |
| Clipboard restrictions | UNIT_TESTED (mutations MC1, MC2 killed) | BEST-EFFORT RESTRICTION |
| Print restrictions | UNIT_TESTED (MP1, MP2 killed) | BEST-EFFORT RESTRICTION |
| Screen capture: Windows `WDA_EXCLUDEFROMCAPTURE` (existing) / macOS `NSWindow.sharingType = None` + read-back (new) / Linux unsupported | IMPLEMENTED; Windows API result checked in CI on a runner window; macOS read-back see "macOS capture" below; **no capture tool was ever run against it on any OS** | BEST-EFFORT RESTRICTION |
| Watermark: user, device id, session id, time (moving + tiled) | UNIT_TESTED (MW1, MW2 killed); labels from the real stack E2E-3 | DETERRENCE |
| Crash: no core dumps (existing); panic prints fixed text, no payload/location | UNIT_TESTED (`panic_output_carries_no_payload`, MK1) | BEST-EFFORT RESTRICTION |
| Secure updates | NOT_IMPLEMENTED deliberately (no updater; guard test `no_unsigned_update_path`); plan in `docs/ops/code-signing.md` | UNSUPPORTED |
| Install / uninstall | MSI/NSIS/app built by existing CI; uninstall leaves keystore entries (documented); nothing new tested | — |
| Support matrix + Windows manual package | IMPLEMENTED (docs) | — |

## Design (what changed)

Server (`services/control`):
- `internal/db/devices.go`: `KeyThumbprint` (RFC 7638), `EnrollDevice` (pending row, `key_assurance='software'`,
  ≤ 20 per membership, active membership only, same key returns the existing row incl. a revoked one),
  `DeviceState` (DB rows whose canonical JWK hashes to the proof key's `jkt` + online ledger `TargetState`;
  approved only if row AND last ledger fact say approved; revoked anywhere is final). No migration needed
  (reserved 0010 unused): `bb.devices` already had `public_key`, `state`, revocation guards and the ledgered
  `device.state` kind.
- `cmd/bbkasdecide`: `POST /v1/devices/enroll` (gateway mTLS identity + end-user token + DPoP proof for
  `/bb/v1/device-enroll/{tenant}`; only the proof key itself, public P-256 only), `POST /v1/admin/devices/state`
  (admin mTLS; approved|suspended|revoked via `SetDeviceState`). Capability: device check before the grant
  check; `DEVICE_NOT_ENROLLED` / `DEVICE_UNAPPROVED` / `DEVICE_REVOKED`. Recheck: device revoked inside the
  60 s capability lifetime → `{"allow":false}` (capability now exposes `cnf.jkt`). Grant denials refined to
  `ACCESS_REVOKED` / `POLICY_EXPIRED` (main-DB read used only to choose the message of a deny).
  `BBKD_DEVICE_BINDING` must be `required` or `disabled-dev-only`, otherwise the service refuses to start.
- Gateway: `POST /bb/v1/device-enroll/{tenant}` relay (strict body, audit `device.enroll`), denial reason passed
  through to audit.
- `infra/dev/opentdf/compose.yaml`: `BBKD_DEVICE_BINDING=${BB_ENT_DEVICE_BINDING:-required}`. `demo.sh`
  (ent-demo) sets `disabled-dev-only` explicitly: its CLI runs and raw attacker requests use a fresh DPoP key per
  run (no enrolled device). ent-demo step 9 now expects `ACCESS_REVOKED` (was `ACCESS_DENIED`).
- `bbent-admin device-state --tenant --device --state`.

Helper (`services/bbhelper`): `readSession` keeps a well-formed private P-256 key even without a token (the
device key) and `login` reuses it; `bbhelper enroll (--tenant|--file) [--session-stdin]`; allow results carry
`viewer: {user, device}` labels (charset-bounded); capability transport errors → `OFFLINE` (TLS/cert errors stay
`DEPENDENCY_UNAVAILABLE`); 403 reasons passed through only from a fixed set.

Viewer (`apps/desktop`): `DeviceKeyStore` (keystore service `dev.blackbox.viewer.device`, one entry, strict
JWK shape, survives sign-out); stdin = session, else `{"dpop_jwk": device key}`; first returned key becomes the
device key. New IPC command `enroll_device` (no arguments; uses the last validated path natively) added to the
build manifest, capability, isolation allowlist and ACL tests. Views: denied (+Enroll button only for
`DEVICE_NOT_ENROLLED`), enrolled (device UUID for the admin), allowed (watermark with user/device).
macOS capture exclusion with read-back; `RunEvent::Opened`; `tauri-plugin-single-instance =2.5.5`
(2026-10-28, Rust-only, Windows/Linux); panic hook with fixed text (+ native dialog in the app).

## Commands and results (local, macOS arm64)

```
make lint                                   -> rc 0
make test                                   -> rc 0
make ent-build                              -> ok (gofmt, vet -tags ent, go test -race ./... in services/bbhelper)
make integration IT=bb-c-it IT_PG_PORT=57450 IT_S3_PORT=57451 IT_BAO_PORT=57452 IT_ARGS='-run TestDeviceBinding -v'
  --- PASS: TestDeviceBinding (297.90s)
      a_row_approved_outside_the_ledger_does_not_approve · a_restored_row_cannot_un-revoke_(ledger) ·
      bounded_per_membership · removed_membership_cannot_enroll   (all PASS)
cd services/control && go test -race ./cmd/bbkasdecide/   -> ok (TestHandler, TestDeviceBinding, TestDeviceBindingConfig)
cd apps/desktop && npx vitest run           -> Tests 38 passed (38)
cd apps/desktop/src-tauri && cargo test --locked
  lib 43 passed · capabilities 7 · denied_open 6 · device_product 5 · ipc_acl 7 · login_session 7 · session_forensics 1
cargo fmt --check; cargo clippy --locked --all-targets -- -D warnings   -> clean
```

## Mutations (each applied by exact-string replacement, test run, source restored, test re-run PASS)

| ID | Mutation | Killed by |
|---|---|---|
| MD1 | capability ignores the device state | `TestDeviceBinding` (bbkasdecide) FAIL |
| MD2 | `deviceVerdict` approves on the row alone (ledger ignored) | `TestDeviceVerdict` FAIL ("row approved, no ledger entry") |
| MD3 | recheck ignores a revoked device | `TestDeviceBinding` recheck FAIL |
| MD4 | enrollment accepts a key other than the proof key | `TestDeviceBinding` ("another key") FAIL |
| MD5 | explicit `"d"` pre-check removed | **SURVIVED** — redundant: a private JWK parses as `ECDSAPrivateKey` and the public-key type check refuses it. The pre-check was removed; MD5b mutates the real check |
| MD5b | private keys converted to public and accepted | `TestDeviceBinding` ("private key") FAIL |
| MG6 | helper drops a token-less device key | `TestDeviceKeyWithoutTokenIsKept` FAIL |
| MG7 | helper passes any 403 reason through | `TestDenyReasonAndTransport` FAIL |
| MP1 | `window.print` override removed | vitest "window.print cannot be restored" FAIL |
| MP2 | `@media print` blanking rule removed | vitest stylesheet test FAIL |
| MC1 | `copy` listener removed | vitest "copy, cut, select and drag are cancelled" FAIL |
| MC2 | Ctrl/Cmd+C no longer blocked | vitest shortcuts test FAIL |
| MW1 | watermark without user/device | vitest allow-view test FAIL |
| MW2 | no watermark in the allowed view | vitest allow-view test FAIL |
| MU1 | `OFFLINE` copy missing | vitest denial-states tests FAIL |
| MS1 | viewer never sends the device key to the helper | `device_key_outlives_the_session_and_is_reused_for_login` FAIL (`tests/device_product.rs:103`) |
| MK1 | panic hook prints the panic info | first attempt **SURVIVED for the wrong reason**: `cargo test --test device_product` does not rebuild examples, so the stale `panic_probe` ran. Redone as MK1b with `cargo build --example panic_probe` first → `panic_output_carries_no_payload` FAIL ("panic payload leaked: … panicked at examples/panic_probe.rs:9:5") |

## Real E2E (`BB_ENT_NAME=bb-c BB_ENT_PORT_BASE=593 BB_ENT_WAIT_ITER=1500 bash apps/desktop/scripts/e2e-real.sh`)

Control plane with `BBKD_DEVICE_BINDING=required`. Verbatim excerpt of run 6 (paths redacted):

```
=== E2E-1: alice opens on a new device (browser login, PKCE) -> device not enrolled
    outcome: deny reason=DEVICE_NOT_ENROLLED
    PASS [1] deny DEVICE_NOT_ENROLLED · PASS one system-browser login · PASS session stored in the OS keystore
    PASS [1] device key stored in the OS keystore (separate entry) · PASS the session's DPoP key IS the device key
=== E2E-2: alice enrolls this device -> pending
    enroll: state=pending device_id=2566b2a0-944f-4037-8e43-82a55a9f2b75
    PASS [2] device registered as pending · PASS enrollment reused the cached session (no 2nd login)
    outcome: deny reason=DEVICE_UNAPPROVED   PASS [2] open with a pending device
=== E2E-3: administrator approves the device (ledgered) -> alice opens
    bbent-admin: device-state … state=approved -> {"result":"change"}
    outcome: allow mime=application/pdf bytes=224 sha256=6e214020…6dfe   PASS [3] plaintext sha256 equals the original
    watermark label: user=alice device=W7pxZEvuE5Q_Vo86   PASS [3] · PASS no second browser login
=== E2E-4: bob (approved device, no grant) -> no access
    DEVICE_NOT_ENROLLED → enroll pending → approved → outcome: deny reason=ACCESS_DENIED   PASS [4]
=== E2E-5: network disconnection: gateway frozen -> fail closed OFFLINE
    PASS [5] docker pause bb-c-gateway · outcome: deny reason=OFFLINE   PASS [5]
    PASS [5] gateway unpaused and healthy · outcome: allow   PASS [5] allow again once online
=== E2E-6: administrator revokes alice's DEVICE (grant untouched) -> denied
    bbent-admin: device-state … state=revoked -> {"result":"change"}
    outcome: deny reason=DEVICE_REVOKED   PASS [6] although the grant still allows · PASS session was reused
    enroll: state=revoked …   PASS [6] re-enrolling the revoked key does not reset it · PASS still DEVICE_REVOKED
=== E2E-7: alice on a NEW device key (re-enrolled + approved), then grant revoked
    DEVICE_NOT_ENROLLED → enroll → approved → allow   PASS [7]
    bbent-admin: revoke … -> {"result":"change"} · outcome: deny reason=ACCESS_REVOKED   PASS [7]
=== E2E-8: every denial seen has its own denial-screen copy (src/reasons.ts)
    PASS [8] distinct denial states exercised: {"ACCESS_DENIED", "ACCESS_REVOKED", "DEVICE_NOT_ENROLLED",
             "DEVICE_REVOKED", "DEVICE_UNAPPROVED", "OFFLINE"}
=== E2E-9: leakage checks
    PASS [9a] plaintext marker never appeared under the helper TMPDIR during any open (432849 full scans while helper ran); hits=[]
    PASS [9b] no plaintext, access token or DPoP/device private key in any file of the run dir incl. audit logs (5 files); hits=[]
=== E2E-10: PASS session and device-key keystore entries deleted
E2E PASSED (alice, bob)
files read: 25947, bytes: 1019876634 … result: CLEAN
unified-log lines containing marker: 0 · Spotlight hits: 0
e2e-real: PASS
```

The forensic scan listed one empty `bbviewer-session-*` folder: left by the SIGTERM'd local capture check
(below), no document was ever opened in it; deleted by hand afterwards. Denial-screen rendering is tested in
vitest; E2E-8 checks that each code the real stack produced has its own copy.

Honest record of earlier runs (same day, host load 12–73): run 1 Keycloak not up within 20 min (wait made
overridable, 50 min used); run 2 Keycloak admin token expired mid-provisioning (HTTP 401) → `provision-keycloak.sh`
fetches a token per call; run 3 `bbent-admin provision` IdP timeout → `up.sh` retries provisioning (idempotent)
3×; run 4 passed E2E-1…E2E-5 (OFFLINE), then the gateway never became healthy after `docker stop/start` because the
platform container shares the gateway's network namespace → run 5 aborted by me (own PID), offline simulation
changed to `docker pause/unpause`; run 6 PASS. An earlier attempt on port base 575 was abandoned: ports
57501–57503 were in use by another workstream (base 593 used instead).

## macOS capture

Local run on macOS 26.2 (arm64): debug `blackbox-viewer` started for 10 s (no helper configured), stderr:
`bbviewer: capture active` — i.e. `setSharingType(None)` was applied and `sharingType()` read back `None`.
This proves only the window property. No screenshot tool, `screencapture`, ScreenCaptureKit app or screen
share was run against it; Apple-side behaviour is unverified and reported unreliable on recent macOS.
CI cannot verify it (no interactive capture on runners; the macOS CI job does not open a window).
The process was ended with SIGTERM, so its empty per-run WebView folder was not wiped (removed at a later
start after 24 h; no document was opened).

## Shared contracts changed (integration registry)

- New endpoints: bbkasdecide `POST /v1/devices/enroll`, `POST /v1/admin/devices/state`; gateway
  `POST /bb/v1/device-enroll/{tenant}`. Not added to `packages/contracts/openapi.yaml`: that file describes the
  control API only and none of the existing bbkasdecide/gateway endpoints are in it — orchestrator decision.
- New config: `BBKD_DEVICE_BINDING` (required | disabled-dev-only; no default). Not gated on a production
  environment flag (bbkasdecide has none; same as `BBKD_ROLLBACK_ANCHOR`) — open finding.
- New reason codes: `ACCESS_REVOKED`, `DEVICE_NOT_ENROLLED`, `DEVICE_UNAPPROVED`, `DEVICE_REVOKED`, `DEVICE_LIMIT`,
  `OFFLINE`, `SESSION_EXPIRED` (viewer-side). Not yet in `packages/contracts` error codes.
- Key-release semantics: capability now additionally requires an approved device (registry §4 unchanged for
  `AccessAllowedAs`; the device check is a separate conjunct in bbkasdecide).
- No migration (0010 unused). No new ledger kind (uses `device.state`).
- Dev stack scripts (shared with every workstream using `infra/dev/opentdf`): `provision-keycloak.sh` fetches a
  fresh admin token per call; `up.sh` retries the idempotent `bbent-admin provision` up to 3×. Both only make
  start-up survive a loaded host; no security behaviour changes.

## Open findings / limitations

1. Device keys are software P-256 keys in the OS keystore; no TPM/Secure Enclave, no attestation. A same-user
   attacker who exports the keystore entry has the device.
2. Enrollment is self-service to *pending*; approval is an admin action keyed by device UUID that the user reads
   off the screen. No admin UI, no out-of-band confirmation of which physical device it is.
3. The device check is ledger-verified but not checked against the rollback anchor.
4. `DenyReason` reads the main DB only to choose a message (`ACCESS_REVOKED` vs `ACCESS_DENIED`); it never
   allows. It reveals to a user that they once had a grant (they knew).
5. ent-demo runs with device binding disabled (documented in `demo.sh`); ent-demo/ent-mutation were not re-run in
   this workstream (host load; orchestrator limit of one Keycloak stack at a time). Its step 9 expectation changed.
6. Revocation stops future key releases only; a document already on screen stays until the view changes, and
   anything captured/photographed earlier is out of reach.
7. Windows: nothing new was run on a real Windows desktop; bbhelper.exe still not WER-excluded; uninstall leaves
   Credential Manager entries.
8. macOS `sharingType = None` is reported ineffective against ScreenCaptureKit on recent macOS; never tested with a
   capture tool.
9. Process note: early in the session one `pkill -f scripts/e2e-real.sh` was used to stop my own run; it matched by
   name, not PID, so it could have affected another agent's run of the same script (none was visible). Later runs
   stopped only own PIDs/containers.
