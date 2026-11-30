# ROLLBACK-WIRING evidence: the rollback anchor in the running services

- Date: 2026-11-30 · Author: Claude (workstream F-anchor) · Branch `rollback/anchor-wiring` from main `42c0448`
- Evidence level: **INTEGRATION_TESTED (LOCAL only: PostgreSQL 18.7, RustFS 1.0.6 Object Lock COMPLIANCE, DEV Ed25519, OpenBao 2.7.3 dev mode) · ADVERSARIAL_TESTED (mutations below)**. Not AI_REVIEWED by an independent reviewer, not HUMAN_REVIEWED.
- **Not verified against any real external WORM or KMS.** AWS S3 / AWS KMS / GCS / Cloud KMS adapters are compile-only; the KMS ones are refused by the wiring (`not wired`). No cloud account was used or bought.
- Design and limits: `docs/security/rollback-resistance.md`, ADR-0010, runbook `docs/ops/rollback-anchor.md` §1a.

## 1. Why the anchor was disabled (investigation)
The library (`internal/checkpoint`, PR ROLLBACK) was complete, but nothing built it from configuration:
- `bbkasdecide serve|reconcile` and `control reconcile` had no settings for the WORM endpoint, bucket, prefix or credentials, the pinned public key, the signer, retention or the reader bounds (MaxAge, MaxSkew, Refresh, ColdStartTimeout).
- No process ran a `checkpoint.Writer`. `Lifecycle.Notify` existed, but the appends happen in other processes (`bbkasdecide serve` revokes, the Data Pool API creates grants), so in-process Notify could not reach a writer.
- There was no bootstrap path for the first checkpoint (a one-time human action) and no WORM in the dev stacks.
- Hence the explicit `…_ROLLBACK_ANCHOR=disabled-dev-only` in `infra/dev/opentdf/compose.yaml` and `infra/dev/datapool/up.sh`, and an unconditional refusal otherwise. Joint DB+ledger rollback was not detected in any running service.

## 2. What changed
- `internal/anchorwire`: `Load(lookup, prefix, Reader|Writer)` reads `<P>ENV`, `<P>ROLLBACK_ANCHOR`, `<P>LEDGER_ID`, `<P>ANCHOR_*` (P = `BBKD_` / `BLACKBOX_`, no new prefix). Every missing/malformed/forbidden setting is an error, so the process refuses to start. `CheckWORM`/`WaitWORM` refuse a bucket without Object Lock or an unreachable WORM at start-up. `RunWriter` = interval + ledger-head watch (`max(seq)` poll) so appends from any process are checkpointed. `Bootstrap` requires the inspected head (hex or `empty`) and an empty prefix.
- Environment rules: `disabled-dev-only` only with ENV `dev`/`test` (ERROR log + stderr warning); `dev-ed25519` signer only in dev/test; `http` WORM/OpenBao endpoints only in dev/test; `aws-kms`/`gcp-kms` refuse (not wired); `REFRESH ≤ MAX_AGE/4`, `RETAIN > MAX_AGE`, `INTERVAL < MAX_AGE`.
- `bbkasdecide serve`: anchor on every decision (`checkpoint.HashChain`: the process keeps holding only the ledger STATE key). `bbkasdecide reconcile`, `control reconcile`: anchor on every reconcile + the writer. New subcommands `bbkasdecide anchor-bootstrap`, `control anchor-bootstrap`.
- `checkpoint.Writer.OnWrite` (log hook); `checkpoint.Anchor.Status()` read-only health view for `/readyz` and the admin console (requested by the orchestrator).
- Decision logs now carry the error text for pending decisions (so "rollback detected" is visible).
- Dev stacks run WITH the anchor: `infra/dev/opentdf` (service `worm` = RustFS 1.0.6 pinned by digest, bucket `bb-anchor`, DEV Ed25519 key generated per clean run, bootstrap in `up.sh` §7b) and `infra/dev/datapool` (service `worm`, bootstrap once per ledger id; stack name/ports now overridable with `BB_POOL_NAME`/`BB_POOL_PORT_BASE`).
- Enterprise demo step **R** and ent mutants **M11/M12**.

## 3. Commands
```
go test -count=1 ./services/control/internal/anchorwire/ ./services/control/internal/checkpoint/
make integration IT=bb-f1-it IT_PG_PORT=57432 IT_S3_PORT=57434 IT_BAO_PORT=57436 \
  IT_ARGS='-timeout 40m -v -run "TestAnchorWiring|TestRollbackAnchor|TestS3ObjectLockWORM|TestBaoTransitSigner|TestAnchor|TestDisabledOnlyInDevOrTest|TestMisconfigRefused|TestValidConfig"'
BB_ENT_NAME=bb-f1 BB_ENT_PORT_BASE=574 BB_ENT_WAIT_ITER=1500 make ent-demo
BB_ENT_NAME=bb-f1 BB_ENT_PORT_BASE=574 BB_ENT_WAIT_ITER=1500 MUTANTS=M11,M12 make ent-mutation
make lint && make test
```

## 4. Observed output
RESULTS_PLACEHOLDER

## 5. Mutations
MUTATIONS_PLACEHOLDER

## 6. Open findings and limitations
- **LOCAL only.** RustFS and the DEV signer are run by the same person who could roll back the databases; the dev stacks prove code behaviour, not operator separation (rollback-resistance.md §5–6).
- **Dev stacks share one WORM credential** (RustFS root) between writer and readers, and the DEV seed sits in an env var. Production needs separate Put/Get/List vs Get/List identities and a non-exportable KMS key.
- **AWS/GCP**: no default credential chain is wired (static keys only); `aws-kms`/`gcp-kms` signers refuse start-up; GCS WORM not wired. Needs a human/INFRA decision and a real-account test (runbook §4).
- **Data Pool API reads** decide in SQL without the Go anchor check; a joint rollback reaches them only through the anchored reconciler refusing (decisions close at `max_staleness`, 60 s default). Wiring the anchor into the pool read path is open.
- **Writer clock ahead then corrected**: a writer whose clock jumped ahead writes a future-dated checkpoint; readers deny (ErrInvalid) and the corrected writer refuses to extend it until real time is within 5 s of it, so decisions stay closed for about (lead − 5 s). Fail-closed, shown in `TestAnchorWiring/clock…`.
- **Cold reader + older valid checkpoint** within MaxAge is accepted (documented residual §3.2), reproduced by the test.
- **Window** (rollback-resistance.md §3.1) unchanged: in the dev stack interval 10 s, watch 1 s, refresh 1 s.
- `BLACKBOX_ENV` for `control serve` (`config.Load`) still accepts `dev|staging|prod` only; the anchor loader also accepts `production`/`test`. Aligning them is for workstream E (config table).
- Under the shared host's load (load average ~70) timing-sensitive subtests needed generous bounds (MaxAge 6 s for staleness/partition subtests, 1 h where staleness is not the subject).

## 7. Shared contracts changed
- New config (existing prefixes): `BBKD_ENV`, `BBKD_ANCHOR_*`, `BLACKBOX_ANCHOR_*` (list in runbook §1a); `BBKD_LEDGER_ID` now also read by `serve`; `<P>ROLLBACK_ANCHOR` now `worm` | `disabled-dev-only` (dev/test only).
- New subcommands: `bbkasdecide anchor-bootstrap`, `control anchor-bootstrap`.
- New exported API: `checkpoint.Anchor.Status() AnchorStatus`, `checkpoint.Writer.OnWrite`.
- No migration.

personal-data pre-commit check: clean
