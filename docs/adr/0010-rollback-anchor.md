# ADR-0010: External rollback anchor for the revocation ledger

- Status: **proposed. Requires human SEC + INFRA approval** (separate account, KMS key, retention). Nothing was provisioned.
- Date: 2026-11-29
- Deciders: SEC (approver), INFRA/OPS, ARCH. Drafted by a Claude agent.
- Tasks: ROLLBACK (master directive §9), follows DATA-04 (`revocation-recovery.md` §5)

## Context
- The DATA-04 revocation ledger lives in its own database, so a main-DB restore cannot resurrect access.
- A **joint** restore of the main DB and the ledger to the same backup is consistent, so it cannot be detected from inside. It resurrected a revoked grant in `TestRevocationAuthority/KNOWN_LIMITATION`.
- Any fix needs state that the DB/ledger operators cannot roll back or forge.

## Decision
1. **Signed checkpoints in WORM.** A single logical writer stores checkpoints `{ledger_id, counter, seq, head_hash, time}`.
   - **When:** every interval (default 10 s) and after every ledger append (`Lifecycle.Notify`, coalesced).
   - **Signature:** a non-exportable KMS asymmetric key (ECDSA P-256 or Ed25519).
   - **Storage:** put-once in WORM with compliance-mode retention, in a separate administrative domain.
   - **Precondition:** the writer signs only a head whose chain extends the previous checkpoint. It checks this with `VerifyPrefix`, a from-genesis chain check inside the ledger DB, plus `Since`. An empty prefix needs an explicit `Bootstrap`.
2. **Fail-closed reader on every decision and every reconcile.**
   - The reader keeps the chain up to the newest checkpoint in process memory, verified from genesis against the signed checkpoints.
   - Deny if the ledger head < checkpoint seq.
   - Deny if the ledger's facts for the decision's targets (seq ≤ checkpoint) differ from that verified chain. This was added after review H1: comparing one row in isolation was bypassable by pasting the row.
   - Reconcile re-verifies `1..seq` with `VerifyPrefix` against the in-memory hash.
   - The snapshot is taken before the head read (review M1).
   - Deny if the checkpoint is unverifiable, goes backwards, is future-dated beyond `MaxSkew`, or is older than `MaxAge` (default 60 s).
   - Bounded staleness when WORM is unavailable: the cached checkpoint is used until `MaxAge`. One refresher at a time, bounded by `Timeout`.
   - The anchor is **required**. `DisableAnchor` is an explicit opt-out for tests and dev tools (review M2).
   - Refreshes are single-flight. A cold start gets its own `ColdStartTimeout`, and its failures are not sticky.
   - A permission error on the verification read is an integrity failure.
   - The anchor needs no ledger key (`HashChain`). Decisions use the DATA-05 state key.
3. **Tiny provider-independent interfaces.**
   - `WORM{PutOnce, First}`.
   - `Signer{Sign}`, plus local verification with a **pinned** public key.
   - Adapters:
     - S3 Object Lock (RustFS locally, AWS S3 in production);
     - OpenBao transit;
     - AWS KMS;
     - GCS + Cloud KMS (REST);
     - a DEV-only Ed25519 signer.
4. **No database migration.** Checkpoint state must not live in the rollback domain, so `0007_checkpoint.sql` is not used.

## Alternatives considered
- **Checkpoint in a third database.** It sits in the same backup and admin domain, so it can be rolled back with the others.
- **HMAC with the ledger key.** The DB operators hold that key, so they can forge checkpoints.
- **Transparency log** (Trillian/Rekor-style witness). Stronger, because third parties hold the tree head. It is heavier and needs an external witness service. Reconsider it for multi-tenant self-hosting, where the customer is the operator.
- **Synchronous checkpoint inside `RevokeGrant`** (zero window). It makes WORM+KMS latency and availability part of every revocation. Revocation must keep working while WORM is down. Kept as an opt-in (`Writer.Write` after revoke), not the default.
- **MinIO with object lock for local tests.** Not needed: RustFS 1.0.6 supports COMPLIANCE mode, verified. MinIO CE is AGPL and archived (ADR-0002).
- **Skip invalid newest objects and use the next valid one** (avoids a DoS by anyone who can write to WORM). Rejected for now: the directive says fail closed when a checkpoint cannot be verified. WORM write access must be restricted to the writer.

## Consequences
- **Positive.** Decisions close when either of these is restored to a point before the newest checkpoint:
  - an unmodified historical snapshot of the main DB and the ledger;
  - a restore modified at row level (pasted rows, edited or removed rows, re-appended forks).

  Scope: **restore/backup operators and ledger row-level DML**, provided WORM and KMS are administered separately.
  - Main-DB INSERT of a new grant is covered only together with DATA-05 (`grant.create`, #21, merged).
  - Membership→subject re-pointing before grant creation remains open (DATA-05 F2(a)).
  - Out of scope: an operator who can rewrite the ledger's SQL functions or catalog and holds the ledger key.
- **Negative.**
  - Key releases now also depend on the WORM (bounded by `MaxAge`) and on the writer staying alive.
  - Each decision costs an in-memory comparison, plus a WORM list+get at most once per `Refresh`. That adds up to `Refresh` to the window.
  - Process memory holds one fact per ledger entry, and a cold start reads the whole ledger.
  - Each reconcile and each checkpoint write runs one O(entries) `VerifyPrefix` scan in the ledger DB.
  - WORM storage grows by one small object per interval (≈8.6k objects/day at 10 s), expired after retention.
  - NTP is required on writer and reader hosts.
- **Residual.**
  - The window after the newest checkpoint.
  - A recent-but-not-newest checkpoint accepted by a cold reader (≤ `MaxAge`).
  - Compromise of the WORM account, the KMS key or the control plane.
  - Dev tools running with `DisableAnchor`. Since ROLLBACK-WIRING the services build the anchor from the environment; `disabled-dev-only` is accepted only with `ENV=dev|test`. Data Pool API reads are anchored only indirectly (via the reconciler) until `VerifyActorTx` checks the anchor (PR #33); a joint restore plus a forged `bb.authz_state` is not detected there until then.
- **Reversible.** `DisableAnchor` brings back the DATA-04 behaviour. The WORM objects are inert.
- **Revisit** on any of: self-hosted deployments where one admin controls everything (consider an external witness or transparency log), multi-region ledgers, or a cloud provider choice.

## Verification
- `TestRollbackAnchor`:
  - joint rollback detected; forked ledger detected;
  - writer refuses to launder the rollback; WORM delete refused;
  - forged, unreachable and empty checkpoints deny;
  - the residual window is asserted.
- `TestAnchor`: forgery, rollback of WORM, staleness, skew, ECDSA.
- `TestS3ObjectLockWORM`, `TestBaoTransitSigner`.
- `TestRollbackAnchor/H1…` (the reviewer's row-paste exploit), `M1_deterministic`, `M1_concurrent…`, `M2/L1/L2…`.
- Mutations M1–M13 and the round-1 mutations R-* in `docs/work/evidence/ROLLBACK.md`.
