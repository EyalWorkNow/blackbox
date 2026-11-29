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
   - **Precondition:** the writer signs only a head whose chain extends the previous checkpoint.
2. **Fail-closed reader on every decision and every reconcile.**
   - Deny if the ledger head < checkpoint seq, or if the entry at that seq ≠ the checkpointed hash.
   - Deny if the checkpoint is unverifiable, goes backwards, is future-dated beyond `MaxSkew`, or is older than `MaxAge` (default 60 s).
   - Bounded staleness when WORM is unavailable: the cached checkpoint is used until `MaxAge`.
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
- **Positive.** A joint rollback to before the newest checkpoint is detected and closes decisions. Both the DB-operator and the backup-operator threats are covered, provided WORM and KMS are administered separately.
- **Negative.**
  - Key releases now also depend on the WORM (bounded by `MaxAge`) and on the writer staying alive.
  - Each decision costs one extra primary-key read on the ledger, and a WORM list+get at most once per `Refresh`.
  - WORM storage grows by one small object per interval (≈8.6k objects/day at 10 s), expired after retention.
  - NTP is required on writer and reader hosts.
- **Residual.**
  - The window after the newest checkpoint.
  - A recent-but-not-newest checkpoint accepted by a cold reader (≤ `MaxAge`).
  - Compromise of the WORM account, the KMS key or the control plane.
  - A nil anchor in wiring.
- **Reversible.** Set the anchor to nil (back to DATA-04 behaviour). The WORM objects are inert.
- **Revisit** on any of: self-hosted deployments where one admin controls everything (consider an external witness or transparency log), multi-region ledgers, or a cloud provider choice.

## Verification
- `TestRollbackAnchor`:
  - joint rollback detected; forked ledger detected;
  - writer refuses to launder the rollback; WORM delete refused;
  - forged, unreachable and empty checkpoints deny;
  - the residual window is asserted.
- `TestAnchor`: forgery, rollback of WORM, staleness, skew, ECDSA.
- `TestS3ObjectLockWORM`, `TestBaoTransitSigner`.
- Mutations M1–M13 in `docs/work/evidence/ROLLBACK.md`.
