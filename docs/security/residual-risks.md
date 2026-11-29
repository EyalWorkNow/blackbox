# Residual risks register (2026-11-29). None is accepted yet (acceptance needs a human, §20)

| ID | Risk | Why it remains | Mitigation / plan | Owner |
|---|---|---|---|---|
| RR-1 | A main-DB superuser or DBA bypasses RLS and triggers | PostgreSQL design | encryption (TDF); external audit; least-privilege operations | SEC/OPS |
| RR-2 | A joint rollback of the main DB and the ledger resurrects access | no anchor outside both | WORM + KMS checkpoint (HB-5) | DATA/INFRA |
| RR-3 | Ledger unavailable → key release unavailable | fail-closed by design | ledger HA | INFRA |
| RR-4 | A compromised application can append valid but unwanted requests (e.g. restore) | the app holds ledger writer credentials | authorization in POLICY; audit; anomaly alerts | POLICY/AUDIT |
| RR-5 | Keys and plaintext already delivered cannot be recalled | inherent | short leases; viewer controls; watermarking (VIEW/WATER) | TDF/DESKTOP |
| RR-6 | Per-object crypto-erasure is impossible in the TDF profile | the DEK is wrapped inside the container | permanent `purged` deny; bulk erasure by KAS key rotation (CRYPTO-04) | TDF |
| RR-7 | Purged data persists in backups until backup expiry | backups | `purge_complete_by = purged_at + backup_retention`, disclosed to customers | OPS |
| RR-8 | Outbox events can be delivered twice; there is no order | at-least-once | idempotent consumers; version in payload | all consumers |
| RR-9 | The desktop ACL is tested on Tauri's mock runtime | WebView origin and CSP enforcement are trusted, not tested | real-WebView E2E on 3 OSes | DESKTOP |
| RR-10 | Same-user processes can read local secret stores | OS model | VAULT design; brokered use | VAULT |
| RR-11 | OpenTDF 0.x, vendor-concentrated, no patent grant | upstream | adapter boundary; OPEN-008 | TDF/legal |
| RR-12 | Outbox delivery to consumers is not demonstrated end to end | no consumer yet | INGEST-04/AUDIT-02 | DATA |
