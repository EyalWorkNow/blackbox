# Tenant offboarding and secure decommissioning

## Tenant offboarding (existing: `db.Lifecycle.Offboard`, DATA-04)
What it does (`docs/security/deletion-lifecycle.md` §Tenant offboarding; `TestTenantOffboarding`, INTEGRATION_TESTED):
one ledger entry `tenant.offboard` → revokes all grants, removes all memberships, revokes all devices,
tombstones all assets due now. Retention and legal holds still block purge. The tenant becomes `deleted` only
when every asset is purged; the tenant row, grants and audit events are kept. A restore of an older backup
does not undo it (reconcile re-applies the entry; DATA-04 M3).

Operator procedure (no CLI exists yet — gap OPS-O1; today it is a Go call with the OWNER pool, as in the test):
1. Confirm the request (dual approval is a design requirement, THREAT-04/ADMIN, not implemented).
2. Export what the tenant is entitled to receive (no export tool exists — gap OPS-O2).
3. `Lifecycle{Pool: owner, …}.Offboard(ctx, tenantID)`; check `bb.tenants.state` and the ledger entry.
4. Purge runs through the purge scheduler (`db.PurgeScheduler`) as retention allows; each object version is
   deleted from the store before its purge is confirmed. Track until the tenant is `deleted`.
5. Keycloak: disable the tenant's users / clients (IdP-side; not automated).
6. Keys: there is no per-tenant key in the TDF profile (per-object crypto-erasure is not available,
   deletion-lifecycle.md §6) — deletion relies on purging every stored version, including backups' retention.

Backups: offboarded data remains in database backups and object-store versions until their retention expires.
Restoring such a backup does not resurrect access (the ledger re-applies the offboarding), but the bytes exist.
Document backup retention in the customer contract.

## Secure decommissioning of an installation (DOCUMENTED only)
1. Offboard every tenant; wait until all are `deleted` (or record which are held and why).
2. Stop API servers, reconciler, KAS gateway, `bbkasdecide`, OpenTDF platform.
3. Final backup only if legally required; encrypt it and record its custody and destruction date.
4. Destroy key material: scope key, ledger receipt/state key files, KAS private keys, dev/prod CA keys,
   OpenBao (secrets broker) storage and unseal/recovery material, OIDC client secrets.
   Without the KAS private keys every remaining TDF ciphertext is unrecoverable (crypto-shredding of the
   installation as a whole; not per object).
5. Drop databases (`DROP DATABASE … WITH (FORCE)`), then destroy volumes / disks with the platform's
   secure-erase or by destroying the encryption keys of the underlying storage.
6. Object store: delete all versions and delete markers (`DeleteObject` with version ids) or delete the bucket;
   Object Lock (COMPLIANCE) objects of the rollback anchor cannot be deleted before retention ends — by design.
7. Revoke DNS, TLS certificates, OIDC clients, CI/CD credentials, and release-environment secrets.
8. Record a decommissioning certificate (what, when, by whom, evidence).
Dev stacks: `docker compose down -v` (datapool) / `BB_ENT_PURGE=1 make ent-down` (enterprise slice) remove
containers, volumes and generated keys.
