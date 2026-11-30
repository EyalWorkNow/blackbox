# Runbook: adopting pre-existing memberships and grants (migrations 0006, 0009)

Applies to a deployment whose database has rows created **before** migration 0006 (grants) or 0009 (memberships). After the migration:
- those rows are **not effective** until adopted into the revocation ledger;
- a legacy membership cannot act through the API (403) and gets no key release;
- a legacy guest who redeems a new invitation gets `409 CONFLICT` ("membership predates migration 0009 and is not adopted yet");
- no grant can be created for a legacy membership (`membership is not ledgered`).

Plan the upgrade as a maintenance window: until step 4 completes, the affected users have no access. Fresh tenants are unaffected: `provision.sh` and `bbkasdecide bootstrap` close both windows at creation.

## Who runs it
- An operator with the **schema owner** DSN, the scope key file and the ledger **writer** DSN. Adoption and closing are privileged ledger entries.
- Two people: one exports and reviews the list, the other runs the commands (four-eyes). The DBA who could have tampered with rows must not be the only reviewer.

## Steps (per tenant)
1. **Export the candidate ids** (owner, read-only):
   ```sql
   -- memberships recorded by 0009 that are not yet ledgered
   SELECT m.id, s.issuer, s.subject, m.role, m.status
     FROM bb.membership_legacy_ids l JOIN bb.memberships m ON m.tenant_id = l.tenant_id AND m.id = l.membership_id
     JOIN bb.subjects s ON s.id = m.subject_id
    WHERE l.tenant_id = '<tenant>' AND m.created_seq IS NULL;
   -- grants recorded by 0006 that are not yet ledgered
   SELECT g.id, g.asset_id, g.room_id, g.membership_id, g.actions, g.expires_at
     FROM bb.grant_legacy_ids l JOIN bb.grants g ON g.id = l.grant_id WHERE l.tenant_id = '<tenant>' AND g.created_seq IS NULL;
   ```
2. **Review** every row against the IdP and the business records: right person (issuer, subject), right role, right grant. Adoption binds exactly what the main database says **now**, so tampering done before adoption is adopted with it. Remove every row you cannot vouch for; it stays denied.
3. **Adopt** the reviewed ids, memberships first, then grants (a grant is only useful for an adopted membership):
   ```
   export BLACKBOX_PG_OWNER_DSN=... BLACKBOX_SCOPE_KEY_FILE=... BLACKBOX_LEDGER_DSN=...
   control adopt -kind membership -tenant <tenant> -list reviewed-memberships.txt
   control adopt -kind grant      -tenant <tenant> -list reviewed-grants.txt
   ```
   The list holds one id per line; `#` starts a comment. Each line of output is `adopted …` or `FAILED …: reason`, and the command exits non-zero if any id failed.
   - Adoption is idempotent across a lost reply: a retry re-applies the recorded entry and never appends a second one.
   - Refused: removed memberships, expired grants, grants whose targets are not active, ids not in the legacy set.
4. **Close both windows** (one-shot, permanent ledger facts):
   ```
   control close-adoption -kind membership -tenant <tenant>
   control close-adoption -kind grant      -tenant <tenant>
   ```
   From then on, the ledger denies any adoption recorded later, even if the main database is edited to reopen the window.
5. **Verify**: the affected users sign in and see their tenant (`GET /v1/me`). The query in step 1 now lists only the rows you deliberately left out.

## Afterwards
- A membership you left out stays denied, and that person **cannot get a new membership in the same tenant**. `UNIQUE (tenant, subject)` keeps the old row's slot, removed or not, and no supported re-create path exists yet (open item, human decision). If the person should have access, review and adopt the row before closing the window.
- Do not keep windows open "just in case". While a window is open, a role that can disable triggers can add ids to the legacy set (`docs/security/revocation-recovery.md` §7.3 item 7, §7.8).
