# ROOM-04 evidence: Q&A

- Date: 2026-11-29 · Author: Claude (BE, workstream D)
- Evidence level: **INTEGRATION_TESTED** (real PostgreSQL 18.7 + real Keycloak 26.8.2, local). **AI_REVIEWED** (round 1, shared with POOL-01; findings and fixes listed there). Not HUMAN_REVIEWED, not VERIFIED.
- Acceptance (scenario E18): *Guests cannot read other guests' private threads.*

## Design
`pool.questions` (room, optional asset, asked_by membership) and `pool.answers` (author, approved_by/at; `pool.guard_answer` makes approval one-time and the body immutable). Non-admins list only `asked_by = me` and only approved answers; admins list all. Per-document questions must name a document of the latest published version. Asking requires `roomAccess`. Answering and approving are admin-only. Audit: `question.create`, `answer.approve`.

## Tests (`ROOM-04 guests cannot read other guests' private threads`)
investor-one asks about a1, investor-two asks a general question; each lists exactly its own question; admin lists both; a draft answer is invisible to the asker until approved, and never visible to investor-two; investor-two cannot answer (403); asking about a document not in the published room → 404; globex admin → 404 on list, answer, approve; outsider with `X-BB-Tenant: acme` → 404.

## Mutation checks
```
== M8 ROOM-04 private-thread filter dropped: KILLED
    investor-one sees [<q1> <q2>]
== M9 ROOM-04 unapproved answers shown to guests: KILLED
    unapproved answer visible to asker
```

## Residual risk
Privacy of threads is enforced in the application query (one predicate), not by RLS: the database isolates tenants, not guests within a tenant. No "share answer with all guests" mode. Question bodies are stored in plaintext.
