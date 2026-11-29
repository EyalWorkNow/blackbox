# Roles and approval boundaries

Master plan §"Roles and approval boundaries" applies. Current staffing:

| Role | Held by | Can approve |
|---|---|---|
| Product owner / final human decision-maker | Eyal (human) | scope, cost, external commitments, production, credentials |
| ARCH (CTO/architect) | Claude, coordinating session | ADR drafts, dependency order, task assignment. **Not** release architecture sign-off (human). |
| SEC | Claude security-review agent (separate context from author) | Nothing final. Produces review findings only. Human SEC sign-off is an open control (OPEN-003). |
| Crypto / OSS integration | Claude agent | Proposals + qualification evidence. SEC human approves algorithm/library selection (OSS-04). |
| BE / DESK / FE / OPS | Claude implementation agents (isolated worktrees when parallel) | Peer review of *other* agents' non-security changes. |
| QA | Claude adversarial-test agent (separate context) | Release veto as a recommendation; human QA veto is binding. |

Rules enforced in practice:

1. An agent never reviews its own diff. Reviews are run by a fresh agent given the code, not the author's conclusion.
2. An AI review is recorded as `review: AI (<agent>)` in evidence and never as independent human approval.
3. Tasks that require independent human security approval are marked `REVIEW (awaiting human SEC)` rather than VERIFIED.
4. External security specialists are required before G4 (RELEASE-01).
5. With a single GitHub human account, required-review branch protection cannot be satisfied by a second person; see OPEN-002.
