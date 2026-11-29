# OpenTDF and Virtru patents: research for counsel

> **NOT LEGAL ADVICE.** An AI agent compiled this factual research to prepare questions for qualified counsel. It reaches no legal conclusion and must not be relied on as one. Every decision below belongs to a human (MASTER_DIRECTIVE §18: "legal decisions"; HB-4; OPEN-008; SEC-Q1).

- Status: **RESEARCHED**. Date checked: 2026-11-29.
- Related: `docs/oss/opentdf-qualification.md` §2 (main), RR-11 (#10), `docs/legal/commercial-distribution.md`.

## 1. What BLACKBOX uses
- **Code (#14, `ent/vertical-slice-r3`), unmodified:**
  - OpenTDF Go SDK `github.com/opentdf/platform/sdk` v0.36.0
  - `protocol/go` v0.44.0
  - `lib/ocrypto` v0.14.0
  - All in `services/bbhelper/go.mod`. The scan in `bsl-dependencies.md` detects them as BSD-3-Clause-Clear.
- **Container (dev stack only):** the OpenTDF platform image `registry.opentdf.io/platform:v0.31.0@sha256:02e5356a…`.
- **Format:** the `.blackbox` profile is a restriction of the OpenTDF TDF3 format (spec 4.3.0).
- **Design:** the overall design (KAS-mediated key release to authenticated recipients, policy-bound wrapped keys) follows the TDF/KAS architecture. This holds whether or not OpenTDF code is used.

## 2. Facts found

### 2.1 Licence text
- Every public repository in the `opentdf` GitHub org with code is **BSD-3-Clause-Clear** (`gh api search/repositories q=org:opentdf`, 2026-11-29): platform, spec, java-sdk, web-sdk, tests, charts, nifi, and the archived otdfctl and .github. The `docs` repository is **CC-BY-4.0**.
- The platform `LICENSE` ("The Clear BSD License", copyright 2023 Virtru Corporation) contains, verbatim:
  > NO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE GRANTED BY THIS LICENSE.
- The SPDX entry for BSD-3-Clause-Clear has the same clause: https://spdx.org/licenses/BSD-3-Clause-Clear.html
- **Contrast.** Apache-2.0 §3 grants a patent licence from each contributor and terminates it on patent litigation (https://www.apache.org/licenses/LICENSE-2.0#patent). The Clear BSD licence was written to exclude exactly that.

### 2.2 Patent files and pledges
- **No `PATENTS`, `PATENT_GRANT` or similar file** is in the root of any of the 11 public opentdf repositories (root listings via `gh api repos/opentdf/<repo>/contents`, 2026-11-29).
- An org-wide code search for `patent` (`gh api search/code q='patent org:opentdf'`, 2026-11-29) returned **11 hits, all of them `LICENSE` files**. No README, CONTRIBUTING, NOTICE or doc file mentions a patent pledge.
- **Contributions** are made under the DCO (`CONTRIBUTING.md`; `opentdf-qualification.md` §2). There is no CLA and no contributor patent licence.
- **Virtru's intellectual-property page** (https://virtru.com/intellectual-property, read 2026-11-29) lists 13 patents and applications without saying which are granted and which are pending. Among them:
  - US 8,589,673, 8,874,902 and 9,578,021, plus foreign counterparts (AU, CA, EP 15191773.9, IN): "Methods and Systems for Distributing Cryptographic Data to Authenticated Recipients"
  - US 9,225,709: "… to Trusted Recipients"
  - US 9,577,989: "… Decrypting an Encrypted Portion of a Uniform Resource Identifier"
  - US application 14/834,461: "… Enforcing, by a Kernel Driver, a Usage Restriction Associated with Encrypted Data"
  - US application 15/073,933: "… Generating Probabilistically Searchable Messages"

  The page contains **no patent licence, pledge or non-assertion statement**. It links to an external article on Virtru's open-source strategy, which was not read.
- **Not checked:**
  - claims, priority dates, expiry, maintenance-fee status, continuations and assignment records;
  - any patent beyond Virtru's own list (`opentdf-qualification.md` mentions US 11,044,239 from a search summary: **unverified**);
  - any FRAND or licensing commitment through standards work related to TDF or ZTDF (for example IC-TDF or NATO-related profiles). Whether any exists is unknown.

### 2.3 Why using a different implementation may not remove the question
Patent claims cover methods, not code. A clean-room implementation, or another TDF-like design, could still practise a claim if the claim covers KAS-style key distribution to authenticated recipients. *This is a question for counsel, not a conclusion.*

## 3. Risk picture (factual, for counsel's assessment)
- The copyright holder, the patent holder and a commercial vendor of competing products are the same company (Virtru).
- The licence explicitly withholds patent rights, and no pledge was found.
- BLACKBOX would ship KAS-mediated key release as a core feature: in the SaaS, in self-hosted deployments, and in desktop and mobile clients.
- Mitigating facts:
  - the code is used unmodified behind an adapter boundary (ADR-0003);
  - a fallback design exists (Tink plus KMS, OPEN-008 interim default).

## 4. Questions for counsel
1. Do any of the listed Virtru patents, or their continuations, have claims that would read on:
   - (a) the OpenTDF KAS rewrap flow as BLACKBOX uses it (ADR-0006);
   - (b) BLACKBOX's gateway-mediated key release;
   - (c) the client-side protect/open flow?
2. What are the expiry dates and legal status (granted, pending, abandoned, lapsed) of each listed family, per jurisdiction where we would sell (US, EU, Israel, others)?
3. Does the Clear BSD "no express or implied patent licence" clause defeat an implied-licence or exhaustion argument for using Virtru's own published code?
4. Is there any written patent pledge, covenant not to sue, or licensing programme for OpenTDF adopters that is not on the public pages? Should we ask Virtru directly, and through whom?
5. Do Virtru's contributions to standards bodies or government programmes create licensing obligations (for example FRAND) that we could rely on?
6. Is a freedom-to-operate opinion needed before the first commercial release, before the first paying pilot, or before G1?
7. Would switching to a non-OpenTDF design (Tink plus KMS envelope encryption with our own key-release service) materially change the exposure, given §2.3?
8. Do the DCO-only contributions from third parties create any separate patent exposure from contributors?
9. What indemnity or warranty position should BLACKBOX take towards customers on third-party patents in this area?
10. Does the CC-BY-4.0 `opentdf/docs` content (if we copy diagrams or text) need attribution in our docs?

## 5. Decisions required from a human
- **D-P1 (product owner + counsel):** accept the risk, obtain a freedom-to-operate opinion, or seek a licence from Virtru before commercial release (OPEN-008 / SEC-Q1).
- **D-P2:** whether to keep the Tink-plus-KMS fallback design actively maintained as a hedge, and at what cost.
- **D-P3:** whether contacting Virtru is acceptable, and who does it.
- **D-P4:** the gate at which this must be resolved (proposal in OPEN-008: before G1 crypto production work).
