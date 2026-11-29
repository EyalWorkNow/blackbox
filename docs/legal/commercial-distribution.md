# Commercial distribution obligations: desktop, mobile, self-hosted

> **NOT LEGAL ADVICE.** An AI agent compiled this research and list of questions for qualified counsel (export control and open-source licensing). It identifies topics and primary sources. It does not decide anything, and it must not be used as a compliance determination.

- Status: **RESEARCHED**. Date checked: 2026-11-29.
- Related: `docs/legal/bsl-dependencies.md`, `docs/legal/opentdf-patents.md`, `docs/security/crypto-inventory.md`, OPEN-007 (BLACKBOX's own licence), HB-4, HB-6.

## 1. What would be distributed

| Artefact | Contents relevant here | Today |
|---|---|---|
| Desktop app (Windows, macOS, Linux; Tauri 2) | Rust binary (458 crates, including 7 MPL-2.0), pdf.js (Apache-2.0), Go `bbhelper` sidecar (OpenTDF SDK, BSD-3-Clause-Clear), later the E2EE core (`snow` etc.) | Unsigned CI builds, **never distributed** (HB-6) |
| Mobile apps (iOS, Android) | Native UI, Rust E2EE core via UniFFI (MPL-2.0 per the uniffi-rs repository), AppAuth (Apache-2.0) | Not built (ADR-0014) |
| Self-hosted bundle | Control plane, gateway, OpenTDF platform, Keycloak, OpenBao (MPL-2.0), PostgreSQL, object storage | Not built |
| SaaS | Hosted services | Not offered |
| Source repository | `EyalWorkNow/blackbox` is **public** on GitHub with **no LICENSE file** (all rights reserved, OPEN-007) | Public now |

## 2. Open-source licence obligations (topics for counsel)
- **Permissive licences** (MIT, BSD, ISC, Zlib, Apache-2.0, Unicode-3.0, Clear BSD) require copyright and licence notices to be reproduced in the binary distribution's documentation.
  - Apache-2.0 §4(d) also requires carrying forward `NOTICE` file contents (https://www.apache.org/licenses/LICENSE-2.0#redistribution).
  - Engineering would generate a third-party notices file per artefact from the SBOM (SUPPLY), e.g. with `cargo about` or `cargo deny` and a Go licence tool. Not implemented.
- **MPL-2.0** (https://www.mozilla.org/en-US/MPL/2.0/; FAQ: https://www.mozilla.org/en-US/MPL/2.0/FAQ/) is file-level copyleft:
  - modified MPL files must stay MPL;
  - when distributing an executable, the Source Code Form of the MPL-covered files must be made available and recipients told how to get it (§3.2);
  - the larger work may be under other terms (§3.3).
  - Affected: the desktop binary (`cssparser`, `selectors`, `dtoa-short`, `option-ext`, if linked into release builds), mobile (UniFFI runtime), and any self-hosted bundle containing OpenBao.
- **App-store distribution and copyleft.** No GPL or AGPL component was found (`bsl-dependencies.md`). Counsel should confirm that MPL-2.0 components are compatible with Apple App Store and Google Play terms.
- **Platform runtimes.**
  - Windows: Microsoft Edge WebView2 redistribution terms, if the bootstrapper or a fixed runtime is bundled.
  - Linux: WebKitGTK (LGPL), if bundled, for example in an AppImage. A system-installed copy differs from a bundled one.
  - Apple: frameworks under the Apple Developer Program terms.
- **BLACKBOX's own licence (OPEN-007).** The public repo has no licence. Whether that is the intended state for a commercial product, and how it interacts with contributions and export rules (§3), is a product-owner and counsel question.

## 3. Export control: encryption
BLACKBOX implements and uses encryption for confidentiality: TDF (AES-256-GCM, RSA-OAEP), the Noise E2EE channel, TLS and HPKE. It is therefore likely within the scope of encryption export controls. **The classification itself must be made or confirmed by counsel or an export-compliance specialist.**

### 3.1 United States (EAR), if US jurisdiction applies (for example US persons, US-origin content above de-minimis, or US-hosted distribution; a question for counsel)
- **Classification candidates:**
  - Category 5 Part 2 "Information Security": encryption software is typically **5D002**.
  - If **Note 3 (mass market)** applies, the item can be **5D992.c**.
  - Commerce Control List, Supplement 1 to Part 774: https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-774
- **License Exception ENC, 15 CFR 740.17** (https://www.ecfr.gov/current/title-15/subtitle-B/chapter-VII/subchapter-C/part-740/section-740.17). BIS guidance (https://www.bis.gov/learn-support/encryption-controls/mass-market, read 2026-11-29) says:
  - items described in **740.17(b)(1)** "can be self-classified with an annual self-classification report";
  - items described in **740.17(b)(3)** (for example components, chips and **SDKs**) need a **BIS classification request via SNAP-R** before they can be treated as 5x992.c;
  - items in **740.17(b)(2)** (for example network infrastructure) and (b)(3)(iii) are not eligible for mass-market treatment.
  - The annual self-classification report is at https://www.bis.gov/learn-support/encryption-controls/annual-self-classification
- **Publicly available source code (the repository is public).** A March 2021 BIS rule removed the email-notification requirement in 15 CFR 742.15(b) for most publicly available encryption source code. It **kept it for source code implementing "non-standard cryptography"**.
  - Secondary sources: https://www.goodwinlaw.com/en/insights/publications/2021/03/03_31-spring-cleaning-us-department-of-commerce and https://www.wsgr.com/en/insights/us-department-of-commerces-bureau-of-industry-and-security-relaxes-several-classification-and-reporting-requirements-for-encryption-items.html
  - Counsel should confirm the current text of 742.15 and 734.3(b)(3).
  - BLACKBOX's rule against custom primitives (directive §3) is relevant to "non-standard", but **whether our compositions (for example the Noise prologue design and the TDF profile) count as standard is for counsel to confirm**.
- **Embargoed or sanctioned destinations** (EAR Country Groups E:1/E:2, OFAC) affect store availability settings and self-hosted sales.

### 3.2 Outside the US
- The exporter's own jurisdiction applies. Most implement the Wassenaar Arrangement dual-use list, Category 5 Part 2, for example **EU Regulation (EU) 2021/821**, Annex I (https://eur-lex.europa.eu/eli/reg/2021/821/oj).
- Some jurisdictions have separate national encryption regimes for **export and/or import or use**. For example, Israel's encryption control regime and France's declaration regime for cryptology means. Counsel must identify which apply, based on the company's domicile and target markets. **Not researched in detail here.**

### 3.3 App-store encryption declarations
- **Apple:** apps declare encryption use with the Info.plist key `ITSAppUsesNonExemptEncryption` and in App Store Connect export-compliance questions, and may need to provide documentation.
  - Sources: https://developer.apple.com/documentation/security/complying-with-encryption-export-regulations and https://developer.apple.com/documentation/bundleresources/information-property-list/itsappusesnonexemptencryption
  - The Apple page did not render for automated reading on 2026-11-29. A human should read it.
  - BLACKBOX uses its own encryption (E2EE, TDF), not only OS-provided TLS. The "exempt" answer is therefore **unlikely to fit**. Counsel decides.
- **Google Play:** developers are responsible for export compliance of their apps. Play Console asks distribution and compliance questions. Read the current Play policy before submission.
- **Microsoft Store / direct download (desktop):** no store-level encryption declaration was found to be required. The EAR or national rules still apply to the download (§3.1/§3.2).

## 4. Questions for counsel
1. Which export regime(s) apply to BLACKBOX given the company's domicile, developer locations, hosting locations and the public GitHub repository?
2. Classification of each artefact:
   - desktop app, mobile apps, self-hosted server bundle, SaaS;
   - an E2EE or TDF SDK, if we ever offer one to third parties (likely the (b)(3) "SDK" category).
   - Is any of them "network infrastructure" ((b)(2)), for example the KAS or gateway in a self-hosted bundle?
3. Does the mass-market note apply to an enterprise security product sold to organisations, and what reporting or classification filings are needed, and when?
4. Is the public source repository (no licence) "publicly available" for EAR purposes? Is any 742.15(b) notification needed (the non-standard-cryptography question)?
5. What must we answer to Apple's `ITSAppUsesNonExemptEncryption` and App Store Connect questions, and to Google Play's? Which documents (for example a CCATS or a self-classification report) must be on file?
6. National import, use or declaration requirements in the first target markets.
7. MPL-2.0 compliance mechanics for app-store builds (source offer and notices) and self-hosted bundles (OpenBao).
8. Is distributing an OpenTDF-based client or server without a patent licence acceptable (cross-reference `opentdf-patents.md`)?
9. Customer-facing documents: third-party notices, EULA terms on encryption and export, and the "screen protection is deterrence" disclaimer (ADR-0014).
10. BLACKBOX's own licence (OPEN-007): proprietary, source-available or open, and the effect on outside contributions (CLA or DCO).

## 5. Decisions required from a human
- **D-C1 (product owner):** engage export-control counsel before the first external distribution of any binary, including a pilot or TestFlight build.
- **D-C2 (counsel):** classify each artefact and file whatever is required (self-classification report, classification request, notifications).
- **D-C3 (product owner):** pick BLACKBOX's licence (OPEN-007), and decide whether the repository stays public until then.
- **D-C4 (product owner + counsel):** approve the third-party-notices and MPL source-offer process. Engineering would implement it in SUPPLY.
- **D-C5 (product owner):** target markets and store availability (embargo or sanctions screening).
- **D-C6 (product owner, cost):** developer accounts and signing certificates (HB-6), which are prerequisites for any store submission.
