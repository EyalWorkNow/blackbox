# Object storage qualification (OSS-03, storage subset)

- Task: OSS-03 (object store part). Feeds: STORAGE-01..04, INFRA-02/03, OPS-02, ADR-0002.
- Status: **desk qualification only.** No candidate has been deployed or tested in this repository. A score here is not integration evidence. OSS-03 stays NOT_STARTED/IN_PROGRESS until the conformance run described in "Next steps" has been executed and recorded in `docs/work/evidence/OSS-03.md`.
- Evidence date: every source below was checked on **2026-11-29** unless a different date is given. "UNVERIFIED" marks claims I could not confirm from a primary source that day.
- Author: Claude agent (proposal). Requires SEC + ARCH human review.

## 1. What we need from the object store

Taken from the master plan (Product contract, Architecture baseline, STORAGE-01..04, INFRA-02/03, OPS-02) and the brief for this task.

| ID | Requirement | Weight | Why |
|---|---|---|---|
| R1 | S3 API: multipart upload (create/part/complete/abort/list), presigned GET/PUT | must | STORAGE-01 (resumable, quota, expiry), STORAGE-02 (short-lived signed URLs for ciphertext) |
| R2 | Bucket versioning | must | STORAGE-03 immutable versions; OPS-02 "object versioning" in backup/restore |
| R3 | Object Lock (WORM, governance + compliance, legal hold) | should (must for audit-archive bucket) | tamper-evident audit retention; protects against operator/attacker deletion |
| R4 | Lifecycle rules (expire non-current versions, abort incomplete multipart) | must | STORAGE-01 cleanup of interrupted uploads; DATA-04 deletion lifecycle |
| R5 | Server-side integrity checksums (x-amz-checksum-* or at least Content-MD5) | must | STORAGE-01 "finalize only after verification" |
| R6 | Erasure coding / replication, multi-node HA, self-heal/bitrot detection | must (on-prem production) | durability |
| R7 | Scoped credentials (per-service IAM/bucket policy; STS optional) | must | least privilege; control plane mints presigned URLs, workers get narrower keys |
| R8 | Encryption at rest | should | objects are already ciphertext (encryption before storage), so SSE is defence in depth, not the primary control |
| R9 | Maintained security process (advisories, patched releases, disclosure policy) | must | the store holds every customer's ciphertext and the audit archive |
| R10 | Redistributable in a signed, offline on-prem bundle (Helm) | must (on-prem) | INFRA-03 |
| R11 | Supply chain: signed artefacts, SBOM, provenance | should | SUPPLY package |

Design note that lowers the bar on some items: because BLACKBOX encrypts before storage, a store compromise exposes ciphertext and metadata (object names, sizes, timing), not plaintext. It does **not** lower the bar on integrity and availability: an attacker who can delete, overwrite or make objects unreadable (see MinIO GHSA-3rh2-v3gr-35p9 below) destroys customer data. R3, R7 and R9 therefore stay "must"/"should" even with client-side encryption.

## 2. Candidates and evidence

### 2.1 MinIO (community edition, `minio/minio`)

| Fact | Source (checked 2026-11-29) |
|---|---|
| Repository is **archived** (read-only); last push 2026-04-24; licence AGPL-3.0 | `gh api repos/minio/minio` → `archived: true`, `pushed_at: 2026-04-24T17:54:39Z` |
| README: "**THIS REPOSITORY IS NO LONGER MAINTAINED.**" Alternatives named: AIStor Free and AIStor Enterprise | https://github.com/minio/minio (README, commit 7aac2a2c, 2026-02-12) |
| Community edition is "distributed as source code only"; "no longer provide pre-compiled binary releases"; legacy binaries "will not receive updates" | same README |
| Last GitHub release: `RELEASE.2025-10-15T17-29-55Z` (published 2025-10-16). Last functional code commit 2025-11-06; later commits are README only | `gh api repos/minio/minio/releases/latest`; `gh api repos/minio/minio/commits` |
| The `minio/minio` server image is no longer listed on Docker Hub (API returns "object not found"; namespace listing has `mint`, `operator`, `warp` etc. but no `minio`). Quay was not checked (API needs auth) — UNVERIFIED for Quay | `https://hub.docker.com/v2/repositories/minio/minio/` and `https://hub.docker.com/v2/repositories/minio/` |
| Admin UI removed from the community console in 2025 (account/policy/config management gone, object browser only; admin via `mc`) | https://blocksandfiles.com/2025/06/19/minio-removes-management-features-from-basic-community-edition-object-storage-code/ (secondary source; consistent with the README stating admin features are AIStor-only) |
| **Security advisories published 2026 are fixed only in AIStor.** Examples: GHSA-hv4r-mvr4-25vw / CVE-2026-41145 (high, unauthenticated object write via unsigned-trailer signature bypass, "Fixed in: MinIO AIStor RELEASE.2026-04-11T03-20-12Z"); GHSA-9c4q-hq6p-c237 / CVE-2026-40344 (high, unauthenticated object write, Snowball); GHSA-3rh2-v3gr-35p9 / CVE-2026-34204 (high, objects made permanently unreadable); GHSA-xh8f-g2qw-gcm7 / CVE-2026-42600 (path traversal; fix "first shipped in MinIO AIStor RELEASE.2024-10-23", i.e. never in the community tree); GHSA-5cx5-wh4m-82fh / CVE-2026-33322 (JWT alg confusion in OIDC) | `gh api repos/minio/minio/security-advisories` and each advisory's "Patches" section |
| AIStor editions: **AIStor Free** — single-node only, "Redistribution is prohibited"; **Enterprise Lite** — multi-node, <400 TiB; **Enterprise** — unlimited. No public prices; pricing on usable capacity, term licence; 60-day trial | https://www.min.io/pricing |
| Pricing page states the AGPL codebase "is frozen" | https://www.min.io/pricing |

**Assessment.** The community edition fails R9 outright: it is unmaintained and carries known high-severity, network-reachable vulnerabilities (unauthenticated object write) that upstream has fixed only in the proprietary product. It also fails R10 in practice (no official binaries/images; we would have to build, patch and maintain a fork ourselves). This disqualification is **independent of the AGPL question** — see §4 for the licence analysis, which matters for AIStor-vs-fork decisions and for Garage.

AIStor (commercial) remains a legitimate option where a customer already runs it or where we negotiate an OEM/redistribution licence. AIStor Free cannot be bundled (single-node, redistribution prohibited).

### 2.2 SeaweedFS

| Fact | Source |
|---|---|
| Apache-2.0; very active (push 2026-11-29); latest release 4.55 (2026-11-23), roughly weekly releases (4.44 → 4.55 between 2026-08-22 and 2026-11-23) | `gh api repos/seaweedfs/seaweedfs`, `/releases` |
| S3 feature table: versioning Yes, Object Lock/retention/legal hold Yes, lifecycle Yes (no transition rules), presigned Yes, multipart Yes, SSE-C/KMS/S3 Yes, bucket policy Yes, IAM API Yes, STS Yes; checksums not documented | https://github.com/seaweedfs/seaweedfs/wiki/Amazon-S3-API |
| **57 repository security advisories: 19 critical, 24 high, 14 medium**, a batch of them published 2026-11-09. Examples: GHSA-mv76-wx4x-68pm (critical, unauthenticated S3 IAM-cache gRPC → full admin takeover), GHSA-p983-2j86-34vj (critical, STS secret recoverable from session token), GHSA-m3m8-mrgq-hf9h (critical, `weed admin` write operations unauthenticated by default), GHSA-g96f-g546-47xf (high, admin gRPC unauthenticated when no filer signing key — the default), GHSA-whp2-qr7v-7cf3 (high, DeleteBucket ignores Object Lock) | `gh api repos/seaweedfs/seaweedfs/security-advisories?per_page=100` |
| Many of those advisories have an empty `patched_versions` field; whether 4.48–4.55 fix them is **UNVERIFIED** (would require reading each fix commit) | same |
| Release artefacts: tarballs + `.md5` only; no signatures, SBOM or provenance in the release assets | `gh api repos/seaweedfs/seaweedfs/releases/latest --jq '.assets[].name'` |
| Has SECURITY.md; CI workflows include EC integration, KMS, multi-master tests | repo contents, `.github/workflows` |

**Assessment.** Functionally the most complete Apache-2.0 option and very well maintained, but the security posture is the weak point: the advisory batch shows a pattern of insecure-by-default internal control planes (unauthenticated gRPC/admin interfaces unless signing keys are set) and authorization-logic bugs in exactly the features we would rely on (IAM, STS, bucket policy, Object Lock). Usable only with hardened config (all signing keys set, internal ports network-isolated, unused subsystems — S3 Tables, Iceberg, Lance, admin UI, WebDAV — disabled) and a re-check that every advisory is fixed in the pinned version. Weak supply-chain posture (MD5 only).

### 2.3 Garage

| Fact | Source |
|---|---|
| AGPL-3.0; GitHub repo is a mirror; main repo on Deuxfleurs Forgejo; releases v2.5.0 (2026-10-24), v2.6.0 (2026-11-24), v3.0.0-beta1 (2026-11-25) | `gh api repos/deuxfleurs-org/garage`; `https://git.deuxfleurs.fr/api/v1/repos/Deuxfleurs/garage/releases` |
| "Garage does not (yet) support object versioning"; PutBucketVersioning ❌; all Object Lock endpoints ❌; bucket policies ❌ (own permission model); lifecycle partial; page warns entries may be outdated | https://garagehq.deuxfleurs.fr/documentation/reference-manual/s3-compatibility/ |
| No GitHub security advisories published on the mirror | `gh api repos/deuxfleurs-org/garage/security-advisories` → empty |

**Assessment.** Fails R2 and R3 (must-haves for STORAGE-03/OPS-02). Designed for small geo-distributed self-hosting. Rejected on function, not on licence. Revisit only if 3.x ships versioning + Object Lock.

### 2.4 Ceph RADOS Gateway (RGW), deployed via Rook on Kubernetes

| Fact | Source |
|---|---|
| Ceph licence: LGPL-2.1 or LGPL-3 for the core (with BSD/MIT/other files) | `gh api repos/ceph/ceph/contents/COPYING` |
| Active stable releases: Umbrella 21.2.0 (2026-10-28, est. EOL 2028-06-01); Tentacle 20.2.5 (2026-11-02, est. EOL 2027-06-01); Squid 19.2.7 (EOL est. 2026-12-02) | https://docs.ceph.com/en/latest/releases/ |
| RGW S3: multipart, presigned URLs, versioning, lifecycle, bucket policy — Supported | https://docs.ceph.com/en/latest/radosgw/s3/ |
| Object Lock GOVERNANCE/COMPLIANCE supported (vendor doc for downstream Red Hat Ceph Storage 7); upstream doc page not located — upstream support **UNVERIFIED from upstream docs**; historical bugs exist (e.g. Red Hat BZ 2253258 governance bypass for multipart, closed) | https://docs.redhat.com/en/documentation/red_hat_ceph_storage/7/html/object_gateway_guide/the-ceph-object-gateway ; https://bugzilla.redhat.com/show_bug.cgi?id=2253258 |
| x-amz-checksum support status — **UNVERIFIED** (not on the RGW S3 page); must be tested | — |
| Security process: published GitHub advisories with patched versions, e.g. CVE-2026-54330 (SigV4 header injection), CVE-2026-39944 (RGW STS CBC bit-flip → admin), CVE-2025-30156 — all fixed in 20.2.4 / 19.2.6 (2026-08-19) | `gh api repos/ceph/ceph/security-advisories` |
| Rook operator: Apache-2.0, v1.21.3 (2026-11-24) | `gh api repos/rook/rook`, `/releases/latest` |
| Upstream S3 conformance suite `ceph/s3-tests` (MIT) shows **archived** as of 2026-10-12 — where it moved is UNVERIFIED | `gh api repos/ceph/s3-tests` |

**Assessment.** The only fully open-source candidate here that combines all must-haves, a long track record at large scale, a functioning advisory/patch process with backports to two stable lines, and a non-copyleft-for-network licence (LGPL; unmodified redistribution as separate daemons is routine). Costs: operational weight (MON/MGR/OSD/RGW; realistic production minimum is 3+ nodes), steep operator learning curve, larger on-prem footprint and support burden. Supply-chain: GPG-signed packages and container images on quay.io/ceph — signing/SBOM status **UNVERIFIED** today.

### 2.5 Apache Ozone

| Fact | Source |
|---|---|
| Apache-2.0; active; latest release ozone-2.2.2 (2026-10-30) | `gh api repos/apache/ozone` |
| S3 gateway: "Bucket Versioning, Object Locking, Server-Side Encryption, and S3 Select: … currently not supported"; bucket policies "not fully implemented"; lifecycle "in the roadmap" | https://ozone.apache.org/docs/user-guide/client-interfaces/s3/s3-api |

**Assessment.** Hadoop-ecosystem store; fails R2, R3, R4. Rejected.

### 2.6 Zenko CloudServer (Scality)

| Fact | Source |
|---|---|
| Apache-2.0, Node.js, active (release 9.6.1, 2026-11-29) | `gh api repos/scality/cloudserver` |
| Standalone backends documented in README are `file` (local data + metadata dirs) and `memory`; multi-cloud backends front other clouds | https://github.com/scality/cloudserver (README) |
| No published GitHub advisories (empty list) — absence of advisories is not evidence of security | `gh api repos/scality/cloudserver/security-advisories` |

**Assessment.** It is an S3 front-end, not a durable distributed store on its own: no erasure coding/HA in the open-source standalone form (durable clustered storage is Scality's commercial RING/ARTESCA — not evaluated). Fails R6. Useful only as a test double. Rejected.

### 2.7 RustFS

| Fact | Source |
|---|---|
| Apache-2.0; created 2023-11; 1.0.0 GA 2026-09-16; 1.0.7 on 2026-11-26 (8 releases in ~10 weeks) | `gh api repos/rustfs/rustfs`, `/releases` |
| README feature table: versioning, Object Lock (WORM), lifecycle, KMS (Vault/AWS KMS for production), OIDC, distributed mode, bitrot protection, replication — "Available" | https://github.com/rustfs/rustfs (README) |
| **Release assets include `rustfs-1.0.7.sbom.cdx.json` and `rustfs-1.0.7.provenance.json`** | `gh api repos/rustfs/rustfs/releases/latest --jq '.assets[].name'` |
| CI includes `e2e-s3tests`, `mint`, `minio-interop`, fault-tolerance, upgrade, fuzz, coverage workflows | `.github/workflows` listing |
| Advisories: many in 2026, all with patched versions. Several hit our must-haves: GHSA-28w4-rp2p-636w (high, Object Lock COMPLIANCE bypass via force bucket delete, 1.0.0 → fixed 1.0.2), GHSA-j548-9grx-fh4f / CVE-2026-73288 (WORM treated as absent), GHSA-gjph-xcgw-4p7w (version overwrite without permission), GHSA-g8w9-qw9q-fghr (unsigned x-amz-* honoured on presigned uploads), GHSA-r5qv-rc46-hv8q (internode HMAC fell back to public default) | `gh api repos/rustfs/rustfs/security-advisories` |
| **CLA grants RustFS, Inc. the right to relicense contributions "under any license, including proprietary or commercial licenses"** — same structural relicensing risk that preceded MinIO's change | https://github.com/rustfs/rustfs/blob/main/CLA.md |

**Assessment.** Most promising permissive MinIO-like replacement with the best supply-chain artefacts of the group, but young (GA ~10 weeks ago) with a dense stream of authorization bugs in versioning/WORM/presign — exactly our critical paths. Single-vendor control plus a relicensing-capable CLA. Candidate for "watch and re-qualify", and the best option for a small-footprint on-prem profile **if** it passes our conformance + negative tests.

### 2.8 Cloud S3 (SaaS profile)

| Fact | Source |
|---|---|
| Amazon S3: server-side checksum validation, CRC64NVME default, CRC32/CRC32C/SHA-1/SHA-256/MD5 and more; full-object checksums for multipart | https://docs.aws.amazon.com/AmazonS3/latest/userguide/checking-object-integrity.html |
| Object Lock, versioning, lifecycle, SSE-KMS, IAM/STS, presigned URLs are standard S3 features | https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html (not re-read today — UNVERIFIED for current details) |

**Assessment.** Meets every functional requirement with no software to patch; the shared-responsibility boundary moves to IAM/bucket-policy configuration (INFRA-02). Equivalent services from other providers were not evaluated; if the SaaS cloud is not AWS, re-run this row (GCS's S3 interoperability, for example, has its own gaps — UNVERIFIED).

## 3. Scoring

Scale 0–5 (5 best). Scores are a desk judgement from the evidence above, not test results. "Licence" scores the burden for our two profiles (5 = permissive, no friction).

| Criterion | MinIO CE | AIStor (commercial) | SeaweedFS | Garage | Ceph RGW + Rook | Ozone | CloudServer | RustFS | AWS S3 |
|---|---|---|---|---|---|---|---|---|---|
| Functional completeness | 5 | 5 | 4 | 1 | 4 | 1 | 1 | 4 | 5 |
| Security architecture | 2 | 4 (UNVERIFIED) | 2 | 3 | 4 | 3 | 2 | 3 | 5 |
| Commercial licensing | 2 (AGPL) | 2 (proprietary, no redistribution w/o contract) | 5 | 2 (AGPL) | 4 (LGPL) | 5 | 5 | 4 (Apache, CLA relicence risk) | 4 (service terms) |
| Maintenance activity | 0 (archived) | 4 | 5 | 4 | 5 | 4 | 4 | 5 | 5 |
| Known vulnerabilities | 0 (unpatched highs) | 3 | 1 | 3 (no data) | 3 | 3 (no data) | 3 (no data) | 2 | 5 |
| Upstream test coverage | 3 | ? | 3 | 3 | 4 | 4 | 3 | 4 | n/a |
| Documentation | 3 | 4 | 3 | 3 | 4 | 3 | 3 | 3 | 5 |
| Deployment maturity | 2 | 4 | 3 | 3 | 5 | 4 | 2 | 2 | 5 |
| Upgrade strategy | 0 | 4 | 3 | 3 | 4 | 4 | 3 | 3 | 5 |
| Supply-chain security | 0 (no official artefacts) | ? | 1 (MD5 only) | ? | 3 (UNVERIFIED) | 3 | ? | 4 (SBOM + provenance) | n/a |
| Integration complexity (for us) | 4 | 4 | 3 | 3 | 2 | 2 | 3 | 4 | 5 |
| Long-term maintenance cost | 0 (we'd own a fork) | 3 (licence fees) | 3 | 3 | 2 (ops heavy) | 2 | 3 | 3 | 4 |
| **Verdict** | **Reject** | Customer-provided / OEM option | Conditional fallback | Reject (no versioning/lock) | **On-prem default** | Reject | Reject (test double only) | **Watch; small-footprint candidate** | **SaaS default** |

## 4. AGPL analysis (MinIO, Garage, any AGPL component)

**This is engineering analysis, not legal advice.** It explains how the licence text reads to an engineer so that counsel gets precise questions. Licence text quoted from https://github.com/minio/minio/blob/master/LICENSE (GNU AGPL v3, checked 2026-11-29); also published at https://www.gnu.org/licenses/agpl-3.0.html.

(a) **Unmodified use as a separate network service behind our app.** §13 begins: "if you **modify** the Program, your modified version must prominently offer all users interacting with it remotely through a computer network … an opportunity to receive the Corresponding Source". The trigger is modification. Unmodified MinIO/Garage, reached over HTTP(S) by our control plane, does not obviously trigger §13 at all. Our proprietary code talks to it through the public S3 protocol with an independent client library (e.g. AWS SDK, not linked to the server), so it is a separate program, not a derivative or "larger program" combined with it. Engineering reading: AGPL does not attach to our proprietary code in this arrangement. Note that end users never talk to the store directly except through presigned URLs, which is still interaction with the unmodified program.

(b) **Redistributing unmodified AGPL binaries/images in the on-prem bundle.** That is "conveying" object code (§6), with ordinary GPL-style duties: ship the licence text, keep copyright notices, provide Corresponding Source (alongside, through a written offer valid ≥3 years per §6(b), or from a network server per §6(d)), and impose no further restrictions on the AGPL component (§10: "You may not impose any further restrictions on the exercise of the rights granted"). So our EULA must carve the component out. On the aggregate: §5 says that including a covered work in an "aggregate" of "separate and independent works … not combined with it such as to form a larger program … does not cause this License to apply to the other parts of the aggregate." Separate container image + separate process + network protocol is the textbook aggregate. Engineering reading: it does not infect the bundle, but we take on a source-offer and notice-compliance obligation, and we must be able to produce the exact Corresponding Source (including build scripts) for every shipped version. For MinIO CE that means building from source ourselves, so we are effectively the distributor of our own build.

(c) **If we modify it.** Then §13 applies to every network user of our modified version (in SaaS, our customers and their guests reaching presigned URLs; on-prem, the customer's users), and the modified source must be offered. Our proprietary services still stay outside if they remain separate programs talking S3. The practical cost is a public fork we must keep patched, which for MinIO CE means backporting the 2026 security fixes ourselves (upstream will not). Policy recommendation: never modify an AGPL component; if a patch is needed, upstream it or switch component.

(d) **Commercial licence option.** MinIO AIStor is the commercial path. Public signal: AIStor Free is single-node and "Redistribution is prohibited"; Enterprise Lite (<400 TiB) and Enterprise are quote-only, priced on usable capacity, term-based (https://www.min.io/pricing). No public number, so cost is **UNVERIFIED**; it needs a quote that covers OEM redistribution inside a customer-installed product. Garage has no commercial licence offering that I could find (UNVERIFIED).

(e) **Customer legal-review friction.** Independent of the analysis above, many enterprise and public-sector procurement policies flag AGPL by name and require exception approval, which adds review cycles to every on-prem deal. Shipping a component whose upstream is archived and whose known high-severity CVEs are unpatched would also fail most customer security questionnaires. Both points argue for Apache/LGPL components in the bundle or for "bring your own S3".

**Questions for counsel**
1. Does unmodified AGPL software, deployed as a separate container and reached only over the S3 protocol by our proprietary services, create any obligation for our proprietary code under §13 or as a "larger program"?
2. For an on-prem bundle (Helm chart + container images, offline media), does including an unmodified AGPL image make the bundle an "aggregate" under §5, and is our EULA compatible with §10 if the AGPL component is expressly carved out?
3. Which form of source provision (§6(a)–(e)) suits an offline, air-gapped bundle? Is shipping the source tarball on the same media sufficient?
4. If we rebuild MinIO CE from source (no upstream binaries exist), are we the "licensor"/distributor for warranty and patent purposes (§11)? What is our liability if we ship a version with known unpatched CVEs?
5. Does the AIStor commercial licence allow OEM redistribution to customer on-prem sites? What happens at term expiry to customer installs (time-bomb, support-only)?
6. RustFS CLA: does a contributor-relicensing CLA change our risk for the Apache-2.0 versions we pin (believed not: granted licences are irrevocable), and should we keep a vendored source escrow?
7. LGPL (Ceph): confirm that redistributing unmodified Ceph container images, with notices and a source offer, imposes no obligations on our proprietary code.
8. Do any target customer segments (government, defence, finance) prohibit AGPL by policy, regardless of the technical analysis?

## 5. Recommendation

| Profile | Primary | Fallback | Rejected |
|---|---|---|---|
| SaaS (we operate) | Managed cloud object storage (AWS S3 if the SaaS runs on AWS): versioning on, Object Lock (compliance mode) on the audit-archive bucket, SSE-KMS, Block Public Access, per-service IAM roles, lifecycle to abort incomplete MPU and expire non-current versions | Ceph RGW (Rook) self-operated in the same cloud, or another provider's S3 service after re-qualification | MinIO CE, Garage, Ozone, CloudServer |
| On-prem (customer installs) | **"Bring your own S3" first**: customer-provided S3-compatible endpoint that passes our conformance suite (e.g. existing Ceph, AIStor, or an appliance — each qualified by test, not by name). **Bundled default** for customers without one: **Ceph RGW via Rook** (LGPL/Apache) | RustFS (Apache-2.0) for small-footprint / single-site installs, **only after** it passes the conformance + negative suite and ≥2 consecutive minor releases with no new high/critical advisory in versioning/WORM/presign/IAM. SeaweedFS second fallback only with the hardening profile in §2.2 and every advisory verified fixed | MinIO CE (unmaintained, unpatched CVEs, no artefacts), AIStor Free (no redistribution), Garage (no versioning/lock), Ozone, CloudServer |

The application keeps the store behind a narrow internal interface (S3 subset: multipart, presign, versioned get/put/delete, object-lock headers, checksums, list) so that switching store is a configuration and conformance-test exercise, not a code change. That interface is the decision we actually lock in; the product choice is reversible.

**Conditions that would change this**
- RustFS reaches ~6+ months post-GA with a declining advisory rate and an independent security audit → promote to on-prem primary for small/medium installs (much lighter than Ceph).
- SeaweedFS ships secure-by-default internal auth (mandatory signing keys/mTLS) and signed artefacts → reconsider as fallback #1.
- MinIO resumes community maintenance with patched releases, or we sign an OEM AIStor agreement with acceptable terms → AIStor becomes a bundled option.
- Garage 3.x ships versioning + Object Lock → re-score (licence analysis in §4 then applies).
- Ceph RGW fails the conformance suite on checksum or Object Lock behaviour → bundled default needs re-decision.
- SaaS cloud is not AWS → redo the SaaS row for that provider.

## 6. Next steps to turn this into evidence (not done in this task)

1. Write an S3 conformance + negative suite in `tests/integration/objectstore/` that runs against any endpoint: multipart create/part/complete/abort/resume, presigned GET/PUT expiry and tamper (path/bucket/host/x-amz header retargeting), versioning (no overwrite of an active version, concurrent puts), Object Lock compliance delete/overwrite/force-bucket-delete refusal, lifecycle abort of incomplete MPU, checksum mismatch rejection, cross-tenant prefix credential denial. Several of these negative cases mirror the 2026 advisories above.
2. Run it against AWS S3 (staging account), Ceph RGW (Rook on kind/k3d), RustFS 1.0.7 and SeaweedFS 4.55; record results in `docs/work/evidence/OSS-03.md`.
3. Verify supply-chain artefacts (cosign/GPG) for the pinned Ceph and Rook images; generate SBOMs for whatever we bundle.
4. Get counsel answers to §4 before any AGPL or AIStor component enters an on-prem bundle.
