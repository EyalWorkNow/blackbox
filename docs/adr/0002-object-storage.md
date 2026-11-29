# ADR-0002: Object storage per deployment profile

- Status: **proposed — requires human SEC and ARCH approval** (security-relevant: holds all customer ciphertext and the audit archive). Licence questions need counsel before any AGPL or commercial component enters an on-prem bundle.
- Date: 2026-11-29
- Deciders: ARCH, SEC (human approvers); proposed by a Claude agent
- Tasks: OSS-03, OSS-04, STORAGE-01..04, INFRA-02, INFRA-03, OPS-02

## Context
BLACKBOX stores only ciphertext (encryption happens before storage), but the store must still guarantee integrity, availability and non-deletion: versioning (STORAGE-03), multipart with verification (STORAGE-01), short-lived presigned URLs (STORAGE-02), lifecycle cleanup, and WORM retention for audit. We ship two profiles: SaaS operated by us, and on-prem with signed images, Helm and an offline bundle. Evidence and scoring: `docs/oss/object-storage-qualification.md` (sources checked 2026-11-29).

Key findings:
- MinIO community edition: repository archived, "no longer maintained", source-only, server image no longer on Docker Hub. 2026 high-severity advisories (e.g. CVE-2026-41145, unauthenticated object write) are fixed only in proprietary AIStor. AIStor Free is single-node and prohibits redistribution.
- Garage and Apache Ozone lack versioning and Object Lock. Zenko CloudServer has no durable HA backend in its open-source standalone form.
- SeaweedFS is functionally complete but had 57 advisories (19 critical) including insecure-by-default internal admin/gRPC; artefacts are MD5-only.
- RustFS is Apache-2.0 with SBOM + provenance, but went GA on 2026-09-16 and has repeated WORM/versioning/presign authorization bugs; its CLA permits relicensing.
- Ceph RGW (LGPL, via Rook Apache-2.0) has every must-have, two maintained stable lines with backported security fixes, and is operationally heavy.

## Decision
1. The application depends on an internal object-store interface limited to an S3 subset: multipart, presigned GET/PUT, versioned put/get/delete, Object Lock headers, x-amz-checksum, list. No vendor admin APIs in the product path. Any backend is accepted only if it passes our S3 conformance + negative suite (`tests/integration/objectstore/`, to be written).
2. **SaaS:** managed cloud object storage (AWS S3 if the SaaS runs on AWS), with versioning, Block Public Access, SSE-KMS, per-service IAM roles, lifecycle rules (abort incomplete MPU, expire non-current versions per retention policy) and Object Lock compliance mode on the audit-archive bucket.
3. **On-prem:** prefer a customer-provided S3-compatible endpoint that passes the suite. Bundled default: **Ceph RGW deployed by Rook**, pinned to a supported stable line (Tentacle 20.2.x or Umbrella 21.2.x, chosen at INFRA-03 after testing).
4. **Fallback:** RustFS for small-footprint on-prem, gated on passing the suite and a clean advisory window (≥2 consecutive minors with no new high/critical advisory in versioning/WORM/presign/IAM). SeaweedFS is a secondary fallback only with the hardening profile and per-advisory fix verification.
5. **Not shipped:** MinIO community edition (unmaintained with unpatched CVEs; the reason is maintenance, not AGPL), AIStor Free, Garage, Ozone, CloudServer. AIStor Enterprise is allowed only as a customer-provided endpoint, or as bundled after a signed OEM agreement and counsel review.
6. No AGPL component is modified by us under any profile.

## Alternatives considered
- MinIO CE built and patched ourselves: we would own a security fork of a large storage server; rejected on cost and risk.
- AIStor OEM: viable but needs pricing and redistribution terms (unknown), and the licence term runs out at customer sites; kept open.
- SeaweedFS as on-prem default: rejected for now on security posture and supply chain.
- RustFS as on-prem default: rejected for now on maturity; first candidate to promote.
- Garage / Ozone / CloudServer: missing must-have features.

## Consequences
- Positive: permissive or weak-copyleft licences in the bundle; a real security-maintenance upstream; the backend can be swapped behind one interface and one test suite.
- Negative: Ceph raises the on-prem footprint and support burden (3+ nodes, specialist operations). Small single-site installs have no first-class bundled option until RustFS qualifies. Customer-provided S3 adds a variability we control only by the conformance suite.
- Reversible: yes. The interface and suite make the backend a configuration choice.
- Revisit when: RustFS matures (≥6 months post-GA, audit, quiet advisories); SeaweedFS becomes secure by default; MinIO resumes community maintenance or an OEM deal is signed; Garage ships versioning + Object Lock; Ceph fails the suite; or the SaaS cloud is not AWS.

## Verification
- `tests/integration/objectstore/` suite passes against AWS S3 staging and Ceph RGW (Rook); results with versions/digests in `docs/work/evidence/OSS-03.md`.
- Negative cases mirror the advisories cited: presign retargeting, unsigned x-amz headers on presigned PUT, WORM delete/force-bucket-delete refusal, version overwrite without permission, checksum mismatch rejection, cross-tenant prefix denial.
- Image signatures/SBOM verified for every bundled storage image (SUPPLY).
- Counsel answers recorded for the questions in qualification doc §4 before any AGPL/commercial store is bundled.
