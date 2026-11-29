# ADR-0003: `.blackbox` container format and Key Access Server

- Status: **proposed: requires human SEC approval per OSS-04** (OPEN-003). This ADR must not be marked accepted by an agent.
- Date: 2026-11-29
- Deciders: SEC (approver), ARCH, BE. Drafted by a Claude agent.
- Tasks: OSS-01, OSS-02, OSS-04, CRYPTO-01, CRYPTO-02, POLICY-02, POLICY-03, POLICY-04

## Context
- The product needs persistent file protection where a revoked user cannot obtain new decryption authorization (product contract; E01–E07, E13).
- The plan names OpenTDF as the candidate format and KAS.
- The desk qualification is in `docs/oss/opentdf-qualification.md`. Its findings:
  - TDF3/ZTDF zip is the only format the platform KAS still serves; NanoTDF was removed in PR #3013 on 2026-01-20.
  - The KAS evaluates live policy through `authorization.v2.GetDecision` on every rewrap.
  - Upstream has no lease, no push revoke and no device binding beyond DPoP.
  - An attribute-less policy is permitted without asking the PDP (G-OTDF-1). `dissem` is ignored (G-OTDF-2).
  - The licence is BSD-3-Clause-Clear, which grants **no patent rights**.
- No custom crypto may be written.

## Decision (proposed)
1. `.blackbox` = OpenTDF **TDF3 zip** with profile `bbx-tdf3-v1`, as defined in `docs/security/crypto-architecture-proposal.md` §2:
   - one KAO per file, with a mandatory tenant FQN and asset-version FQN;
   - empty `dissem`;
   - a KAS allow-list and a max manifest size enforced by the reader.
2. Encryption and decryption use the **OpenTDF Go SDK**, pinned at `sdk/v0.36.x` (desktop: signed Go helper process).
3. The KAS is **upstream OpenTDF KAS, unmodified**, pinned at `service/v0.31.x`, in `mode: kas`, with these settings:
   - `dpop.enforce=true`, `dpop.htu.strict=true`;
   - issuer = BLACKBOX lease issuer only;
   - not publicly routable except through the gateway.
4. Authorization decisions come from **our control-plane PDP**, which implements `authorization.v2.AuthorizationService/GetDecision{,MultiResource}`. The PDP is the authority for grants, leases, device state, tenant and expiry. Upstream subject mappings are not used for product policy.
5. Leases, the revoke push channel, and device enrollment are BLACKBOX components (not upstream).
6. G-OTDF-1 is mitigated by the writer and validator **and** a KAS-side guard. The mechanism is chosen by SEC-Q3.

## Alternatives considered
- **Tink streaming AEAD + KMS with our own manifest and KAS.** It has a patent grant and strong primitives. It loses because we would design the container, binding and release protocol ourselves (high SEC review cost, no interop). **This is the fallback if SEC-Q1 or OSS-02 fails.**
- **AWS Encryption SDK.** No online authorization or rewrap model; KMS-credential-based unwrap on an untrusted endpoint.
- **age/minisign-style envelopes.** No online revocation.
- **Virtru commercial.** Resolves patents by licence but brings lock-in and an unknown air-gap story.
- **Microsoft Purview/AIP and Seald.** Closed and SaaS-bound; conflict with the on-prem isolated profile (E20).
- **Cossack Themis.** No policy server; low activity.
- **NanoTDF.** Removed upstream.

## Consequences
- Positive:
  - open, standard format;
  - revocation of *new* authorization is enforced server-side at each open;
  - streaming and large files;
  - a path to PQ and split keys;
  - upstream per-KAO audit events.
- Negative:
  - dependency on a 0.x, vendor-concentrated upstream;
  - no patent grant;
  - we build the PDP, leases, push revoke and the KeyManager adapter;
  - the PDP seam over `authorization.v2` is unproven;
  - a Go helper on the desktop.
- Reversibility: medium. Files already distributed stay TDF3. Switching the KAS keeps the format readable only if old KAS keys are retained.
- Revisit triggers:
  - counsel advises against use (SEC-Q1);
  - OSS-02 shows the PDP seam is not viable;
  - upstream changes rewrap semantics or licence;
  - a critical KAS advisory goes unpatched for more than 30 days.

## Verification
- `docs/work/evidence/OSS-01.md`: interoperability round-trips (E01) with the real KAS and SDK at the pins.
- `docs/work/evidence/OSS-02.md`, which must cover:
  - entitlement removed after distribution;
  - stale tokens and replayed DPoP;
  - `dpop.enforce` on/off;
  - attribute-less TDF;
  - tampered manifest/payload (E07);
  - KAS/PDP down (E06);
  - revoke while open (E05).
- Human SEC sign-off recorded in this file.
