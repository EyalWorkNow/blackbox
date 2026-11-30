# Certificate rotation (dev mTLS)

Scope: the enterprise vertical slice (`infra/dev/opentdf`, `make ent-up`). Every hop is TLS with a dev CA
generated at runtime by `up.sh` into `$BB_ENT_STATE` (default `infra/dev/opentdf/.state/tls`, git-ignored):
EC P-256 CA and leaves, **30 days**. mTLS clients of `bbkasdecide`: `bb-ent-gateway`, `bb-ent-admin`.
The Data Pool dev stack (`infra/dev/datapool`) is plain HTTP on loopback (dev only).

## Check expiry
```
infra/ops/cert-expiry.sh 7 infra/dev/opentdf/.state/tls/*.pem     # exit 1 if any expires within 7 days
```
Tested on generated certificates (30-day OK, 3-day EXPIRING, garbage UNREADABLE → exit 1); raw output in
`docs/work/evidence/OPS.md`. Key files (`*-key.pem`) are reported UNREADABLE as certificates: pass only
certificate files.

## Rotate (DOCUMENTED; not executed in this workstream)
`up.sh` creates the CA and all leaves together only when `ca.pem` is missing, and bakes them into the local
`bb-ent-*:dev` images. So rotation is all-at-once:
```
make ent-down                     # keeps $BB_ENT_STATE (keys, CA)
rm -rf infra/dev/opentdf/.state/tls
make ent-up                       # new CA + leaves, images rebuilt with them
make ent-demo                     # must pass end to end
```
Consequences: KAS key and DB data are kept; every client that pinned the old CA must be given the new
`ca.pem`. There is no overlap period (old and new CA trusted together) — gap OPS-C1. A production design needs
an internal PKI (e.g. step-ca / Vault PKI) with short-lived leaves, overlap of CA bundles, and automated
renewal; none exists here (DESIGNED-ONLY).

Not exercised by this workstream: `make ent-up` uses ports `${BB_ENT_PORT_BASE}00–${BB_ENT_PORT_BASE}81`,
which cannot fit the port range assigned to this workstream (57550–57599).
