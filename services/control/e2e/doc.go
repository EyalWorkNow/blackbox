// Package e2e is the single end-to-end integration run (make e2e, MASTER_DIRECTIVE
// follow-up §5). The test (build tag e2e, e2e_test.go) drives REAL local components
// started by infra/dev/e2e/run.sh: Keycloak (OIDC + PKCE + DPoP), the OpenTDF platform
// and KAS behind the BLACKBOX gateway, the control plane (bbkasdecide) with the
// revocation ledger and the rollback anchor on RustFS Object Lock, the sandbox
// launcher, the Secrets Broker over OpenBao and the Security Supervisor. It never skips.
package e2e
