package supervisor

import (
	"context"
	"strings"
	"time"
)

// The two adapters below make a Verifier the Authorizer of an enforcement point:
// SandboxAuthorizer for the sandbox Network broker (services/sandbox), and
// SecretsAuthorizer for the Secrets Broker (services/secretsbroker). Neither
// interface carries a context or a caller identity, so the adapter supplies a
// bounded context and the subject the enforcement point established itself.
// Every call consumes one use online (Verifier.Verify); any error denies.

const authorizeTimeout = 5 * time.Second

func bounded() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), authorizeTimeout)
}

// SandboxAuthorizer authorizes one outbound request of one sandbox. Subject is
// the agent the launcher started the sandbox for (never a value the agent
// sends). Routes maps a broker route name to the operation a request on it
// performs; a route that is not mapped is refused. The HTTP method is bound as
// the parameter "method", so a capability for GET does not authorize POST.
type SandboxAuthorizer struct {
	V       *Verifier
	Subject string
	Routes  map[string]Operation
}

// Verify implements sandbox.Authorizer. resource is "<route>/<clean path>[?query]".
func (a SandboxAuthorizer) Verify(capability, method, resource string) error {
	route, _, _ := strings.Cut(resource, "/")
	op, ok := a.Routes[route]
	if !ok || a.V == nil || a.Subject == "" {
		return deny("route %q is not mapped to an operation", route)
	}
	ctx, cancel := bounded()
	defer cancel()
	_, err := a.V.Verify(ctx, capability, Request{Subject: a.Subject, Operation: op, Resource: resource,
		Params: map[string]string{"method": method}})
	return err
}

// SecretsAuthorizer authorizes one brokered operation of the Secrets Broker.
// Ops maps a broker operation ("http.call", "db.query") to the supervisor
// operation (normally "secret.use": the secret is used, never disclosed). The
// broker's resource is "<tenant>/<agent>/<target>/<query>#<args hash>", built
// from its registry and the agent's channel; tenant and subject are taken from
// it and the tenant must be the Verifier's. The broker operation is bound as
// the parameter "op".
type SecretsAuthorizer struct {
	V   *Verifier
	Ops map[string]Operation
}

// Verify implements secretsbroker.Authorizer.
func (a SecretsAuthorizer) Verify(capability []byte, op, resource string) error {
	parts := strings.SplitN(resource, "/", 3)
	sop, ok := a.Ops[op]
	switch {
	case !ok || a.V == nil:
		return deny("broker operation %q is not mapped", op)
	case len(parts) != 3 || parts[0] != a.V.Tenant || parts[1] == "":
		return deny("resource is for another tenant or malformed")
	}
	ctx, cancel := bounded()
	defer cancel()
	_, err := a.V.Verify(ctx, string(capability), Request{Subject: parts[1], Operation: sop, Resource: resource,
		Params: map[string]string{"op": op}})
	return err
}
