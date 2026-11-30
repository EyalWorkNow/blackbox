package supervisor

import (
	"context"
	"strings"
	"time"
)

// SandboxAuthorizer makes a Verifier the Authorizer of the sandbox Network broker
// (services/sandbox). That interface carries no context and no caller identity, so
// the adapter supplies a bounded context and the subject the launcher established.
// Every call consumes one use online (Verifier.Verify); any error denies. (The
// Secrets Broker's Supervisor adapter is internal/brokerauth, VAULT F1.)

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
