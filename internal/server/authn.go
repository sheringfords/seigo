package server

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// Authenticator identifies callers by credentials that Seigo does not know, such
// as the ID tokens of an identity provider. It is asked only about a request that
// no token, certificate or device of the server's own configuration identifies.
//
// It says who the caller is, and nothing about the tenant: that comes from
// AuthConfig.PrincipalTenants as for everybody else. A server that requires DPoP
// refuses its callers, because their credentials are not bound to a device.
type Authenticator interface {
	// Name is the first part of every principal, as in "oidc:alice", so that a
	// caller cannot take the name of one from the configuration. It is a short
	// word in lower case, and always the same.
	Name() string
	// Authenticate returns nil for a request without a credential of its kind. An
	// error refuses the request too. The request has no body, and it is a copy.
	Authenticate(r *http.Request) (*ExternalPrincipal, error)
}

// ExternalPrincipal is a caller that an Authenticator vouches for.
type ExternalPrincipal struct {
	ID       string // unique for the Authenticator, and never given to somebody else
	Operator bool   // may approve, and do all else that an operator may
}

// authenticatorName leaves out the prefixes of the server's own principals.
var (
	authenticatorName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	ownPrefixes       = []string{"dns", "cn", "spiffe", "principal", "tailnet"}
)

func (s *Server) authEnabled() bool { return s.auth.Enabled() || s.authenticator != nil }

func (s *Server) identifyExternal(r *http.Request) (authPrincipal, bool) {
	if s.authenticator == nil {
		return authPrincipal{}, false
	}
	name := s.authenticator.Name()
	if !authenticatorName.MatchString(name) || slices.Contains(ownPrefixes, name) {
		return authPrincipal{}, false
	}
	copied := r.Clone(r.Context())
	copied.Body = http.NoBody
	p, err := s.authenticator.Authenticate(copied)
	if err != nil || p == nil || p.ID == "" || p.ID != strings.TrimSpace(p.ID) || len(p.ID) > 256 ||
		strings.ContainsFunc(p.ID, func(c rune) bool { return c < ' ' || c == 0x7f || c == '#' }) || p.ID == reservedPrincipal {
		return authPrincipal{}, false
	}
	role := RoleAgent
	if p.Operator {
		role = RoleOperator
	}
	return authPrincipal{Role: role, Principal: name + ":" + p.ID, Enforced: true}, true
}
