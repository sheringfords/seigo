// Package tenancy maps caller-chosen names into per-tenant namespaces.
//
//	default tenant   ID                       (unchanged)
//	tenant T         tenant/<escaped T>/<ID>
//
// Checkpoint sessions, sagas, capability leases, resource locks and gitfence
// scopes are all stored under such names, so two tenants that choose the same
// name never meet.
package tenancy

import (
	"net/url"
	"strings"
)

// Prefix starts every name of a tenant other than the default one. No caller
// may use it to name something of its own.
const Prefix = "tenant/"

// Default is the tenant of unbound principals.
const Default = "default"

// Scope is the stored form of id in tenant.
func Scope(tenant, id string) string {
	if tenant == "" || tenant == Default {
		return id
	}
	return Prefix + url.PathEscape(tenant) + "/" + id
}

// Split returns the tenant and bare ID of a stored ID. A malformed scoped ID
// returns ok=false.
func Split(id string) (tenant, bare string, ok bool) {
	if !strings.HasPrefix(id, Prefix) {
		return Default, id, true
	}
	esc, bare, found := strings.Cut(id[len(Prefix):], "/")
	tenant, err := url.PathUnescape(esc)
	if !found || err != nil || bare == "" || tenant == "" || tenant == Default || url.PathEscape(tenant) != esc {
		return "", "", false
	}
	return tenant, bare, true
}
