package lease

import (
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func TestResourcePrefixEndsAtASegment(t *testing.T) {
	for _, c := range []struct {
		prefix, resource string
		want             bool
	}{
		{"acct/12", "acct/12", true}, {"acct/12", "acct/12/refunds", true}, {"acct/12", "acct/12:x", true}, {"/charge", "/charge?a=1", true},
		{"acct/12", "acct/123", false}, {"acct/12", "acct/12.5", false}, {"acct/12", "acct/12-3", false}, {"acct/12", "acct/12_3", false},
		{"acct/12", "acct/1", false}, {"acct/12", "", false}, {"acct/12", "x/acct/12", false},
		{"billing:", "billing:eu", true}, {"billing:", "billing", false}, {"transfer_", "transfer_funds", true},
		{"caf\u00e9", "caf\u00e9s", false}, {"cafe\u0301", "cafe\u0301s", false}, {"a\xff", "a\xffb", false}, {"", "", false},
	} {
		if got := MatchResourcePrefix(c.resource, c.prefix); got != c.want {
			t.Errorf("%q beneath %q: %v", c.resource, c.prefix, got)
		}
	}
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	call := AuthContext{Action: "pay", ResourceKey: "acct/123"}
	if err := checkLeaseClaims(Lease{AllowedActions: []string{"pay"}, ResourcePrefix: "acct/12", ExpiresAt: exp}, call); !errors.Is(err, ErrLeaseScopeDenied) {
		t.Errorf("the field: %v", err)
	}
	if err := checkLeaseClaims(Lease{AllowedActions: []string{"pay"}, ExpiresAt: exp, Caveats: []Caveat{{Type: "resource_prefix", Value: "acct/12"}}}, call); !errors.Is(err, ErrCaveatDenied) {
		t.Errorf("the caveat: %v", err)
	}
}

func TestAttenuationStaysInTheSegment(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(id)
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	parent, err := m.Issue(t.Context(), Lease{AllowedActions: []string{"pay"}, MaxCalls: 3, ResourcePrefix: "acct/12", ExpiresAt: exp})
	if err != nil {
		t.Fatal(err)
	}
	for prefix, ok := range map[string]bool{"acct/123": false, "acct/1": false, "": false, "acct/12": true, "acct/12/eu": true} {
		_, err := m.Attenuate(t.Context(), parent, Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ResourcePrefix: prefix, ExpiresAt: exp})
		if (err == nil) != ok || !ok && !errors.Is(err, ErrPrivilegeEscalation) {
			t.Errorf("child %q: %v", prefix, err)
		}
	}
}
