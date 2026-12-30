package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/testintent"
)

// badges is an identity provider: the header X-Badge says who somebody is.
type badges struct {
	name  string
	asked atomic.Int64
}

func (b *badges) Name() string { return b.name }

func (b *badges) Authenticate(r *http.Request) (*ExternalPrincipal, error) {
	b.asked.Add(1)
	if body, _ := io.ReadAll(r.Body); len(body) > 0 {
		return nil, errors.New("got the body")
	}
	r.Header.Set("X-Changed", "1") // of the copy
	badge := r.Header.Get("X-Badge")
	switch {
	case badge == "":
		return nil, nil
	case badge == "revoked":
		return &ExternalPrincipal{ID: "alice", Operator: true}, errors.New("revoked")
	}
	id, operator := strings.CutPrefix(badge, "op/")
	return &ExternalPrincipal{ID: id, Operator: operator}, nil
}

func TestExternalAuthenticator(t *testing.T) {
	b := &badges{name: "badge"}
	e, _ := openPhaseC(t, t.TempDir(), "http://127.0.0.1:1", &atomic.Int64{}, func(o *Options) {
		o.Authenticator = b
		o.Auth.PrincipalTenants = map[string]string{"worker": "acme", "intruder": "acme", "supervisor": "acme", "badge:alice": "acme"}
	})
	ask := func(badge, bearer string) int {
		t.Helper()
		r, _ := http.NewRequest("GET", e.ts.URL+"/v1/runs", nil)
		if badge != "" {
			r.Header.Set("X-Badge", badge)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := testintent.Do(e.ts.Client(), r)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := ask("", "operator-test-token"); got != 200 || b.asked.Load() != 0 {
		t.Errorf("a token of the configuration: %d, asked %d times", got, b.asked.Load())
	}
	for badge, want := range map[string]int{
		"op/alice": 200, "alice": 403, // an agent
		"op/bob": 403, // of no tenant
		"":       401, "revoked": 401, "op/": 401, "op/*": 401, "op/a#b": 401, "op/" + strings.Repeat("x", 300): 401,
	} {
		if got := ask(badge, ""); got != want {
			t.Errorf("%q: %d, want %d", badge, got, want)
		}
	}
	if got := ask("", "wrong"); got != 401 {
		t.Errorf("a wrong token: %d", got)
	}

	identify := func(name, badge string) (authPrincipal, bool) {
		s := &Server{authenticator: &badges{name: name}}
		r := httptest.NewRequest("POST", "/", strings.NewReader("body"))
		r.Header.Set("X-Badge", badge)
		p, ok := s.identify(r)
		if r.Header.Get("X-Changed") != "" {
			t.Error("the authenticator changed the request")
		}
		return p, ok
	}
	// Whatever it says, nobody gets the name of a principal of the configuration.
	if p, ok := identify("badge", "supervisor"); !ok || p.Principal != "badge:supervisor" || p.Role != RoleAgent || !p.Enforced {
		t.Errorf("%+v %v", p, ok)
	}
	for _, name := range []string{"", "spiffe", "dns", "principal", "a:b", "Badge"} {
		if p, ok := identify(name, "alice"); ok {
			t.Errorf("an authenticator called %q: %+v", name, p)
		}
	}
}

// Somebody makes a whole proof with a key of their own, and puts that key into it.
func TestMerkleExportDoesNotTrustItsOwnKey(t *testing.T) {
	own, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	stranger, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keys := proof.TrustEd25519(own.PublicKey)
	for name, id := range map[string]*proof.Identity{"server": own, "stranger": stranger} {
		b := proof.Bundle{SchemaVersion: proof.SchemaVersion, Run: proof.RunSummary{RunID: "r", ActionName: "a", IdempotencyKey: "k"}, KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM}
		for seq := 1; seq <= 3; seq++ {
			ev, err := id.SignEvent(proof.Event{Seq: seq, RunID: "r", ActionName: "a", IdempotencyKey: "k", EventType: proof.EventAuthorized, TimestampUTC: "2026-12-24T12:00:00Z", PreviousEventHash: b.RootHash})
			if err != nil {
				t.Fatal(err)
			}
			b.Events, b.RootHash = append(b.Events, ev), ev.EventHash
		}
		att, err := proof.BuildMerkleAttestation(id, b, 2)
		if err != nil {
			t.Fatal(err)
		}
		inc, err := proof.ProveEvent(b, att, 2)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proof.VerifyBundle(b); err != nil {
			t.Fatalf("control: %v", err)
		}
		if _, _, err := verifyMerkleExport(b, att, inc, keys); (err == nil) != (id == own) {
			t.Errorf("%s: %v", name, err)
		}
		// Each part is checked: the stranger's attestation of the server's bundle.
		if id == own {
			foreign, err := proof.BuildMerkleAttestation(stranger, b, 2)
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := verifyMerkleExport(b, foreign, nil, keys); err == nil {
				t.Error("a stranger's attestation")
			}
		}
	}
}
