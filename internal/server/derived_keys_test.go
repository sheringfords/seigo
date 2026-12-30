package server

// Derived idempotency keys use protocol.CanonicalKey (Phase A item 3), and
// runs admitted before the upgrade under the legacy key are still found.
//
// Evidence class: implementation, through the real REST and HTTP-MCP
// handlers on a real SQLite store.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

type derivedCase struct {
	name, path, body string
	want             func(t *testing.T) protocol.KeyInput
	legacy           func(t *testing.T) string
}

func derivedCases() []derivedCase {
	const restBody = `{"order":"o-9","amount":1.0}`
	const mcpBody = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{"order":"o-9","amount":1.0,"_meta":{"progressToken":7}}}}`
	return []derivedCase{
		{
			name: "rest", path: "/proxy/payments/refunds", body: restBody,
			want: func(t *testing.T) protocol.KeyInput {
				args, err := protocol.RESTKeyArguments([]byte(restBody))
				if err != nil {
					t.Fatal(err)
				}
				return protocol.KeyInput{Principal: "worker", Target: "payments", Tool: "POST /refunds", Arguments: args}
			},
			legacy: func(t *testing.T) string {
				k, err := identity.Fingerprint("http:payments", "POST /refunds", []byte(restBody))
				if err != nil {
					t.Fatal(err)
				}
				return k
			},
		},
		{
			name: "mcp", path: "/mcp/payments", body: mcpBody,
			want: func(t *testing.T) protocol.KeyInput {
				return protocol.KeyInput{Principal: "worker", Target: "mcp:payments", Tool: "refund", Arguments: []byte(`{"amount":1,"order":"o-9"}`)}
			},
			legacy: func(t *testing.T) string {
				k, err := identity.ForMCPTool("http-mcp:worker:payments", "refund", []byte(`{"order":"o-9","amount":1.0,"_meta":{"progressToken":7}}`))
				if err != nil {
					t.Fatal(err)
				}
				return k
			},
		},
	}
}

func derivedServer(t *testing.T, upstream string) *Server {
	return v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"payments": {BaseURL: upstream, RequireApproval: true, EffectIdentity: config.IdentityFields{"order"}},
	}}})
}

func postAs(t *testing.T, ts *httptest.Server, path, body string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(testintent.None, "")
	req.Header.Set("Authorization", "Bearer agent-test-token")
	resp, err := testintent.Do(ts.Client(), req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	st, _ := feedback.Unframe(resp.Header, resp.StatusCode, nil)
	return st
}

func TestDerivedKeys_CanonicalAndLegacyFallback(t *testing.T) {
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	ctx := context.Background()
	for _, c := range derivedCases() {
		t.Run(c.name, func(t *testing.T) {
			// New admission: the key is exactly protocol.CanonicalKey.
			s := derivedServer(t, upstream.URL)
			ts := httptest.NewServer(s)
			defer ts.Close()
			if st := postAs(t, ts, c.path, c.body); st >= 300 && st != http.StatusAccepted {
				t.Fatalf("admission: %d", st)
			}
			runs, err := s.store.ListRuns(ctx, 10)
			if err != nil || len(runs) != 1 {
				t.Fatalf("runs=%d err=%v", len(runs), err)
			}
			want, err := protocol.CanonicalKey(c.want(t))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(want, protocol.KeyPrefixDerived) || runs[0].IdempotencyKey != want {
				t.Fatalf("stored key %q, want CanonicalKey %q", runs[0].IdempotencyKey, want)
			}
			// A semantically equal retry (number format) maps to the same run.
			retry := strings.Replace(c.body, `"amount":1.0`, `"amount":1e0`, 1)
			postAs(t, ts, c.path, retry)
			if runs, _ := s.store.ListRuns(ctx, 10); len(runs) != 1 {
				t.Fatalf("equivalent retry minted a second run: %d", len(runs))
			}

			// Upgrade: a run admitted before v0.8 under the legacy key is
			// found and reused, never re-admitted under the new key.
			s2 := derivedServer(t, upstream.URL)
			ts2 := httptest.NewServer(s2)
			defer ts2.Close()
			old := runs[0]
			old.ID, old.IdempotencyKey = "legacy-run", c.legacy(t)
			if _, _, err := s2.store.CreateRunWithEventIfNotExists(ctx, s2.identity, old, store.AdmittedEvent(old, "v0.7")); err != nil {
				t.Fatal(err)
			}
			if st := postAs(t, ts2, c.path, c.body); st >= 400 {
				t.Fatalf("replay against legacy run: %d", st)
			}
			runs2, _ := s2.store.ListRuns(ctx, 10)
			if len(runs2) != 1 || runs2[0].ID != "legacy-run" {
				t.Fatalf("legacy run not reused: %+v", runs2)
			}
		})
	}
	if calls.Load() != 0 {
		t.Fatalf("approval-gated requests reached upstream %d times", calls.Load())
	}
}

// failingLookupStore fails idempotency-key lookups with a non-not-found error.
type failingLookupStore struct{ store.Backend }

func (failingLookupStore) GetRunByIdempotencyKey(context.Context, string) (*store.RunRecord, error) {
	return nil, errors.New("injected lookup failure")
}

func TestDerivedKeys_LookupErrorFailsClosed(t *testing.T) {
	for _, c := range derivedCases() {
		s := derivedServer(t, "http://127.0.0.1:1")
		s.store = failingLookupStore{s.store}
		ts := httptest.NewServer(s)
		if st := postAs(t, ts, c.path, c.body); st != http.StatusInternalServerError {
			t.Fatalf("%s: lookup failure must fail closed with 500, got %d", c.name, st)
		}
		ts.Close()
		runs, _ := s.store.ListRuns(context.Background(), 10)
		if len(runs) != 0 {
			t.Fatalf("%s: a run was minted despite the lookup failure", c.name)
		}
	}
}

// TestDerivedKeys_LegacyRunOfAnotherPrincipal: legacy REST keys did not name
// the principal. Another agent's old run is not this agent's, and does not
// block it.
func TestDerivedKeys_LegacyRunOfAnotherPrincipal(t *testing.T) {
	ctx := context.Background()
	for _, c := range derivedCases() {
		t.Run(c.name, func(t *testing.T) {
			s := derivedServer(t, "http://127.0.0.1:1")
			ts := httptest.NewServer(s)
			defer ts.Close()
			old := store.RunRecord{ID: "legacy-run", PrincipalID: "somebody", ActionName: "x", IdempotencyKey: c.legacy(t), Inputs: map[string]string{"_seigo_submitter": "somebody"},
				InputHash: "h", State: store.StateUncertain, CreatedAt: s.nowUTC(), UpdatedAt: s.nowUTC()}
			if _, _, err := s.store.CreateRunWithEventIfNotExists(ctx, s.identity, old, store.AdmittedEvent(old, "v0.7")); err != nil {
				t.Fatal(err)
			}
			if st := postAs(t, ts, c.path, c.body); st != http.StatusAccepted {
				t.Fatalf("blocked by another principal's run: %d", st)
			}
			if runs, _ := s.store.ListRuns(ctx, 10); len(runs) != 2 {
				t.Fatalf("%d runs", len(runs))
			}
		})
	}
}

// TestDerivedKeys_LegacyRunWithoutAuthentication: nobody knows whose an
// unauthenticated run was, so it is not sent again under a new key.
func TestDerivedKeys_LegacyRunWithoutAuthentication(t *testing.T) {
	ctx := context.Background()
	for _, submitter := range []string{"", protocol.UnauthenticatedPrincipal} {
		for _, c := range derivedCases() {
			t.Run(submitter+"/"+c.name, func(t *testing.T) {
				s := derivedServer(t, "http://127.0.0.1:1")
				ts := httptest.NewServer(s)
				defer ts.Close()
				old := store.RunRecord{ID: "legacy-run", ActionName: "x", IdempotencyKey: c.legacy(t), Inputs: map[string]string{"_seigo_submitter": submitter},
					InputHash: "h", State: store.StateUncertain, CreatedAt: s.nowUTC(), UpdatedAt: s.nowUTC()}
				if _, _, err := s.store.CreateRunWithEventIfNotExists(ctx, s.identity, old, store.AdmittedEvent(old, "v0.7")); err != nil {
					t.Fatal(err)
				}
				if st := postAs(t, ts, c.path, c.body); st < 400 {
					t.Fatalf("admitted beside the old run: %d", st)
				}
				if runs, _ := s.store.ListRuns(ctx, 10); len(runs) != 1 {
					t.Fatalf("%d runs", len(runs))
				}
			})
		}
	}
}
