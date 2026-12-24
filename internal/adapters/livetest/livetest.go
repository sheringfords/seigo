// Package livetest starts a real Seigo server and a fake target for the
// adapters' tests.
package livetest

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	AgentToken    = "agent-token-for-tests"
	OperatorToken = "operator-token-for-tests"
)

// Target is the outside world: it counts the effects it had.
type Target struct {
	URL string

	mu      sync.Mutex
	effects []string
	// lose makes it have the effect and drop the connection, that many times.
	lose int
}

// Lose drops the answers of the next n effects.
func (t *Target) Lose(n int) { t.mu.Lock(); t.lose = n; t.mu.Unlock() }

// Effects lists the effects so far: "tool arguments" or "METHOD path body".
func (t *Target) Effects() []string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]string(nil), t.effects...)
}

func (t *Target) serve(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	var rpc struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		} `json:"params"`
	}
	_ = json.Unmarshal(raw, &rpc)
	what := r.Method + " " + r.URL.RequestURI() + " " + string(raw)
	if rpc.Method == "tools/call" {
		what = rpc.Params.Name + " " + string(rpc.Params.Arguments)
	}
	t.mu.Lock()
	t.effects = append(t.effects, what)
	n, lose := len(t.effects), t.lose > 0
	if lose {
		t.lose--
	}
	t.mu.Unlock()
	if lose {
		panic(http.ErrAbortHandler)
	}
	switch {
	case rpc.Method == "tools/call" && rpc.Params.Name == "broken":
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{"isError": true, "content": []any{}}})
	case rpc.Method == "tools/call":
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{"content": []any{}, "n": n}})
	default:
		// A target that tries to speak for Seigo.
		w.Header().Set("X-Seigo-State", "VERIFIED")
		if r.URL.Path == "/liar" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"operation_in_flight","state":"REPORTED_SUCCESS"}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"n": n})
	}
}

// Start serves targets, whose base URL is the fake target's.
func Start(t testing.TB, targets map[string]config.TargetConfig) (*httptest.Server, *Target, store.Backend) {
	t.Helper()
	world := &Target{}
	up := httptest.NewServer(http.HandlerFunc(world.serve))
	t.Cleanup(up.Close)
	world.URL = up.URL
	for name, tc := range targets {
		tc.BaseURL = up.URL
		targets[name] = tc
	}
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{Version: 1, Targets: targets}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.New(server.Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir,
		Auth: server.AuthConfig{AgentTokens: map[string]string{AgentToken: "worker"}, OperatorTokens: map[string]string{OperatorToken: "supervisor"}}}))
	t.Cleanup(srv.Close)
	return srv, world, st
}

// Client returns an adapter client of srv.
func Client(t testing.TB, srv *httptest.Server, token string) *effect.Client {
	t.Helper()
	c, err := effect.NewClient(srv.URL, token, 0)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// Post sends body as JSON and decodes the answer.
func Post(t testing.TB, url, token string, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// Approve approves a run as the operator.
func Approve(t testing.TB, srv *httptest.Server, runID string) {
	t.Helper()
	if status, out := Post(t, srv.URL+"/v1/runs/"+runID+"/approve", OperatorToken, map[string]any{}); status != http.StatusOK {
		t.Fatalf("approve: %d %v", status, out)
	}
}
