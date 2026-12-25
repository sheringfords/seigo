package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/store"
)

// healthStore fails every read that costs more as the store grows.
type healthStore struct {
	*store.Store
	deep int
	down bool
}

func (h *healthStore) CheckHealth(ctx context.Context) (*store.HealthReport, error) {
	h.deep++
	return h.Store.CheckHealth(ctx)
}

func (h *healthStore) CountOpenUncertain(ctx context.Context, action string) (int, error) {
	h.deep++
	return h.Store.CountOpenUncertain(ctx, action)
}

func (h *healthStore) Ping(ctx context.Context) error {
	if h.down {
		return errors.New("dial tcp db.internal:5432: refused")
	}
	return h.Store.Ping(ctx)
}

// TestPlainHealthIsCheapAndDeepHealthIsForOperators: a caller without a token
// can neither make the server scan its store nor read what is in it.
func TestPlainHealthIsCheapAndDeepHealthIsForOperators(t *testing.T) {
	inner, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inner.Close() })
	st := &healthStore{Store: inner}
	auth := AuthConfig{AgentTokens: map[string]string{"agent": "a"}, OperatorTokens: map[string]string{"oper": "o"}}
	h := New(Options{Store: st, Auth: auth, StateDir: "/var/secret-place"})
	get := func(path, token string) (int, map[string]any, string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body, w.Body.String()
	}
	for _, token := range []string{"", "agent", "oper"} {
		code, body, raw := get("/v1/health", token)
		if code != 200 || body["status"] != "ok" || body["backend"] == nil || len(body) != 2 {
			t.Errorf("token %q: %d %s", token, code, raw)
		}
	}
	for token, want := range map[string]int{"": 401, "agent": 403, "wrong": 401} {
		if code, _, raw := get("/v1/health?deep=1", token); code != want {
			t.Errorf("deep with token %q: %d %s", token, code, raw)
		}
	}
	if st.deep != 0 {
		t.Fatalf("%d expensive reads without an operator", st.deep)
	}
	code, body, raw := get("/v1/health?deep=1", "oper")
	if code != 200 || body["runs"] == nil || body["version"] == nil || body["state_dir"] == nil || body["circuit_breaker"] == nil || st.deep == 0 {
		t.Fatalf("deep: %d %s", code, raw)
	}
	if code, _, _ := get("/v1/health?deep=maybe", "oper"); code != 400 {
		t.Errorf("an unknown depth: %d", code)
	}
	st.down = true
	if code, _, raw := get("/v1/health", ""); code != 503 || raw == "" || !json.Valid([]byte(raw)) || strings.Contains(raw, "db.internal") {
		t.Errorf("a store that is down: %d %s", code, raw)
	}
}
