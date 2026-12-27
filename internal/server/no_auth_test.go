package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// A server that is embedded without authentication lets nobody in, unless its
// caller says so. The flag does nothing for a server that has tokens.
func TestServerWithoutAuthRefusesEverybody(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "state"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"crm": {BaseURL: "http://127.0.0.1:1"}}}
	tokens := AuthConfig{AgentTokens: map[string]string{"a": "agent"}, OperatorTokens: map[string]string{"o": "operator"}}
	for _, c := range []struct {
		name     string
		auth     AuthConfig
		insecure bool
		read     int
	}{
		{"nothing configured", AuthConfig{}, false, 401},
		{"insecure", AuthConfig{}, true, 200},
		{"tokens", tokens, false, 401},
		{"tokens and insecure", tokens, true, 401},
	} {
		s := New(Options{Config: cfg, Store: st, Identity: id, WorkDir: dir, Auth: c.auth, InsecureLocalDev: c.insecure})
		srv := httptest.NewServer(s)
		get := func(method, path string) (int, string) {
			req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader("{}"))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(raw)
		}
		if code, body := get("GET", "/v1/runs"); code != c.read {
			t.Errorf("%s: runs %d %s", c.name, code, body)
		}
		if code, body := get("GET", "/v1/health?deep=1"); (code == 200) != (c.read == 200) {
			t.Errorf("%s: deep health %d %s", c.name, code, body)
		}
		// The target has no policy, so even the open server sends nothing.
		if code, body := get("POST", "/proxy/crm/x"); code != 401 && code != 403 {
			t.Errorf("%s: a write %d %s", c.name, code, body)
		}
		if code, body := get("GET", "/v1/health"); code != 200 || strings.Contains(body, "insecure_local_dev") != (c.read == 200) {
			t.Errorf("%s: health %d %s", c.name, code, body)
		}
		srv.Close()
	}
}
