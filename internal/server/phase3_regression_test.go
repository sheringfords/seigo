package server_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

func TestC5ActiveHTTPRunObservationNeverMarksUncertain(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()

	entered := make(chan struct{})
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"done":true}`))
	}))
	defer upstream.Close()

	cfg := &config.Config{
		Version: 1,
		Targets: map[string]config.TargetConfig{
			"slow": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upstream.URL, Timeout: "5s"},
		},
	}
	srv := server.New(server.Options{InsecureLocalDev: true,
		Config: cfg, Store: st, Identity: id, WorkDir: dir, StateDir: dir, BackendKind: "sqlite",
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	done := make(chan *http.Response, 1)
	go func() {
		resp, err := http.Post(ts.URL+"/proxy/slow/work", "application/json", strings.NewReader(`{"job":"j1"}`))
		if err != nil {
			t.Errorf("POST failed: %v", err)
			return
		}
		done <- resp
	}()

	<-entered
	// Inspect the active run via GET /v1/runs and GET /v1/runs/{id} while it is DISPATCHED!
	listResp, err := http.Get(ts.URL + "/v1/runs")
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Runs []store.RunRecord `json:"runs"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listed)
	_ = listResp.Body.Close()
	if len(listed.Runs) != 1 {
		t.Fatalf("expected 1 active run, got %d", len(listed.Runs))
	}
	activeID := listed.Runs[0].ID

	getResp, err := http.Get(ts.URL + "/v1/runs/" + activeID)
	if err != nil {
		t.Fatal(err)
	}
	var detail struct {
		Run store.RunRecord `json:"run"`
	}
	_ = json.NewDecoder(getResp.Body).Decode(&detail)
	_ = getResp.Body.Close()
	if detail.Run.State != engine.StateDispatched {
		close(release)
		t.Fatalf("C5 regression: reading active HTTP run mutated it to %s (want DISPATCHED)", detail.Run.State)
	}

	close(release)
	select {
	case resp := <-done:
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Seigo-State") != engine.StateReported {
			t.Fatalf("expected 200 REPORTED_SUCCESS after release, got %d %s", resp.StatusCode, resp.Header.Get("X-Seigo-State"))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for active HTTP run")
	}
}
