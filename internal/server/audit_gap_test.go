package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

type noEvents struct{ store.Backend }

func (*noEvents) AppendEvent(context.Context, *proof.Identity, proof.Event) (proof.Event, error) {
	return proof.Event{}, errors.New("disk full")
}

// An event that could not be written shows in the deep health of the server.
func TestDeepHealthShowsAuditGaps(t *testing.T) {
	s := v07Server(t, Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {BaseURL: "http://127.0.0.1:1"}}}, Auth: AuthConfig{OperatorTokens: map[string]string{"operator-test-token": "o"}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	gaps := func() store.AuditGaps {
		t.Helper()
		st, _, raw := v07Request(t, ts.Client(), ts.URL, "GET", "/v1/health?deep=1", "operator-test-token", nil, nil)
		v07Status(t, st, 200)
		var out struct {
			Gaps *store.AuditGaps `json:"audit_gaps"`
		}
		if err := json.Unmarshal(raw, &out); err != nil || out.Gaps == nil {
			t.Fatalf("%v %s", err, raw)
		}
		return *out.Gaps
	}
	if g := gaps(); g.Count != 0 {
		t.Fatalf("%+v", g)
	}
	store.RecordAudit(context.Background(), &noEvents{s.store}, s.identity, proof.Event{RunID: "run_1", EventType: "epoch_abandoned"})
	if g := gaps(); g.Count != 1 || g.RunID != "run_1" || g.EventType != "epoch_abandoned" {
		t.Fatalf("%+v", g)
	}
}
