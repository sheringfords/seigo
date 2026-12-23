package engine_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/policy"
)

// Actions of the command line ask the classifier too, and gain nothing from
// its "allow".
func TestRiskClassifierTightensActions(t *testing.T) {
	answer := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"decision":"`+answer+`"}`)
	}))
	defer srv.Close()
	eng, dir := newTestEngine(t, map[string]config.Action{
		"open":   {Command: "echo x >> ran"},
		"guard":  {Command: "echo x >> ran", RequireApproval: true},
		"closed": {Command: "echo x >> ran", Policy: &config.PolicyConfig{DenyIf: []string{"n > 1"}}},
	})
	eng.Config.RiskClassifierURL, eng.Config.RiskClassifierTimeout = srv.URL, "2s"
	for i, c := range []struct {
		answer, action, want string
	}{
		{"allow", "open", engine.StateReported}, {"allow", "guard", engine.StateAwaitingApproval}, {"allow", "closed", "denied"},
		{"require_approval", "open", engine.StateAwaitingApproval}, {"deny", "open", "denied"}, {"deny", "guard", "denied"}, {"yes", "open", engine.StateAwaitingApproval},
	} {
		_ = os.Remove(filepath.Join(dir, "ran"))
		answer = c.answer
		res, err := eng.Run(context.Background(), engine.RunRequest{ActionName: c.action, IdempotencyKey: "risk-" + string(rune('a'+i)), Inputs: map[string]string{"n": "2"}})
		got := ""
		switch {
		case errors.Is(err, policy.ErrPolicyDenied):
			got = "denied"
		case err != nil:
			t.Errorf("%+v: %v", c, err)
			continue
		default:
			got = res.Run.State
		}
		_, ran := os.Stat(filepath.Join(dir, "ran"))
		if got != c.want || (ran == nil) != (c.want == engine.StateReported) {
			t.Errorf("%+v: %s, ran: %v", c, got, ran == nil)
		}
	}
}
