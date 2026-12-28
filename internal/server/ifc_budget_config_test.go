package server

import (
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
)

// The settings of the ledger reach it, and bad ones are refused.
func TestAPPASettings(t *testing.T) {
	label, allowance := int64(3), int64(100)
	cfg := &config.Config{Version: 1, APPABudgetBits: &allowance, APPALabelBudgetBits: &label, APPAExitQuantum: "10s",
		Targets: map[string]config.TargetConfig{"target": {BaseURL: "http://localhost:1"}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s := New(Options{Config: cfg, StateDir: t.TempDir()})
	b, err := s.ifcScopes.Budget(t.Context(), "agent")
	if err != nil || b.Granted != 100_000 || b.PerLabel != 3000 {
		t.Fatalf("budget = %+v %v", b, err)
	}
	sid, err := s.ifcTracker.IssueSession(t.Context(), "agent")
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.ifcScopes.Fork(t.Context(), ifc.SessionRef{Principal: "agent", SessionID: sid}, ifc.LabelSet{}, ifc.ExitShape{Kind: ifc.ShapeBool}, time.Minute)
	if err != nil || c.ExitQuantum != 10*time.Second {
		t.Fatalf("scope = %+v %v", c, err)
	}
	for _, bad := range []string{"soon", "-1s", "2m"} {
		cfg.APPAExitQuantum = bad
		if cfg.Validate() == nil {
			t.Errorf("appa_exit_quantum %q accepted", bad)
		}
	}
	cfg.APPAExitQuantum = ""
	*cfg.APPALabelBudgetBits = -1
	if cfg.Validate() == nil {
		t.Error("a negative appa_label_budget_bits accepted")
	}
}
