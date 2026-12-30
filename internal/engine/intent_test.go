package engine_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
)

func TestActionNeedsAnIntent(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	pay := config.Action{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo {{.order}} >> " + ran, Timeout: "5s"}
	declared := pay
	declared.EffectIdentity, declared.EffectIdentityWindow = config.IdentityFields{"order"}, "1h"
	eng, _ := newTestEngine(t, map[string]config.Action{"pay": pay, "pay.declared": declared})
	now := time.Now()
	eng.Now = func() time.Time { return now }
	times := func() int { raw, _ := os.ReadFile(ran); return strings.Count(string(raw), "\n") }
	run := func(action, key string) (engine.RunResult, error) {
		res, err := eng.Run(t.Context(), engine.RunRequest{ActionName: action, IdempotencyKey: key, Inputs: map[string]string{"order": "o1"}})
		if res == nil {
			return engine.RunResult{}, err
		}
		return *res, err
	}

	if _, err := run("pay", ""); !errors.Is(err, engine.ErrIntentKeyRequired) || !strings.Contains(err.Error(), "--key") || times() != 0 {
		t.Fatalf("no key: %v, ran %d times", err, times())
	}
	for i := range 2 {
		if res, err := run("pay", "k1"); err != nil || res.Duplicate || res.Deduplicated != (i == 1) || times() != 1 {
			t.Errorf("a key, time %d: %+v, %v, ran %d times", i+1, res, err, times())
		}
	}
	first, err := run("pay.declared", "")
	if err != nil || first.Duplicate || times() != 2 {
		t.Fatalf("declared: %+v, %v, ran %d times", first, err, times())
	}
	if res, err := run("pay.declared", ""); err != nil || !res.Duplicate || res.Run.ID != first.Run.ID || times() != 2 {
		t.Errorf("again: %+v, %v, ran %d times", res, err, times())
	}
	now = now.Add(61 * time.Minute)
	if res, err := run("pay.declared", ""); err != nil || res.Duplicate || res.Run.ID == first.Run.ID || times() != 3 {
		t.Errorf("after the window: %+v, %v, ran %d times", res, err, times())
	}
}
