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
	"github.com/sheringfords/seigo/internal/store"
)

// An action under the key of a pruned run does not run a second time.
func TestActionUnderAPrunedKeyDoesNotRun(t *testing.T) {
	count := filepath.Join(t.TempDir(), "count")
	eng, _ := newTestEngine(t, map[string]config.Action{"deploy": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Command: "echo x >> " + count, Timeout: "5s"}})
	ask := engine.RunRequest{ActionName: "deploy", IdempotencyKey: "k"}
	first, err := eng.Run(t.Context(), ask)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PruneTestRuns(t.Context(), eng.Store, eng.Identity, time.Now().Add(40*24*time.Hour), first.Run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := eng.Run(t.Context(), ask); !errors.Is(err, store.ErrRunPruned) {
		t.Errorf("%v", err)
	}
	if raw, err := os.ReadFile(count); err != nil || strings.Count(string(raw), "x") != 1 {
		t.Errorf("%q %v", raw, err)
	}
}
