package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// A process that left the group of a command keeps the command's output open. It
// must not hold the engine, neither after a timeout nor after a cancellation.
func TestCommandWithADetachedChildEnds(t *testing.T) {
	if _, err := os.Stat("/usr/bin/perl"); err != nil {
		t.Skip("no perl to leave the process group with")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	t.Cleanup(func() {
		raw, _ := os.ReadFile(pidFile)
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	command := `/usr/bin/perl -e 'use POSIX; if (fork == 0) { POSIX::setsid(); open(F, ">", "` + pidFile + `"); print F $$; close F; sleep 40 } ' ; echo started; sleep 40`
	began := time.Now()
	res := runShellCommand(context.Background(), dir, command, nil, 500*time.Millisecond)
	if took := time.Since(began); took > 15*time.Second || !res.TimedOut || !strings.Contains(res.Output, "started") {
		t.Fatalf("after %s: %+v", took, res)
	}
}

// A command runs under a claim that is good, or not at all.
func TestCommandNeedsAClaim(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenTestCopy(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	act := config.Action{Command: "touch ran"}
	e := New(&config.Config{Version: 1, Actions: map[string]config.Action{"act": act}}, st, id, dir)
	at := e.nowUTC()
	run := store.RunRecord{ID: "r", ActionName: "act", IdempotencyKey: "r", InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at}
	if err := st.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	claim, err := permit.Dispatch(ctx, st, &run, store.StatePending, permit.Lease{Owner: e.ownerID, ExpiresAt: "2099-01-01T00:00:00Z", Now: at})
	if err != nil || claim == nil {
		t.Fatalf("claim: %v %v", claim, err)
	}
	if err := claim.Use(ctx, run); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		claim *permit.DispatchClaim
		err   error
		state string
	}{{claim, permit.ErrUsed, store.StateDispatched}, {nil, permit.ErrNone, store.StateFailed}} {
		_, err := e.dispatchClaimed(ctx, run, c.claim, act, config.RenderedCommand{Command: act.Command}, config.RenderedCommand{}, "test", nil)
		stored, _ := st.GetRunByID(ctx, "r")
		if !errors.Is(err, c.err) || stored.State != c.state {
			t.Errorf("%v, want %v; the run is %s, want %s", err, c.err, stored.State, c.state)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Error("the command ran")
	}
}
