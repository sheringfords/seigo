package server

// A database that is restored from a backup has forgotten which approval tokens
// and lease calls were spent. Evidence class: implementation. The backup is a
// real SQLite backup, made while the server runs.

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestRestoredDatabaseDoesNotReviveAuthority(t *testing.T) {
	ctx := context.Background()
	base, applied := phaseCUpstream(t)
	dir := t.TempDir()
	started := func(o *Options) {
		gatedMod(base)(o)
		o.Authority = authority.New(o.Store, "", nil)
		if err := o.Authority.Start(ctx, 0); err != nil {
			t.Fatal(err)
		}
	}
	e, stop := openPhaseC(t, dir, base, applied, started)
	st, out := e.req(t, "POST", "/proxy/gated/pay", childParent, `{"n":1}`, nil)
	id, _ := out["run_id"].(string)
	if st != http.StatusAccepted {
		t.Fatalf("submit: %d %v", st, out)
	}
	_, out = e.req(t, "POST", "/v1/runs/"+id+"/approval-token", "operator-test-token", "", nil)
	token, _ := out["approval_token"].(string)
	l, err := e.s.leases.Issue(ctx, lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	approve := func(e *phaseCEnv) (int, map[string]any) {
		return e.req(t, "POST", "/v1/runs/"+id+"/approve", "operator-test-token", `{"approval_token":"`+token+`"}`, nil)
	}
	spend := func(e *phaseCEnv) error {
		return e.s.leases.AuthorizeAndConsume(ctx, l, "pay", "", model.MustDecimal("0"))
	}

	backup := func() string {
		to := t.TempDir()
		db, err := sql.Open("sqlite", filepath.Join(dir, store.DBFilename))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.Exec(`VACUUM INTO ?`, filepath.Join(to, store.DBFilename)); err != nil {
			t.Fatal(err)
		}
		key, err := os.ReadFile(filepath.Join(dir, proof.PrivateKeyFilename))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(to, proof.PrivateKeyFilename), key, 0o600); err != nil {
			t.Fatal(err)
		}
		return to
	}
	control, restored := backup(), backup()

	if st, out := approve(e); st != http.StatusOK || applied.Load() != 1 {
		t.Fatalf("approve: %d %v", st, out)
	}
	if err := spend(e); err != nil {
		t.Fatal(err)
	}
	if err := spend(e); !errors.Is(err, lease.ErrLeaseConsumed) {
		t.Fatalf("second call of the lease: %v", err)
	}
	stop()

	// Control: without a new incarnation the backup revives both. This is what
	// the incarnation is for.
	e, stop = openPhaseC(t, control, base, applied, gatedMod(base))
	if st, out := approve(e); st != http.StatusOK || applied.Load() != 2 {
		t.Fatalf("control: the restored database refused the spent token: %d %v", st, out)
	}
	if err := spend(e); err != nil {
		t.Fatalf("control: the restored database refused the spent lease: %v", err)
	}
	stop()

	e, _ = openPhaseC(t, restored, base, applied, started)
	st, out = approve(e)
	if st != http.StatusForbidden || out["error"] != "approval_token_invalid" || applied.Load() != 2 {
		t.Fatalf("a spent approval token worked again: %d %v", st, out)
	}
	if err := spend(e); !errors.Is(err, lease.ErrLeaseSuperseded) {
		t.Fatalf("a spent lease after the restore: %v", err)
	}
	if _, err := e.s.leases.Attenuate(ctx, l, lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: l.ExpiresAt}); !errors.Is(err, lease.ErrLeaseSuperseded) {
		t.Fatalf("a lease derived from a spent one: %v", err)
	}
	// The operator approves anew, and new leases work.
	if st, out := e.approve(t, id); st != http.StatusOK {
		t.Fatalf("a new approval: %d %v", st, out)
	}
	if l, err = e.s.leases.Issue(ctx, lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: l.ExpiresAt}); err != nil {
		t.Fatal(err)
	}
	if err := spend(e); err != nil {
		t.Fatalf("a new lease: %v", err)
	}
}

// Without a checkpoint that can be written, no lease is issued or spent and no
// approval token is made or taken, and the sweep goes on.
func TestUnwritableCheckpointStopsAuthority(t *testing.T) {
	ctx := context.Background()
	base, applied := phaseCUpstream(t)
	dir := filepath.Join(t.TempDir(), "anchor")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		gatedMod(base)(o)
		o.Authority = authority.New(o.Store, filepath.Join(dir, "checkpoint.json"), func() time.Time { return now })
		if err := o.Authority.Start(ctx, 0); err != nil {
			t.Fatal(err)
		}
	})
	_, out := e.req(t, "POST", "/proxy/gated/pay", childParent, `{"n":1}`, nil)
	id, _ := out["run_id"].(string)
	_, out = e.req(t, "POST", "/v1/runs/"+id+"/approval-token", "operator-test-token", "", nil)
	token, _ := out["approval_token"].(string)
	want := lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}
	l, err := e.s.leases.Issue(ctx, want)
	if err != nil || token == "" {
		t.Fatalf("control: %v %v", err, out)
	}
	if err := os.Rename(dir, dir+".away"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Hour)
	if err := e.s.Sweep(ctx, testLeadership(t, e.s.store)); err != nil {
		t.Fatalf("the sweep stopped: %v", err)
	}
	approve := func() int {
		st, _ := e.req(t, "POST", "/v1/runs/"+id+"/approve", "operator-test-token", `{"approval_token":"`+token+`"}`, nil)
		return st
	}
	if err := e.s.leases.AuthorizeAndConsume(ctx, l, "pay", "", model.MustDecimal("0")); err == nil {
		t.Error("a lease was spent")
	}
	if _, err := e.s.leases.Issue(ctx, want); err == nil {
		t.Error("a lease was issued")
	}
	if st := approve(); st == http.StatusOK || applied.Load() != 0 {
		t.Errorf("an approval token was taken: %d", st)
	}
	if st, _ := e.req(t, "POST", "/v1/runs/"+id+"/approval-token", "operator-test-token", "", nil); st == http.StatusOK {
		t.Error("an approval token was made")
	}
	if err := os.Rename(dir+".away", dir); err != nil {
		t.Fatal(err)
	}
	if err := e.s.leases.AuthorizeAndConsume(ctx, l, "pay", "", model.MustDecimal("0")); err != nil {
		t.Errorf("the lease with the checkpoint back: %v", err)
	}
	if st := approve(); st != http.StatusOK {
		t.Errorf("the approval token with the checkpoint back: %d", st)
	}
}

// The leader's sweep begins an incarnation when another server may have led.
func TestSweepRenewsAuthorityAfterFailover(t *testing.T) {
	ctx := context.Background()
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, func(o *Options) {
		o.Authority = authority.New(o.Store, "", nil)
		if err := o.Authority.Start(ctx, 0); err != nil {
			t.Fatal(err)
		}
	})
	sweep := func(l store.Leadership) uint64 {
		t.Helper()
		if err := e.s.Sweep(ctx, l); err != nil {
			t.Fatal(err)
		}
		n, err := e.s.authority.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	one := testLeadership(t, e.s.store)
	first := sweep(one)
	if again := sweep(one); again != first {
		t.Fatalf("incarnation %d became %d under one leadership", first, again)
	}
	if again := sweep(testLeadership(t, e.s.store)); again != first {
		t.Fatalf("incarnation %d became %d though nobody else led", first, again)
	}
	testLeadership(t, e.s.store) // another server's
	if after := sweep(testLeadership(t, e.s.store)); after <= first {
		t.Fatalf("incarnation %d after another server led, %d before", after, first)
	}
}

// A server that is stopped and started again goes on with what it issued. A copy
// of the database that was made while it was stopped does not.
func TestCleanRestartPreservesAuthority(t *testing.T) {
	ctx := context.Background()
	base, applied := phaseCUpstream(t)
	dir, file := t.TempDir(), filepath.Join(t.TempDir(), "checkpoint.json")
	ended := 0 // awakeables that the last start found stale
	start := func(dir string, accept uint64) (*phaseCEnv, func()) {
		t.Helper()
		e, stop := openPhaseC(t, dir, base, applied, func(o *Options) {
			gatedMod(base)(o)
			o.Authority = authority.New(o.Store, file, nil)
			if err := o.Authority.Start(ctx, accept); err != nil {
				t.Fatal(err)
			}
		})
		var err error
		if ended, err = e.st.(store.RelationalStore).RetireAwakeables(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := e.s.Sweep(ctx, testLeadership(t, e.s.store)); err != nil {
			t.Fatal(err)
		}
		return e, func() {
			t.Helper()
			if err := e.s.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			if l, ok := testLeaders.LoadAndDelete(e.s.store); ok {
				if err := l.(*store.Leader).Release(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if err := e.s.authority.Stop(ctx); err != nil {
				t.Fatal(err)
			}
			stop()
		}
	}
	e, stop := start(dir, 0)
	// held returns a run that waits, with a token for it and a callback.
	held := func(body string) (id, token string) {
		t.Helper()
		st, out := e.req(t, "POST", "/proxy/gated/pay", childParent, body, nil)
		id, _ = out["run_id"].(string)
		if st != http.StatusAccepted {
			t.Fatalf("submit: %d %v", st, out)
		}
		_, out = e.req(t, "POST", "/v1/runs/"+id+"/approval-token", "operator-test-token", "", nil)
		token, _ = out["approval_token"].(string)
		if _, err := e.s.store.RegisterAwakeable(ctx, store.Awakeable{RunID: id, CallbackURL: "https://caller.example/hook", Now: e.s.nowUTC()}); err != nil || token == "" {
			t.Fatal(err, out)
		}
		return id, token
	}
	approve := func(e *phaseCEnv, id, token string) (int, map[string]any) {
		t.Helper()
		return e.req(t, "POST", "/v1/runs/"+id+"/approve", "operator-test-token", `{"approval_token":"`+token+`"}`, nil)
	}
	first, firstToken := held(`{"n":1}`)
	second, secondToken := held(`{"n":2}`)
	l, err := e.s.leases.Issue(ctx, lease.Lease{AllowedActions: []string{"pay"}, MaxCalls: 1, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
	if err != nil {
		t.Fatal(err)
	}
	stop()

	copied := t.TempDir()
	for _, name := range []string{store.DBFilename, proof.PrivateKeyFilename} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(copied, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	e, stop = start(dir, 0)
	life, why := e.s.authority.Started()
	if why != "" {
		t.Fatalf("the incarnation ended with a clean stop: %s", why)
	}
	if ended != 0 {
		t.Fatalf("%d awakeables ended with a clean stop", ended)
	}
	if st, out := approve(e, first, firstToken); st != http.StatusOK || applied.Load() != 1 {
		t.Fatalf("the approval token after a clean restart: %d %v", st, out)
	}
	if err := e.s.leases.AuthorizeAndConsume(ctx, l, "pay", "", model.MustDecimal("0")); err != nil {
		t.Fatalf("the lease after a clean restart: %v", err)
	}
	// What was spent stays spent.
	if err := e.s.leases.AuthorizeAndConsume(ctx, l, "pay", "", model.MustDecimal("0")); !errors.Is(err, lease.ErrLeaseConsumed) {
		t.Fatalf("second call of the lease: %v", err)
	}
	stop()

	st, err := store.Open(copied)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.New(st, file, nil).Start(ctx, 0); !errors.Is(err, authority.ErrRewound) {
		t.Fatalf("the copy was served: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	e, _ = start(copied, life.Number)
	if next, why := e.s.authority.Started(); why == "" || next == life {
		t.Fatalf("the copy kept incarnation %s", life)
	}
	if ended != 2 {
		t.Fatalf("%d awakeables of the copy ended, want 2", ended)
	}
	for id, token := range map[string]string{first: firstToken, second: secondToken} {
		if st, out := approve(e, id, token); st != http.StatusForbidden || out["error"] != "approval_token_invalid" {
			t.Errorf("an approval token worked on the copy: %d %v", st, out)
		}
	}
	if err := e.s.leases.AuthorizeAndConsume(ctx, l, "pay", "", model.MustDecimal("0")); !errors.Is(err, lease.ErrLeaseSuperseded) || applied.Load() != 1 {
		t.Errorf("a spent lease on the copy: %v, %d calls", err, applied.Load())
	}
}
