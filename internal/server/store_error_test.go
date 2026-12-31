package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

var errDisk = errors.New("disk I/O error")

// faulty is a store in which one kind of write or read fails while broken names it.
type faulty struct {
	*store.Store
	broken atomic.Value // string
}

func newFaulty(t *testing.T) *faulty {
	t.Helper()
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := &faulty{Store: st}
	f.breaks("")
	return f
}

func (f *faulty) breaks(what string) { f.broken.Store(what) }

func (f *faulty) check(what string) error {
	if f.broken.Load() == what {
		return errDisk
	}
	return nil
}

func (f *faulty) UpdateKV(ctx context.Context, namespace, key string, fn func([]byte, bool) ([]byte, error)) error {
	if err := f.check("write " + namespace); err != nil {
		return err
	}
	return f.Store.UpdateKV(ctx, namespace, key, fn)
}

func (f *faulty) InsertLease(ctx context.Context, row store.LeaseRow) error {
	if err := f.check("insert lease"); err != nil {
		return err
	}
	return f.Store.InsertLease(ctx, row)
}

func (f *faulty) RevokeLease(ctx context.Context, id, now string) (uint64, error) {
	if err := f.check("revoke lease"); err != nil {
		return 0, err
	}
	return f.Store.RevokeLease(ctx, id, now)
}

func (f *faulty) UpsertQuarantines(ctx context.Context, rows []store.QuarantineRow) error {
	if err := f.check("quarantine"); err != nil {
		return err
	}
	return f.Store.UpsertQuarantines(ctx, rows)
}

func (f *faulty) ListActiveQuarantines(ctx context.Context) ([]store.QuarantineRow, error) {
	if err := f.check("list quarantines"); err != nil {
		return nil, err
	}
	return f.Store.ListActiveQuarantines(ctx)
}

func (f *faulty) UpsertProvenanceNode(ctx context.Context, row store.ProvenanceRow) error {
	if err := f.check("provenance"); err != nil {
		return err
	}
	return f.Store.UpsertProvenanceNode(ctx, row)
}

func (f *faulty) CountOpenUncertain(ctx context.Context, scope string) (int, error) {
	if err := f.check("count uncertain"); err != nil {
		return 0, err
	}
	return f.Store.CountOpenUncertain(ctx, scope)
}

func (f *faulty) OldestUncertain(ctx context.Context) (time.Time, error) {
	if err := f.check("oldest uncertain"); err != nil {
		return time.Time{}, err
	}
	return f.Store.OldestUncertain(ctx)
}

func putKV(t *testing.T, be store.Backend, namespace, key string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := be.UpdateKV(t.Context(), namespace, key, func([]byte, bool) ([]byte, error) { return raw, nil }); err != nil {
		t.Fatal(err)
	}
}

// TestNoSilentStateDivergenceOnStoreError: when the store does not take a write, or
// does not answer, nobody goes on as if it had. Either the operation fails and can be
// done again, or, where the caller's answer is right without the write, the log says
// what is missing.
func TestNoSilentStateDivergenceOnStoreError(t *testing.T) {
	t.Run("a revocation is not lost in the move to the tables", func(t *testing.T) {
		for _, broken := range []string{"insert lease", "revoke lease", "write capability_leases"} {
			f := newFaulty(t)
			id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			// What version 0.7 kept: the lease is revoked.
			l := lease.Lease{ID: "lease_old", MaxCalls: 9, AllowedActions: []string{"pay"}, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}
			putKV(t, f, "capability_leases", "registry", map[string]any{"records": map[string]any{l.ID: map[string]any{"lease": l, "used": 3, "revoked": true}}})
			if broken == "revoke lease" { // an earlier move stopped before the revocation
				if err := f.InsertLease(t.Context(), store.LeaseRow{LeaseID: l.ID, LeaseJSON: "{}", UsedCalls: 3, MaxCalls: 9, ExpiresAt: l.ExpiresAt}); err != nil {
					t.Fatal(err)
				}
			}
			f.breaks(broken)
			m := lease.NewManagerWithBackend(id, f)
			if err := m.Revoke(t.Context(), "lease_other"); !errors.Is(err, errDisk) {
				t.Errorf("%s fails: %v", broken, err)
			}
			f.breaks("")
			_ = m.Revoke(t.Context(), "lease_other") // there is none; the move is complete now
			row, ok, err := f.GetLease(t.Context(), l.ID)
			if err != nil || !ok || !row.Revoked || row.UsedCalls != 3 {
				t.Errorf("%s failed once: the lease is %+v %v %v", broken, row, ok, err)
			}
			if raw, _, err := f.GetKV(t.Context(), "capability_leases", "registry"); err != nil || len(raw) != 0 {
				t.Errorf("%s failed once: the old state is still there: %s %v", broken, raw, err)
			}
		}
	})

	t.Run("a released quarantine does not come back", func(t *testing.T) {
		f := newFaulty(t)
		putKV(t, f, "airlock", "state", map[string]any{"quarantined_agents": map[string]string{"mallory": "test"}})
		f.breaks("write airlock")
		a := airlock.NewWithBackend(f)
		if err := a.Check(t.Context(), airlock.Subject{AgentID: "alice"}); !errors.Is(err, errDisk) && !strings.Contains(err.Error(), errDisk.Error()) {
			t.Errorf("the move did not finish, and Check says %v", err)
		}
		f.breaks("")
		if err := a.Check(t.Context(), airlock.Subject{AgentID: "alice"}); err != nil {
			t.Error(err)
		}
		if err := a.Check(t.Context(), airlock.Subject{AgentID: "mallory"}); !errors.Is(err, airlock.ErrQuarantined) {
			t.Errorf("mallory: %v", err)
		}
	})

	t.Run("a descendant that is not fenced is reported", func(t *testing.T) {
		f := newFaulty(t)
		a := airlock.NewWithBackend(f)
		if err := f.Store.UpsertQuarantines(t.Context(), []store.QuarantineRow{{TargetID: "run:parent", Kind: "run", Reason: "test", Active: true}}); err != nil {
			t.Fatal(err)
		}
		f.breaks("quarantine")
		if err := a.Check(t.Context(), airlock.Subject{ParentRunID: "parent", RunID: "child"}); !errors.Is(err, airlock.ErrQuarantined) || !errors.Is(err, errDisk) {
			t.Errorf("%v", err)
		}
	})

	t.Run("memory keeps its fences in the move", func(t *testing.T) {
		f := newFaulty(t)
		id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		putKV(t, f, memory.Namespace, "state", map[string]any{"entries": []any{}})
		f.breaks("write " + memory.Namespace)
		m := memory.New(f, id, memory.Options{})
		if err := m.RollbackTx(t.Context(), "default", "tx_1"); !errors.Is(err, errDisk) {
			t.Errorf("%v", err)
		}
		f.breaks("")
		if err := m.RollbackTx(t.Context(), "default", "tx_1"); err != nil {
			t.Error(err)
		}
		if raw, _, err := f.GetKV(t.Context(), memory.Namespace, "state"); err != nil || len(raw) != 0 {
			t.Errorf("the old state is still there, and a restart would bring back what was forgotten: %s %v", raw, err)
		}
	})

	t.Run("sagas that cannot be read", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "sagas.json"), []byte(`{"tx_1": {`), 0o600); err != nil {
			t.Fatal(err)
		}
		if c, err := tx.NewCoordinator(nil, dir); err == nil {
			t.Errorf("a coordinator without the sagas of its file: %+v", c)
		}
	})

	var sent atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { sent.Add(1); w.WriteHeader(http.StatusOK) }))
	defer up.Close()
	f := newFaulty(t)
	var log bytes.Buffer
	s := v07Server(t, Options{Store: f, Warnings: &log, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"pay": {BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	pay := func(key string) (int, []byte) {
		t.Helper()
		status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/pay/v1/pay", "agent-test-token", map[string]any{"n": 1},
			map[string]string{"Idempotency-Key": key, "X-Seigo-Resource-Key": "account:" + key})
		return status, body
	}

	t.Run("nothing is sent whose origin is not on record", func(t *testing.T) {
		f.breaks("provenance")
		status, body := pay("origin")
		var said struct {
			Outcome   string
			Retryable bool
		}
		if err := json.Unmarshal(body, &said); err != nil || status != 500 || said.Outcome != "retry" || !said.Retryable || sent.Load() != 0 {
			t.Fatalf("%d %s, %d sent, %v", status, body, sent.Load(), err)
		}
		f.breaks("")
		if status, body := pay("origin"); status != 200 || sent.Load() != 1 {
			t.Errorf("the same key again: %d %s, %d sent", status, body, sent.Load())
		}
	})

	t.Run("a lock that cannot be given back", func(t *testing.T) {
		log.Reset()
		// The lock is taken, and then the store fails: the target breaks it.
		breaking := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			f.breaks("write resource_locks")
			w.WriteHeader(http.StatusBadRequest)
		}))
		defer breaking.Close()
		target := s.cfg.Targets["pay"]
		target.BaseURL, target.AtomicErrors = breaking.URL, true
		s.cfg.Targets["pay"] = target
		status, body := pay("lock")
		f.breaks("")
		if status != 400 || !strings.Contains(log.String(), errDisk.Error()) || !strings.Contains(log.String(), "could not be settled") {
			t.Errorf("%d %s; log: %s", status, body, log.String())
		}
	})

	for path, broken := range map[string]string{
		"/v1/health?deep=1": "count uncertain",
		"/v1/runs":          "count uncertain",
		"/v1/quarantine":    "list quarantines",
	} {
		t.Run("what is not known is not zero: "+path, func(t *testing.T) {
			f.breaks(broken)
			defer f.breaks("")
			status, h, body := v07Request(t, ts.Client(), ts.URL, "GET", path, "operator-test-token", nil, nil)
			if status < 500 {
				t.Errorf("%d %s", status, body)
			}
			var said map[string]any
			if err := json.Unmarshal(body, &said); err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(path, "/v1/health") { // a report, whose status is a word
				if h.Get("Content-Type") != "application/json" || said["status"] != "unhealthy" {
					t.Errorf("%v %s", h, body)
				}
			} else if h.Get("Content-Type") != protocol.ContentTypeProblem || said["outcome"] != "retry" || said["retryable"] != true {
				t.Errorf("%v %s", h, body)
			}
		})
	}
}

// slowFork is a store whose write of an epoch is stored, but not answered in time.
type slowFork struct {
	*store.Store
	slow bool
}

func (f *slowFork) UpdateKV(ctx context.Context, namespace, key string, fn func([]byte, bool) ([]byte, error)) error {
	err := f.Store.UpdateKV(ctx, namespace, key, fn)
	if err == nil && f.slow && namespace == "checkpoint_epochs" {
		return context.DeadlineExceeded
	}
	return err
}

// If nobody knows whether the fork of a rollback is stored, the memory of the epochs
// that were given up is still rolled back later.
func TestRollbackThatIsNotAnsweredIsRecovered(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	be := &slowFork{Store: st}
	s := v07Server(t, Options{Store: be})
	ts := httptest.NewServer(s)
	defer ts.Close()
	post := func(path string, body any, want int) {
		t.Helper()
		if code, _, raw := v07Request(t, ts.Client(), ts.URL, "POST", path, "operator-test-token", body, nil); code != want {
			t.Fatalf("%s: %d %s", path, code, raw)
		}
	}
	post("/v1/epochs/start", map[string]any{"session_id": "s"}, 201)
	post("/v1/epochs/advance", map[string]any{"session_id": "s"}, 200)
	be.slow = true
	post("/v1/epochs/rollback", map[string]any{"session_id": "s", "to_epoch": 1}, 500)
	be.slow = false
	if left, err := st.ListKV(t.Context(), "server_memory_rollbacks"); err != nil || len(left) != 1 {
		t.Fatalf("%v, %v: the rollback of the memory is forgotten", left, err)
	}
	if err := s.recoverMemoryRollbacks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left, err := st.ListKV(t.Context(), "server_memory_rollbacks"); err != nil || len(left) != 0 {
		t.Fatalf("%v, %v: the rollback of the memory is not finished", left, err)
	}
}
