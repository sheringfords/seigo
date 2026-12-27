package server

// T15 — lost commit acknowledgement at two named durable boundaries, on the
// real proxy route: the store commits, but the caller sees an error.
//
//   - admission (CreateRunIfNotExists): the run exists but the client got a
//     failure and retries the same key;
//   - completion (CompleteDispatchedRun): the target applied the effect and
//     the result is durable, but the server saw an error.
//
// Oracle: the target applies each operation at most once, and the client's
// retry is answered from the durable record (or reported as uncertain),
// never by a second send. Invariants: I1, I2.
//
// Evidence class: implementation, real SQLite store with an injected error
// after a real commit (the store wrapper below). DST covers the same
// boundaries under a model (dst.FaultyBackend SIGKILL "after").

import (
	"context"
	"errors"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

type lostAckStore struct {
	*store.Store
	dropCreate, dropComplete atomic.Int32
}

var errAckLost = errors.New("t15: commit acknowledgement lost")

func (l *lostAckStore) CreateRunIfNotExists(ctx context.Context, r store.RunRecord) (store.RunRecord, bool, error) {
	got, created, err := l.Store.CreateRunIfNotExists(ctx, r)
	if err == nil && l.dropCreate.Add(-1) >= 0 {
		return store.RunRecord{}, false, errAckLost
	}
	return got, created, err
}

// Admission is now one atomic call; its acknowledgement can be lost the same way.
func (l *lostAckStore) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) (store.RunRecord, bool, error) {
	got, created, err := l.Store.CreateRunWithEventIfNotExists(ctx, id, r, ev)
	if err == nil && l.dropCreate.Add(-1) >= 0 {
		return store.RunRecord{}, false, errAckLost
	}
	return got, created, err
}

func (l *lostAckStore) CompleteWithEvents(ctx context.Context, id *proof.Identity, owner string, gen int64, r store.RunRecord, evs ...proof.Event) error {
	err := l.Store.CompleteWithEvents(ctx, id, owner, gen, r, evs...)
	if err == nil && l.dropComplete.Add(-1) >= 0 {
		return errAckLost
	}
	return err
}

func TestT15_LostCommitAckNeverCausesASecondSend(t *testing.T) {
	var applied atomic.Int32
	tgt := newT15Target()
	defer tgt.srv.Close()
	counting := httptest.NewServer(tgt.srv.Config.Handler)
	defer counting.Close()

	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = raw.Close() }()
	ls := &lostAckStore{Store: raw}
	ls.dropCreate.Store(0)
	ls.dropComplete.Store(0)
	s := New(Options{Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: counting.URL, Timeout: "2s"}}},
		Store: ls, Identity: id, StateDir: dir, WorkDir: dir,
		Auth: AuthConfig{AgentTokens: map[string]string{"agent-test-token": "worker"}, OperatorTokens: map[string]string{"operator-test-token": "supervisor"}}})
	ts := httptest.NewServer(s)
	defer ts.Close()

	send := func(key, body string) int {
		status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/pay/charge/acct-L", "agent-test-token", rawJSON(body), map[string]string{"X-Seigo-Key": key})
		return status
	}
	count := func() int {
		n := len(tgt.take())
		applied.Add(int32(n))
		return int(applied.Load())
	}

	// Boundary 1: admission ack lost.
	ls.dropCreate.Store(1)
	if st := send("lost-admit", `{"amount":1}`); st < 500 {
		t.Fatalf("lost admission ack must surface as a server error, got %d", st)
	}
	if count() != 0 {
		t.Fatal("effect sent although admission reported failure")
	}
	st := send("lost-admit", `{"amount":1}`)
	t.Logf("retry after lost admission ack -> %d, target applied=%d", st, count())
	if applied.Load() > 1 {
		t.Fatal("lost admission ack produced a second send")
	}
	for i := 0; i < 2; i++ {
		send("lost-admit", `{"amount":1}`)
	}
	if count() > 1 {
		t.Fatalf("retries after lost admission ack sent %d effects", applied.Load())
	}

	// Boundary 2: completion ack lost after the target applied the effect.
	applied.Store(0)
	ls.dropComplete.Store(1)
	first := send("lost-complete", `{"amount":2}`)
	if count() != 1 {
		t.Fatalf("expected exactly one effect for the first send, got %d", applied.Load())
	}
	retries := []int{}
	for i := 0; i < 3; i++ {
		retries = append(retries, send("lost-complete", `{"amount":2}`))
	}
	if count() != 1 {
		t.Fatalf("lost completion ack caused a second send: applied=%d", applied.Load())
	}
	runs, err := raw.ListRuns(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	var run *store.RunRecord
	for i := range runs {
		if runs[i].Inputs["_http_body"] == `{"amount":2}` {
			run = &runs[i]
		}
	}
	if run == nil {
		t.Fatal("run for lost-complete not found")
	}
	t.Logf("first send -> %d; retries -> %v; durable state %s", first, retries, run.State)
	if run.State != store.StateReported && run.State != store.StateVerified && run.State != store.StateUncertain {
		t.Fatalf("durable state after lost completion ack: %s", run.State)
	}
}
