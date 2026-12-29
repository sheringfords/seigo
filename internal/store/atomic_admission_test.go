package store

// Atomic evidence-before-effect: the runs row and its first signed
// "admitted" event commit in one transaction on both backends.
//
// Evidence class: implementation. The event write is made to fail with a
// real database trigger (SQLite RAISE(ABORT), PostgreSQL plpgsql RAISE),
// so the error comes from inside the same transaction as the run insert.
// The SIGKILL test sends a real OS signal to a real child process.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func atomicRun(i int, prefix string) RunRecord {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	return RunRecord{ID: fmt.Sprintf("%s-run-%d", prefix, i), ActionName: "atomic", IdempotencyKey: fmt.Sprintf("%s-k-%d", prefix, i),
		InputHash: "sha256:00", State: StatePending, CreatedAt: now, UpdatedAt: now, TenantID: "acme", PrincipalID: "alice"}
}

// assertEveryRunHasAdmittedFirst checks the invariant directly: no run
// without events, and every run's first event is a signed "admitted".
func assertEveryRunHasAdmittedFirst(t *testing.T, ctx context.Context, b Backend, id *proof.Identity) int {
	t.Helper()
	runs, err := b.ListRuns(ctx, 100000)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range runs {
		evs, err := b.ListEvents(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) == 0 {
			t.Fatalf("run %s exists without its initial signed event", r.ID)
		}
		if evs[0].EventType != proof.EventAdmitted {
			t.Fatalf("run %s first event is %q, want %q", r.ID, evs[0].EventType, proof.EventAdmitted)
		}
		if _, err := proof.VerifyBundle(proof.Bundle{SchemaVersion: proof.SchemaVersion,
			Run:   proof.RunSummary{RunID: r.ID, ActionName: r.ActionName, IdempotencyKey: r.IdempotencyKey},
			KeyID: id.KeyID, PublicKeyPEM: id.PublicPEM, RootHash: evs[len(evs)-1].EventHash, Events: evs}); err != nil {
			t.Fatalf("run %s admission event does not verify: %v", r.ID, err)
		}
	}
	return len(runs)
}

func runAtomicAdmissionSuite(t *testing.T, ctx context.Context, b Backend, id *proof.Identity, prefix string, breakEvents, healEvents func()) {
	t.Helper()
	ok := atomicRun(0, prefix)
	got, created, err := b.CreateRunWithEventIfNotExists(ctx, id, ok, AdmittedEvent(ok, "test"))
	if err != nil || !created || got.ID != ok.ID {
		t.Fatalf("admission: created=%v err=%v", created, err)
	}
	// Replay with the same key returns the existing run and appends nothing.
	again := ok
	again.ID = prefix + "-other"
	got, created, err = b.CreateRunWithEventIfNotExists(ctx, id, again, AdmittedEvent(again, "test"))
	if err != nil || created || got.ID != ok.ID {
		t.Fatalf("duplicate admission: created=%v id=%s err=%v", created, got.ID, err)
	}
	if evs, _ := b.ListEvents(ctx, ok.ID); len(evs) != 1 {
		t.Fatalf("duplicate admission changed the chain: %d events", len(evs))
	}
	if _, err := b.GetRunByID(ctx, again.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("duplicate admission created a second run: %v", err)
	}

	// The event write fails inside the transaction: the run must roll back.
	breakEvents()
	bad := atomicRun(1, prefix)
	if _, _, err := b.CreateRunWithEventIfNotExists(ctx, id, bad, AdmittedEvent(bad, "test")); err == nil {
		t.Fatal("admission succeeded although its event write failed")
	}
	if _, err := b.GetRunByIdempotencyKey(ctx, bad.IdempotencyKey); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed event write left a run without evidence: %v", err)
	}
	healEvents()
	if _, created, err := b.CreateRunWithEventIfNotExists(ctx, id, bad, AdmittedEvent(bad, "test")); err != nil || !created {
		t.Fatalf("retry after heal: created=%v err=%v", created, err)
	}
	if _, _, err := b.CreateRunWithEventIfNotExists(ctx, nil, atomicRun(2, prefix), proof.Event{}); err == nil {
		t.Fatal("nil identity accepted")
	}
	runAtomicTransitionSuite(t, ctx, b, id, prefix, breakEvents, healEvents)
}

// A state and its evidence are written together or not at all, both for a
// plain transition and for the outcome of a dispatch.
func runAtomicTransitionSuite(t *testing.T, ctx context.Context, b Backend, id *proof.Identity, prefix string, breakEvents, healEvents func()) {
	t.Helper()
	event := func(r RunRecord, typ string) proof.Event {
		return proof.Event{RunID: r.ID, ActionName: r.ActionName, IdempotencyKey: r.IdempotencyKey, EventType: typ, TimestampUTC: r.CreatedAt, Actor: "test"}
	}
	want := func(r RunRecord, state string, types ...string) {
		t.Helper()
		got, err := b.GetRunByID(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		evs, err := b.ListEvents(ctx, r.ID)
		if err != nil {
			t.Fatal(err)
		}
		var have []string
		for _, e := range evs {
			have = append(have, e.EventType)
		}
		if got.State != state || !slices.Equal(have, append([]string{proof.EventAdmitted}, types...)) {
			t.Fatalf("%s with %v, want %s with %v", got.State, have, state, types)
		}
	}
	admit := func(i int) RunRecord {
		t.Helper()
		r := atomicRun(i, prefix)
		if _, _, err := b.CreateRunWithEventIfNotExists(ctx, id, r, AdmittedEvent(r, "test")); err != nil {
			t.Fatal(err)
		}
		return r
	}

	r := admit(10)
	fail := func(evs ...proof.Event) (bool, error) {
		return b.TransitionWithEvent(ctx, id, r.ID, StatePending, StateFailed, "no", r.UpdatedAt, evs...)
	}
	breakEvents()
	if ok, err := fail(event(r, proof.EventFailed)); ok || err == nil {
		t.Fatalf("transition without its event: %v %v", ok, err)
	}
	healEvents()
	want(r, StatePending)
	another := admit(12)
	other := event(another, proof.EventFailed)
	if ok, err := fail(other); ok || err == nil {
		t.Fatalf("the event of another run: %v %v", ok, err)
	}
	if ok, err := fail(event(r, proof.EventFailed)); !ok || err != nil {
		t.Fatalf("transition: %v %v", ok, err)
	}
	// Whoever comes second changes nothing and signs nothing.
	if ok, err := fail(event(r, proof.EventFailed)); ok || err != nil {
		t.Fatalf("second transition: %v %v", ok, err)
	}
	want(r, StateFailed, proof.EventFailed)
	want(another, StatePending)

	r = admit(11)
	gen, ok, err := b.ClaimDispatchLease(ctx, r.ID, StatePending, "w", "2099-01-01T00:00:00Z", r.UpdatedAt)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	r.State = StateReported
	complete := func(gen int64) error {
		return b.CompleteWithEvents(ctx, id, "w", gen, r, event(r, proof.EventTargetReported))
	}
	breakEvents()
	if err := complete(gen); err == nil {
		t.Fatal("an outcome was stored without its event")
	}
	healEvents()
	want(r, StateDispatched)
	if err := complete(gen + 1); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("another generation: %v", err)
	}
	want(r, StateDispatched)
	if err := complete(gen); err != nil {
		t.Fatal(err)
	}
	want(r, StateReported, proof.EventTargetReported)
}

func TestAtomicAdmissionSQLite(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	runAtomicAdmissionSuite(t, ctx, st, id, "sq",
		func() {
			if _, err := st.db.ExecContext(ctx, `CREATE TRIGGER fail_events BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT, 'injected event failure'); END`); err != nil {
				t.Fatal(err)
			}
		},
		func() {
			if _, err := st.db.ExecContext(ctx, `DROP TRIGGER fail_events`); err != nil {
				t.Fatal(err)
			}
		})
	if n := assertEveryRunHasAdmittedFirst(t, ctx, st, id); n != 5 {
		t.Fatalf("want 5 runs, got %d", n)
	}
}

func TestAtomicAdmissionPostgres(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pg, err := OpenPostgres(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Close() }()
	var nonce [6]byte
	for i := range nonce {
		nonce[i] = "abcdefghijklmnopqrstuvwxyz"[rand.Intn(26)]
	}
	prefix := "pg" + string(nonce[:])
	drop := func() {
		_, _ = pg.pool.Exec(ctx, `DROP TRIGGER IF EXISTS seigo_test_fail_events ON events`)
		_, _ = pg.pool.Exec(ctx, `DROP FUNCTION IF EXISTS seigo_test_fail_events()`)
	}
	defer drop()
	runAtomicAdmissionSuite(t, ctx, pg, id, prefix,
		func() {
			if _, err := pg.pool.Exec(ctx, `CREATE OR REPLACE FUNCTION seigo_test_fail_events() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected event failure'; END $$`); err != nil {
				t.Fatal(err)
			}
			if _, err := pg.pool.Exec(ctx, `CREATE TRIGGER seigo_test_fail_events BEFORE INSERT ON events FOR EACH ROW EXECUTE FUNCTION seigo_test_fail_events()`); err != nil {
				t.Fatal(err)
			}
		}, drop)
	for i := 0; i < 2; i++ {
		r, err := pg.GetRunByIdempotencyKey(ctx, fmt.Sprintf("%s-k-%d", prefix, i))
		if err != nil {
			t.Fatal(err)
		}
		evs, err := pg.ListEvents(ctx, r.ID)
		if err != nil || len(evs) != 1 || evs[0].EventType != proof.EventAdmitted {
			t.Fatalf("run %s: events=%d err=%v", r.ID, len(evs), err)
		}
	}
}

// TestAtomicAdmissionHelperWriter is the child process for the SIGKILL test.
func TestAtomicAdmissionHelperWriter(t *testing.T) {
	dir := os.Getenv("SEIGO_ATOMIC_WRITER_DIR")
	if dir == "" {
		t.Skip("helper process only")
	}
	st, err := Open(dir)
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(2)
	}
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(2)
	}
	for i := 0; ; i++ {
		r := atomicRun(i, "kill")
		r.Inputs = map[string]string{"pad": strings.Repeat("p", 2048)}
		if _, _, err := st.CreateRunWithEventIfNotExists(context.Background(), id, r, AdmittedEvent(r, "helper")); err != nil {
			fmt.Println("ERR", err)
			os.Exit(3)
		}
		fmt.Printf("ACK %s\n", r.IdempotencyKey)
	}
}

func TestAtomicAdmission_SIGKILLLeavesNoRunWithoutEvidence(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns processes")
	}
	rng := rand.New(rand.NewSource(2024))
	for round := 0; round < 3; round++ {
		dir := t.TempDir()
		// Create the identity first so parent and child share it.
		id, _, err := proof.LoadOrCreateIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestAtomicAdmissionHelperWriter$", "-test.v=false")
		cmd.Env = append(os.Environ(), "SEIGO_ATOMIC_WRITER_DIR="+dir)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		acked := map[string]bool{}
		sc := bufio.NewScanner(out)
		target := 20 + rng.Intn(200)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "ACK ") {
				acked[strings.TrimPrefix(line, "ACK ")] = true
				if len(acked) == target {
					_ = cmd.Process.Signal(syscall.SIGKILL)
					break
				}
			} else if strings.HasPrefix(line, "ERR") {
				t.Fatal(line)
			}
		}
		for sc.Scan() {
			if line := sc.Text(); strings.HasPrefix(line, "ACK ") {
				acked[strings.TrimPrefix(line, "ACK ")] = true
			}
		}
		_ = cmd.Wait()
		if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); !ok || !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
			t.Fatalf("child was not SIGKILLed: %v", cmd.ProcessState)
		}
		st, err := Open(dir)
		if err != nil {
			t.Fatalf("reopen after SIGKILL: %v", err)
		}
		n := assertEveryRunHasAdmittedFirst(t, context.Background(), st, id)
		for k := range acked {
			if _, err := st.GetRunByIdempotencyKey(context.Background(), k); err != nil {
				t.Fatalf("acknowledged admission %s lost: %v", k, err)
			}
		}
		t.Logf("round %d: killed after %d acks; %d runs on disk, all with a signed admitted event", round, len(acked), n)
		_ = st.Close()
	}
}

// Callers that bring the same new key at the same moment all get the one run.
func TestAdmissionsAtOnce(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		b, id := open(), epochIdentity(t)
		for round := range 20 {
			start := make(chan struct{})
			ids := make([]string, 8)
			var wg sync.WaitGroup
			for i := range ids {
				wg.Go(func() {
					r := atomicRun(round, "at-once")
					r.ID = fmt.Sprintf("%s-%d", r.ID, i)
					<-start
					got, _, err := b.CreateRunWithEventIfNotExists(context.Background(), id, r, AdmittedEvent(r, "test"))
					if err != nil {
						t.Error(err)
					}
					ids[i] = got.ID
				})
			}
			close(start)
			wg.Wait()
			if slices.Sort(ids); ids[0] != ids[len(ids)-1] {
				t.Fatalf("several runs for one key: %v", ids)
			}
		}
	})
}
