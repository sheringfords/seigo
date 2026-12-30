package store_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func runBackendContractSuite(t *testing.T, be store.Backend, id *proof.Identity) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")

	// 1. Atomic CreateRunIfNotExists under concurrency -> exactly 1 creator.
	const workers = 8
	var createdCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	runID := "run_contract_" + newContractNonce(t)
	key := "contract-key-" + runID
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			_, created, err := be.CreateRunIfNotExists(ctx, store.RunRecord{
				ID: runID, ActionName: "contract.op", IdempotencyKey: key,
				Inputs: map[string]string{"k": "v"}, InputHash: "h1",
				State: "PENDING", CreatedAt: now, UpdatedAt: now,
			})
			if err != nil {
				t.Errorf("worker %d CreateRunIfNotExists: %v", idx, err)
				return
			}
			if created {
				createdCount.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if createdCount.Load() != 1 {
		t.Fatalf("expected exactly 1 creator, got %d", createdCount.Load())
	}

	// 2. Durable dispatch lease claim + generation increment + renewal.
	exp := time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339Nano)
	gen, claimed, err := be.ClaimDispatchLease(ctx, runID, "PENDING", "owner-A", exp, now)
	if err != nil || !claimed || gen != 1 {
		t.Fatalf("ClaimDispatchLease: gen=%d claimed=%v err=%v", gen, claimed, err)
	}
	left, renewed, err := be.RenewDispatchLease(ctx, store.Renew{RunID: runID, Owner: "owner-A", Generation: gen, For: 40 * time.Second, Now: time.Now()})
	if err != nil || !renewed || left != 40*time.Second {
		t.Fatalf("RenewDispatchLease: left=%s renewed=%v err=%v", left, renewed, err)
	}
	// Wrong owner cannot renew.
	_, wrongRenew, err := be.RenewDispatchLease(ctx, store.Renew{RunID: runID, Owner: "owner-B", Generation: gen, For: 40 * time.Second, Now: time.Now()})
	if err != nil || wrongRenew {
		t.Fatalf("wrong owner renewed lease: %v %v", wrongRenew, err)
	}

	// 3. Signed hash-chained event append + ListEvents + ListEventsSince.
	ev1, err := be.AppendEvent(ctx, id, proof.Event{
		RunID: runID, ActionName: "contract.op", IdempotencyKey: key,
		EventType: proof.EventAuthorized, TimestampUTC: now, Actor: "test", Summary: "auth",
	})
	if err != nil || ev1.Seq != 1 {
		t.Fatalf("AppendEvent 1: ev=%+v err=%v", ev1, err)
	}
	ev2, err := be.AppendEvent(ctx, id, proof.Event{
		RunID: runID, ActionName: "contract.op", IdempotencyKey: key,
		EventType: proof.EventDispatched, TimestampUTC: now, Actor: "test", Summary: "disp",
	})
	if err != nil || ev2.Seq != 2 || ev2.PreviousEventHash != ev1.EventHash {
		t.Fatalf("AppendEvent 2 chain broken: ev2=%+v ev1=%+v err=%v", ev2, ev1, err)
	}

	// 4. Transactional UpdateKV / GetKV / ListKV. The key is unique per run so
	// the suite is idempotent against a reused PostgreSQL database.
	itemKey := "item1_" + newContractNonce(t)
	if err := be.UpdateKV(ctx, "test_ns", itemKey, func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			t.Errorf("expected %s not to exist initially", itemKey)
		}
		return []byte(`{"v":1}`), nil
	}); err != nil {
		t.Fatalf("UpdateKV create: %v", err)
	}
	val, found, err := be.GetKV(ctx, "test_ns", itemKey)
	if err != nil || !found || string(val) != `{"v":1}` {
		t.Fatalf("GetKV: val=%q found=%v err=%v", string(val), found, err)
	}
	all, err := be.ListKV(ctx, "test_ns")
	if err != nil || len(all) == 0 {
		t.Fatalf("ListKV: len=%d err=%v", len(all), err)
	}

	// 5. CompleteDispatchedRun (stale owner/gen -> ErrLeaseLost) + ClaimAbsentRetryLease.
	leaseRunID := "run_lease_contract_" + newContractNonce(t)
	if err := be.CreateRun(ctx, store.RunRecord{
		ID: leaseRunID, ActionName: "contract.lease", IdempotencyKey: "k_" + leaseRunID,
		State: "PENDING", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("CreateRun lease: %v", err)
	}
	gen1, claimed1, err := be.ClaimDispatchLease(ctx, leaseRunID, "PENDING", "owner-1", time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano), now)
	if err != nil || !claimed1 || gen1 != 1 {
		t.Fatalf("ClaimDispatchLease: gen=%d claimed=%v err=%v", gen1, claimed1, err)
	}
	// Wrong owner or stale generation MUST fail with ErrLeaseLost.
	badRec := store.RunRecord{ID: leaseRunID, State: "REPORTED_SUCCESS", UpdatedAt: now}
	if err := be.CompleteDispatchedRun(ctx, "wrong-owner", gen1, badRec); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("CompleteDispatchedRun wrong owner: got %v, want ErrLeaseLost", err)
	}
	// Mark UNCERTAIN via valid owner-1, then ClaimAbsentRetryLease bumps gen -> 2.
	uncRec := store.RunRecord{ID: leaseRunID, State: "UNCERTAIN", ErrorSummary: "timeout", UpdatedAt: now}
	if err := be.CompleteDispatchedRun(ctx, "owner-1", gen1, uncRec); err != nil {
		t.Fatalf("CompleteDispatchedRun to UNCERTAIN: %v", err)
	}
	retry, retryClaimed, err := be.ClaimAbsentRetryLease(ctx, id, store.ClaimRequest{RunID: leaseRunID, Owner: "owner-2", Lasts: time.Minute, Clock: time.Now(), UpdatedAt: now}, 1, proof.Event{
		RunID: leaseRunID, ActionName: "contract.lease", IdempotencyKey: "k_" + leaseRunID,
		EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: now, Actor: "seigo-auto:test", Summary: "absent",
	})
	gen2 := retry.Generation
	if err != nil || !retryClaimed || gen2 != 2 {
		t.Fatalf("ClaimAbsentRetryLease: gen=%d claimed=%v err=%v", gen2, retryClaimed, err)
	}
	// Stale owner-1 gen1 cannot complete gen2 run!
	if err := be.CompleteDispatchedRun(ctx, "owner-1", gen1, badRec); !errors.Is(err, store.ErrLeaseLost) {
		t.Fatalf("stale gen1 after retry: got %v, want ErrLeaseLost", err)
	}
	// Valid owner-2 gen2 completes cleanly!
	if err := be.CompleteDispatchedRun(ctx, "owner-2", gen2, badRec); err != nil {
		t.Fatalf("valid gen2 complete: %v", err)
	}

	// A probe of generation 1 says nothing about generation 2: a verdict on the
	// older one must not settle the run.
	staleID := "run_stale_probe_" + newContractNonce(t)
	stale := store.RunRecord{ID: staleID, ActionName: "contract.stale", IdempotencyKey: "k_" + staleID, State: "PENDING", CreatedAt: now, UpdatedAt: now}
	if err := be.CreateRun(ctx, stale); err != nil {
		t.Fatal(err)
	}
	leaseEnd := time.Now().UTC().Add(time.Minute).Format(time.RFC3339Nano)
	event := func(kind string) proof.Event {
		return proof.Event{RunID: staleID, ActionName: "contract.stale", IdempotencyKey: "k_" + staleID, EventType: kind, TimestampUTC: now, Actor: "test"}
	}
	if _, ok, err := be.ClaimDispatchLease(ctx, staleID, "PENDING", "o", leaseEnd, now); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	uncertain := store.RunRecord{ID: staleID, State: "UNCERTAIN", UpdatedAt: now}
	if err := be.CompleteDispatchedRun(ctx, "o", 1, uncertain); err != nil {
		t.Fatal(err)
	}
	probed, err := be.GetRunByID(ctx, staleID)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := be.ClaimAbsentRetryLease(ctx, id, store.ClaimRequest{RunID: staleID, Owner: "o", Lasts: time.Minute, Clock: time.Now(), UpdatedAt: now}, 1, event(proof.EventProbeConfirmedAbsent)); err != nil || !ok {
		t.Fatalf("retry: %v %v", ok, err)
	}
	if err := be.CompleteDispatchedRun(ctx, "o", 2, uncertain); err != nil {
		t.Fatal(err)
	}
	settle := func(run store.RunRecord) bool {
		t.Helper()
		run.State, run.ReconciliationDisposition, run.ReconciliationReason, run.ReconciliationActor, run.ReconciledAt = "RECONCILED", "failed", "absent", "seigo-auto:test", now
		ok, err := be.AutoReconcile(ctx, id, run, event(proof.EventProbeConfirmedAbsent), event(proof.EventReconciled))
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if settle(*probed) {
		t.Fatal("a probe of the first request settled the second one")
	}
	if probed, err = be.GetRunByID(ctx, staleID); err != nil || probed.State != "UNCERTAIN" || !settle(*probed) {
		t.Fatalf("a probe of the last request does not settle it: %+v %v", probed, err)
	}

	// 6. Concurrent UpdateKV serialization (10 goroutines incrementing a counter -> exact 10).
	const incWorkers = 10
	kvKey := "counter_" + newContractNonce(t)
	var kvWG sync.WaitGroup
	kvStart := make(chan struct{})
	for i := 0; i < incWorkers; i++ {
		kvWG.Add(1)
		go func() {
			defer kvWG.Done()
			<-kvStart
			if err := be.UpdateKV(ctx, "test_ns", kvKey, func(cur []byte, exists bool) ([]byte, error) {
				var c struct {
					N int `json:"n"`
				}
				if exists && len(cur) > 0 {
					if err := json.Unmarshal(cur, &c); err != nil {
						return nil, err
					}
				}
				c.N++
				return json.Marshal(c)
			}); err != nil {
				t.Errorf("concurrent UpdateKV: %v", err)
			}
		}()
	}
	close(kvStart)
	kvWG.Wait()
	rawCounter, found, err := be.GetKV(ctx, "test_ns", kvKey)
	if err != nil || !found {
		t.Fatalf("GetKV counter: found=%v err=%v", found, err)
	}
	var finalC struct {
		N int `json:"n"`
	}
	_ = json.Unmarshal(rawCounter, &finalC)
	if finalC.N != incWorkers {
		t.Fatalf("concurrent UpdateKV lost updates: got %d, want %d", finalC.N, incWorkers)
	}

	// 7. Runs in one state, newest first, of one tenant or of all.
	state := "STATE_" + newContractNonce(t)
	for i, tenant := range []string{"acme", "", "acme", "acme"} {
		at := time.Unix(int64(1000+i), 0).UTC().Format("2006-01-02T15:04:05.000000Z")
		if _, _, err := be.CreateRunIfNotExists(ctx, store.RunRecord{ID: state + string(rune('a'+i)), TenantID: tenant, ActionName: "contract.state",
			IdempotencyKey: state + string(rune('a'+i)), InputHash: "h", State: state, CreatedAt: at, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		tenant string
		limit  int
		want   string
	}{{"", 10, "dcba"}, {"acme", 10, "dca"}, {"acme", 2, "dc"}, {"other", 10, ""}} {
		runs, err := be.ListRunsInState(ctx, c.tenant, state, c.limit)
		got := ""
		for _, r := range runs {
			got += r.ID[len(r.ID)-1:]
		}
		if err != nil || got != c.want {
			t.Fatalf("ListRunsInState(%q, %d) = %q, %v; want %q", c.tenant, c.limit, got, err, c.want)
		}
	}

	// 8. Health check.
	health, err := be.CheckHealth(ctx)
	if err != nil || health.QuickCheck != "ok" {
		t.Fatalf("CheckHealth: %+v err=%v", health, err)
	}
}

func TestBackendContractSQLite(t *testing.T) {
	dir := t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runBackendContractSuite(t, st, id)
}

func TestBackendContractPostgres(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pg, err := store.OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	defer func() { _ = pg.Close() }()
	runBackendContractSuite(t, pg, id)
}

// newContractNonce returns a random identifier so repeated runs of the suite
// never collide on a reused database (the old time-of-day IDs could repeat
// across days and the KV key was fixed).
func newContractNonce(t *testing.T) string {
	t.Helper()
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}
