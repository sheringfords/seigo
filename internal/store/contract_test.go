package store_test

import (
	"context"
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
	runID := "run_contract_" + time.Now().UTC().Format("150405.000000")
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
	renewed, err := be.RenewDispatchLease(ctx, runID, "owner-A", gen, exp, now)
	if err != nil || !renewed {
		t.Fatalf("RenewDispatchLease: renewed=%v err=%v", renewed, err)
	}
	// Wrong owner cannot renew.
	wrongRenew, err := be.RenewDispatchLease(ctx, runID, "owner-B", gen, exp, now)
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

	// 4. Transactional UpdateKV / GetKV / ListKV.
	if err := be.UpdateKV(ctx, "test_ns", "item1", func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			t.Error("expected item1 not to exist initially")
		}
		return []byte(`{"v":1}`), nil
	}); err != nil {
		t.Fatalf("UpdateKV create: %v", err)
	}
	val, found, err := be.GetKV(ctx, "test_ns", "item1")
	if err != nil || !found || string(val) != `{"v":1}` {
		t.Fatalf("GetKV: val=%q found=%v err=%v", string(val), found, err)
	}
	all, err := be.ListKV(ctx, "test_ns")
	if err != nil || len(all) == 0 {
		t.Fatalf("ListKV: len=%d err=%v", len(all), err)
	}

	// 5. Health check.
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
