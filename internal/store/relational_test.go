package store

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func runRelational50GoroutineSuite(t *testing.T, rel RelationalStore) {
	t.Helper()
	ctx := context.Background()
	const workers = 50
	nowUTC := time.Now().UTC().Format(time.RFC3339Nano)
	futureUTC := time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano)
	prefix := fmt.Sprintf("conc-%d-", time.Now().UnixNano())

	// 1. 50 concurrent memory writes across distinct principals & IDs -> 0 lost updates.
	var wg sync.WaitGroup
	var errCount atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			principal := fmt.Sprintf("%sp-%d", prefix, idx%5)
			_, err := rel.InsertMemoryEntry(ctx, MemoryEntryRow{
				ID:              fmt.Sprintf("%smem-%d", prefix, idx),
				Principal:       principal,
				SessionID:       "s1",
				BranchID:        "main",
				Epoch:           1,
				EntryKind:       "fact",
				Provenance:      "trusted_user",
				Content:         fmt.Sprintf("fact-%d", idx),
				TaintLabelsJSON: `["trusted_user"]`,
				CreatedAt:       nowUTC,
				Partition:       "trusted:[trusted_user]",
			}, 256, 64, 16)
			if err != nil {
				t.Errorf("InsertMemoryEntry %d: %v", idx, err)
				errCount.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if errCount.Load() != 0 {
		t.Fatalf("memory concurrent write errors: %d", errCount.Load())
	}
	totalMem := 0
	for p := 0; p < 5; p++ {
		rows, err := rel.QueryMemoryEntries(ctx, fmt.Sprintf("%sp-%d", prefix, p), false)
		if err != nil {
			t.Fatal(err)
		}
		totalMem += len(rows)
	}
	if totalMem != workers {
		t.Fatalf("expected %d memory entries, got %d (lost update!)", workers, totalMem)
	}

	// 2. 50 concurrent airlock provenance upserts -> all 50 persisted cleanly.
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if err := rel.UpsertProvenanceNode(ctx, ProvenanceRow{
				ID:         fmt.Sprintf("%srun-%d", prefix, idx),
				AgentID:    fmt.Sprintf("%sagent-%d", prefix, idx%10),
				RunID:      fmt.Sprintf("%srun-%d", prefix, idx),
				RecordedAt: nowUTC,
			}); err != nil {
				t.Errorf("UpsertProvenanceNode %d: %v", idx, err)
			}
		}(i)
	}
	wg.Wait()

	// 3. 50 concurrent capability lease consumptions against max_calls=20 -> strictly 20 admitted.
	leaseID := prefix + "lease-shared"
	if err := rel.InsertLease(ctx, LeaseRow{
		LeaseID:   leaseID,
		LeaseJSON: `{"id":"` + leaseID + `"}`,
		UsedCalls: 0,
		MaxCalls:  20,
		ExpiresAt: futureUTC,
		UpdatedAt: nowUTC,
	}); err != nil {
		t.Fatal(err)
	}
	var admitted atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := rel.ConsumeLeaseCall(ctx, leaseID, nil, nowUTC); err == nil {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if admitted.Load() != 20 {
		t.Fatalf("expected strictly 20 lease calls admitted, got %d", admitted.Load())
	}

	// 4. 50 concurrent DPoP JTI replay claims for the SAME jti -> strictly 1 succeeds.
	jtiHash := prefix + "same-jti"
	var jtiWins atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := rel.ClaimDPoPJTI(ctx, jtiHash, futureUTC, nowUTC)
			if err == nil && ok {
				jtiWins.Add(1)
			}
		}()
	}
	wg.Wait()
	if jtiWins.Load() != 1 {
		t.Fatalf("expected strictly 1 DPoP JTI claim, got %d", jtiWins.Load())
	}

	// 5. 50 concurrent PgBouncer-safe leader lease contenders -> strictly 1 wins.
	leaderName := prefix + "leader"
	var leaderWins atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, ok, err := rel.AcquireLeaderLease(ctx, leaderName, fmt.Sprintf("node-%d", idx), 30*time.Second, time.Now().UTC())
			if err == nil && ok && tok.Epoch == 1 && tok.AuthorityIncarnation >= 1 {
				leaderWins.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if leaderWins.Load() != 1 {
		t.Fatalf("expected strictly 1 leader winner, got %d", leaderWins.Load())
	}
	inc, err := rel.BumpLeaderAuthorityIncarnation(ctx, leaderName, time.Now().UTC())
	if err != nil || inc < 2 {
		t.Fatalf("expected authority_incarnation >= 2, got %d err=%v", inc, err)
	}
}

func TestRelational50GoroutineConcurrencySQLite(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runRelational50GoroutineSuite(t, st)
}

func TestRelational50GoroutineConcurrencyPostgres(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN not set")
	}
	pg, err := OpenPostgres(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pg.Close() }()
	runRelational50GoroutineSuite(t, pg)
}
