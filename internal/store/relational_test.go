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

	// 3b. Refunds beside charges: every charge that is not refunded stays, on
	// the lease and on its ancestor, and nothing is refunded twice.
	parent, child := prefix+"lease-parent", prefix+"lease-child"
	for _, row := range []LeaseRow{{LeaseID: parent, MaxCalls: 20}, {LeaseID: child, ParentID: parent, MaxCalls: 1000}} {
		row.LeaseJSON, row.ExpiresAt, row.UpdatedAt = "{}", futureUTC, nowUTC
		if err := rel.InsertLease(ctx, row); err != nil {
			t.Fatal(err)
		}
	}
	settle := func(hold LeaseHold, spent bool) {
		t.Helper()
		if err := rel.SettleLeaseCall(ctx, hold, spent, nowUTC); err != nil {
			t.Error(err)
		}
	}
	usedCalls := func(id string) int {
		row, ok, err := rel.GetLease(ctx, id)
		if err != nil || !ok {
			t.Fatal(ok, err)
		}
		return row.UsedCalls
	}
	var kept atomic.Int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			hold := LeaseHold{fmt.Sprintf("%srun-%d", prefix, i), "h"}
			if rel.ReserveLeaseCall(ctx, hold, LeaseCharge{LeaseID: child, AncestorIDs: []string{parent}}, nowUTC) != nil {
				return
			}
			spent := i%5 == 0
			if spent {
				kept.Add(1)
			}
			settle(hold, spent)
			settle(hold, false) // a second time changes nothing
		}(i)
	}
	wg.Wait()
	if a, c := usedCalls(parent), usedCalls(child); a != int(kept.Load()) || c != int(kept.Load()) || a > 20 {
		t.Fatalf("%d calls kept: ancestor %d, lease %d", kept.Load(), a, c)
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
	life, err := rel.BeginLife(ctx, leaderName, time.Now().UTC())
	inc := life.Number
	if err != nil || inc < 2 || len(life.Nonce) != 16 {
		t.Fatalf("expected authority_incarnation >= 2 and a nonce, got %s err=%v", life, err)
	}
	// It never goes back or stands still, and is not below the clock.
	for _, at := range []time.Time{time.Now().Add(time.Hour), time.Now(), time.Unix(0, 0)} {
		next, err := rel.BeginLife(ctx, leaderName, at)
		if err != nil || next.Number <= inc || next.Number < uint64(at.UnixMilli()) || next.Nonce == life.Nonce {
			t.Fatalf("incarnation %s after %s at %v: %v", next, life, at, err)
		}
		life, inc = next, next.Number
	}
	if row, ok, err := rel.GetLeaderLease(ctx, leaderName); err != nil || !ok || row.AuthorityIncarnation != inc {
		t.Fatalf("stored incarnation %+v %v %v, want %d", row, ok, err, inc)
	}

	// 6. Stage 2 migration v6 tables: workload_enrollments, enrollment_challenges, revoked_principals.
	if s2, ok := rel.(Stage2Store); ok {
		chID := prefix + "ch-1"
		wid := prefix + "workload-1"
		if err := s2.CreateEnrollmentChallenge(ctx, EnrollmentChallengeRow{
			ChallengeID: chID, WorkloadID: wid, Nonce: "nonce-1", ExpiresAt: futureUTC, CreatedAt: nowUTC,
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := s2.ConsumeEnrollmentChallenge(ctx, chID, wid, nowUTC); err != nil {
			t.Fatalf("consume challenge: %v", err)
		}
		if _, err := s2.ConsumeEnrollmentChallenge(ctx, chID, wid, nowUTC); err == nil {
			t.Fatal("challenge replay must fail")
		}
		en1, err := s2.UpsertWorkloadEnrollment(ctx, WorkloadEnrollmentRow{
			WorkloadID: wid, Profile: "attested_incarnation", BootID: "b1", JKT: "jkt-1", AuthorityIncarnation: 1, UpdatedAt: nowUTC,
		}, 0)
		if err != nil || en1.Incarnation != 1 {
			t.Fatalf("enroll inc 1: %+v err=%v", en1, err)
		}
		en2, err := s2.UpsertWorkloadEnrollment(ctx, WorkloadEnrollmentRow{
			WorkloadID: wid, Profile: "attested_incarnation", BootID: "b2", JKT: "jkt-2", AuthorityIncarnation: 1, UpdatedAt: nowUTC,
		}, 1)
		if err != nil || en2.Incarnation != 2 {
			t.Fatalf("enroll inc 2: %+v err=%v", en2, err)
		}
		if err := s2.RevokePrincipal(ctx, wid, "compromised", nowUTC); err != nil {
			t.Fatal(err)
		}
		if reason, rev, err := s2.IsPrincipalRevoked(ctx, wid); err != nil || !rev || reason != "compromised" {
			t.Fatalf("expected revoked principal, got rev=%v reason=%q err=%v", rev, reason, err)
		}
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
