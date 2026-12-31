package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// Two instants whose RFC 3339 texts sort the wrong way round: "05Z" is after
// "05.3Z" as text.
const (
	whole = "2030-01-02T03:04:05Z"
	later = "2030-01-02T03:04:05.3Z"
)

func TestFixedTimeSortsLikeTime(t *testing.T) {
	if whole < later {
		t.Fatal("the instants do not show the defect")
	}
	base := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	var last string
	for _, ns := range []int{0, 1, 999, 1000, 300_000_000, 300_000_001, 999_999_999} {
		for _, loc := range []*time.Location{time.UTC, time.FixedZone("", 7*3600)} {
			got, err := fixedTime(base.Add(time.Duration(ns)).In(loc).Format(time.RFC3339Nano))
			if err != nil || len(got) != len("2030-01-02T03:04:05.000000000Z") || got < last {
				t.Fatalf("%d: %q after %q, %v", ns, got, last, err)
			}
			last = got
		}
	}
	for _, bad := range []string{"", "tomorrow", "2030-01-02"} {
		if got, err := fixedTime(bad); err == nil {
			t.Errorf("%q became %q", bad, got)
		}
	}
}

func eachRelational(t *testing.T, run func(*testing.T, migrationDB, RelationalStore)) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) { run(t, db, db.b.(RelationalStore)) })
}

// TestExpiryIsExactWithinOneSecond: each table that expires in SQL keeps a row
// for the whole of its life and not longer, also inside one second.
func TestExpiryIsExactWithinOneSecond(t *testing.T) {
	eachRelational(t, func(t *testing.T, _ migrationDB, st RelationalStore) {
		ctx := t.Context()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		// A replayed DPoP proof is refused while the first is alive.
		ok, err := st.ClaimDPoPJTI(ctx, "alive", later, whole)
		must(err)
		if !ok {
			t.Fatal("a first claim was refused")
		}
		if ok, err = st.ClaimDPoPJTI(ctx, "alive", later, whole); err != nil || ok {
			t.Fatalf("a replay was accepted: %v %v", ok, err)
		}
		if n, err := st.PruneDPoPJTI(ctx, whole); err != nil || n != 0 {
			t.Fatalf("pruned %d live proofs, %v", n, err)
		}
		// And an expired one goes.
		_, err = st.ClaimDPoPJTI(ctx, "dead", whole, "2030-01-02T03:04:04Z")
		must(err)
		if n, err := st.PruneDPoPJTI(ctx, "2030-01-02T03:04:05.1Z"); err != nil || n != 1 {
			t.Fatalf("pruned %d dead proofs, want 1, %v", n, err)
		}
		must(st.InsertLease(ctx, LeaseRow{LeaseID: "alive", LeaseJSON: "{}", MaxCalls: 1, ExpiresAt: later, UpdatedAt: whole}))
		if n, err := st.PruneExpiredLeases(ctx, whole); err != nil || n != 0 {
			t.Fatalf("pruned %d live leases, %v", n, err)
		}
		if n, err := st.PruneExpiredLeases(ctx, later); err != nil || n != 1 {
			t.Fatalf("pruned %d dead leases, want 1, %v", n, err)
		}
		_, err = st.InsertMemoryEntry(ctx, MemoryEntryRow{ID: "m", Principal: "p", Partition: "q", ExpiresAt: later}, 10, 10, 10)
		must(err)
		_, err = st.InsertMemoryEntry(ctx, MemoryEntryRow{ID: "forever", Principal: "p", Partition: "q"}, 10, 10, 10)
		must(err)
		if n, err := st.PruneExpiredMemory(ctx, whole); err != nil || n != 0 {
			t.Fatalf("pruned %d live entries, %v", n, err)
		}
		if n, err := st.PruneExpiredMemory(ctx, later); err != nil || n != 1 {
			t.Fatalf("pruned %d dead entries, want 1, %v", n, err)
		}
		must(st.EnqueueWebhookOutbox(ctx, outboxRow("w", later, "2030-01-02T03:04:05.6Z")))
		if rows, err := st.ClaimDueWebhookOutbox(ctx, whole, "a", time.Minute, 9); err != nil || len(rows) != 0 {
			t.Fatalf("a row was due before its time: %v %v", rows, err)
		}
		if n, lost, err := st.PruneWebhookOutbox(ctx, whole); err != nil || n != 0 || len(lost) != 0 {
			t.Fatalf("pruned %d live rows, %v", n, err)
		}
		if rows, err := st.ClaimDueWebhookOutbox(ctx, later, "a", time.Minute, 9); err != nil || len(rows) != 1 {
			t.Fatalf("a due row was not claimed: %v %v", rows, err)
		}
		// An expiry that cannot be read is refused, never stored to sort anywhere.
		if _, err := st.ClaimDPoPJTI(ctx, "x", "soon", whole); err == nil {
			t.Error("an unreadable proof expiry was stored")
		}
		if err := st.InsertLease(ctx, LeaseRow{LeaseID: "x", LeaseJSON: "{}", ExpiresAt: "soon"}); err == nil {
			t.Error("an unreadable lease expiry was stored")
		}
	})
}

func outboxRow(id, next, expires string) OutboxRow {
	return OutboxRow{ID: id, EventID: id, Kind: "k", URL: "https://x", Format: "generic", EventJSON: "{}",
		Status: "pending", MaxAttempts: 8, NextAttemptAt: next, ExpiresAt: expires, CreatedAt: whole, UpdatedAt: whole}
}

// TestOutboxRowHasOneHolder runs many sweepers over the same rows at once.
func TestOutboxRowHasOneHolder(t *testing.T) {
	const expires = "2030-01-03T00:00:00Z"
	eachRelational(t, func(t *testing.T, _ migrationDB, st RelationalStore) {
		ctx := t.Context()
		const rows, sweepers = 40, 8
		for i := range rows {
			if err := st.EnqueueWebhookOutbox(ctx, outboxRow(fmt.Sprintf("r%02d", i), whole, expires)); err != nil {
				t.Fatal(err)
			}
		}
		var mu sync.Mutex
		holder := map[string]string{}
		var wg sync.WaitGroup
		for w := range sweepers {
			wg.Go(func() {
				token := fmt.Sprintf("t%d", w)
				// SKIP LOCKED may return nothing while others hold the rest, so an
				// empty answer is not the end.
				for range 200 {
					got, err := st.ClaimDueWebhookOutbox(ctx, later, token, time.Minute, 3)
					if err != nil {
						t.Error(err)
						return
					}
					if len(got) > 3 {
						t.Errorf("%d rows claimed, limit 3", len(got))
					}
					mu.Lock()
					for _, r := range got {
						if other := holder[r.ID]; other != "" {
							t.Errorf("%s is held by %s and %s", r.ID, other, token)
						}
						holder[r.ID] = token
					}
					done := len(holder) == rows
					mu.Unlock()
					if done {
						return
					}
				}
			})
		}
		wg.Wait()
		if len(holder) != rows {
			t.Fatalf("%d of %d rows claimed", len(holder), rows)
		}
	})
}

// TestOutboxOutcomeIsRecordedOnce: only the holder of a claim records an
// outcome, and a delivered row stays delivered whatever comes late.
func TestOutboxOutcomeIsRecordedOnce(t *testing.T) {
	const expires = "2030-01-03T00:00:00Z"
	eachRelational(t, func(t *testing.T, db migrationDB, st RelationalStore) {
		ctx := t.Context()
		enqueue := func(id string) {
			t.Helper()
			if err := st.EnqueueWebhookOutbox(ctx, outboxRow(id, whole, expires)); err != nil {
				t.Fatal(err)
			}
		}
		claim := func(token string, d time.Duration) int {
			t.Helper()
			rows, err := st.ClaimDueWebhookOutbox(ctx, later, token, d, 9)
			if err != nil {
				t.Fatal(err)
			}
			return len(rows)
		}
		lost := func(what string, err error) {
			t.Helper()
			if !errors.Is(err, ErrOutboxClaimLost) {
				t.Errorf("%s: %v", what, err)
			}
		}
		fail := func(id, token string) error {
			return st.RecordWebhookOutboxFailure(ctx, id, token, whole, "late", whole, false)
		}
		enqueue("a")
		lost("delivered without a claim", st.MarkWebhookOutboxDelivered(ctx, "a", "", whole))
		lost("failed without a claim", fail("a", ""))
		if claim("first", time.Millisecond) != 1 {
			t.Fatal("not claimed")
		}
		time.Sleep(20 * time.Millisecond)
		if claim("second", time.Minute) != 1 {
			t.Fatal("a claim that ran out was not taken over")
		}
		lost("the first holder failed late", fail("a", "first"))
		lost("the first holder delivered late", st.MarkWebhookOutboxDelivered(ctx, "a", "first", whole))
		if err := st.MarkWebhookOutboxDelivered(ctx, "a", "second", whole); err != nil {
			t.Fatal(err)
		}
		lost("a failure after the delivery", fail("a", "second"))
		lost("a second delivery", st.MarkWebhookOutboxDelivered(ctx, "a", "second", whole))
		if n := db.count(`SELECT COUNT(*) FROM webhook_outbox WHERE status = 'delivered' AND attempts = 0`); n != 1 {
			t.Fatal("the delivered row changed")
		}
		if claim("third", time.Minute) != 0 {
			t.Fatal("a delivered row was claimed")
		}
		// A failure gives the row back, for its next attempt.
		enqueue("b")
		if claim("third", time.Minute) != 1 || fail("b", "third") != nil || claim("fourth", time.Minute) != 1 {
			t.Fatal("a failed row did not come back")
		}
		if err := st.RecordWebhookOutboxFailure(ctx, "b", "fourth", whole, "x", whole, true); err != nil || claim("fifth", time.Minute) != 0 {
			t.Fatalf("a dead row came back: %v", err)
		}
		if _, err := st.ClaimDueWebhookOutbox(ctx, later, "", time.Minute, 1); err == nil {
			t.Error("a claim without a token was accepted")
		}
	})
}

// TestV12RewritesStoredTimes puts rows in as an older version wrote them.
func TestV12RewritesStoredTimes(t *testing.T) {
	want := map[string]string{
		"2030-01-02T03:04:05Z":             "2030-01-02T03:04:05.000000000Z",
		"2030-01-02T03:04:05.3Z":           "2030-01-02T03:04:05.300000000Z",
		"2030-01-02T03:04:05.123456789Z":   "2030-01-02T03:04:05.123456789Z",
		"2030-01-02T03:04:05.000000000Z":   "2030-01-02T03:04:05.000000000Z",
		"2030-01-02T10:04:05+07:00":        "2030-01-02T03:04:05.000000000Z",
		"2030-01-02T10:04:05.5+07:00":      "2030-01-02T03:04:05.500000000Z",
		"2030-01-01T21:34:05.999999-05:30": "2030-01-02T03:04:05.999999000Z",
		"":                                 "",
		"never":                            "never",
	}
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		stmts := V12SQLiteMigrationsSQL()
		if strings.HasSuffix(t.Name(), "/postgres") {
			stmts = V12PostgresMigrationsSQL()
		}
		n := 0
		for old := range want {
			n++
			if err := db.exec(fmt.Sprintf(`INSERT INTO capability_leases (lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at)
				VALUES ('%s', '', '{}', 0, 0, 0, '%s', '')`, old, old)); err != nil {
				t.Fatal(err)
			}
		}
		if err := db.migrate(migration{version: 912, stmts: stmts}); err != nil {
			t.Fatal(err)
		}
		for old, now := range want {
			if db.count(fmt.Sprintf(`SELECT COUNT(*) FROM capability_leases WHERE lease_id = '%s' AND expires_at = '%s'`, old, now)) != 1 {
				t.Errorf("%q did not become %q", old, now)
			}
		}
	})
}

// TestListOpenRunsPages: recovery sees every open run once, and no other.
func TestListOpenRunsPages(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		ctx := context.Background()
		states := []string{StatePending, StateDispatched, StateVerified, StateUncertain, StateAwaitingApproval, StateFailed}
		want := map[string]bool{}
		for i := range 60 {
			id, state := fmt.Sprintf("run-%03d", (i*37)%60), states[i%len(states)]
			if err := db.b.CreateRun(ctx, RunRecord{ID: id, State: state, IdempotencyKey: id, ActionName: "a", CreatedAt: whole, UpdatedAt: whole}); err != nil {
				t.Fatal(err)
			}
			if state == StatePending || state == StateDispatched {
				want[id] = true
			}
		}
		seen, pages := map[string]bool{}, 0
		for after := ""; ; pages++ {
			runs, err := db.b.ListOpenRuns(ctx, after, 7)
			if err != nil {
				t.Fatal(err)
			}
			if len(runs) == 0 {
				break
			}
			for _, r := range runs {
				if seen[r.ID] || r.ID <= after || !want[r.ID] {
					t.Fatalf("%s (%s) after %q", r.ID, r.State, after)
				}
				seen[r.ID], after = true, r.ID
			}
		}
		if len(seen) != len(want) || pages != 3 {
			t.Fatalf("%d of %d open runs in %d pages", len(seen), len(want), pages)
		}
	})
}
