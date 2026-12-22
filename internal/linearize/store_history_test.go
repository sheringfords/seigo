package linearize_test

// Linearizability of Seigo's real durable admission objects (v1.0
// conformance, T15). Histories are recorded from concurrent calls against
// the production store code on SQLite, and on PostgreSQL when
// SEIGO_TEST_PG_DSN is set.
//
// Objects:
//   - capability budget: store.ConsumeLeaseCall / RevokeLease / GetLease over
//     a delegation tree, checked with the coupled model (parent budget shared
//     by children; invariant I4);
//   - run admission: store.CreateRunIfNotExists (invariant I1).
//
// Some calls run under a context that may expire mid-call; their outcome is
// unknown, so they are recorded as incomplete operations.
//
// Evidence class: implementation. Not covered: linearizability of external
// business effects, multi-node PostgreSQL failover, and storage faults (see
// internal/store T15 tests).

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/linearize"
	"github.com/sheringfords/seigo/internal/store"
)

type leaseStore interface {
	InsertLease(ctx context.Context, row store.LeaseRow) error
	GetLease(ctx context.Context, leaseID string) (*store.LeaseRow, bool, error)
	ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error
	RevokeLease(ctx context.Context, leaseID string, nowUTC string) (uint64, error)
}

func backends(t *testing.T) map[string]any {
	t.Helper()
	out := map[string]any{}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	out["sqlite"] = st
	if dsn := os.Getenv("SEIGO_TEST_PG_DSN"); dsn != "" {
		pg, err := store.OpenPostgres(context.Background(), dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.Close() })
		out["postgres"] = pg
	} else {
		t.Log("SEIGO_TEST_PG_DSN not set: PostgreSQL history not recorded")
	}
	return out
}

func classify(err error) (string, bool) {
	switch {
	case err == nil:
		return linearize.BudgetOK, true
	case errors.Is(err, store.ErrLeaseExhausted):
		return linearize.BudgetExhausted, true
	case errors.Is(err, store.ErrLeaseRevoked):
		return linearize.BudgetRevoked, true
	}
	return "", false // unknown outcome (cancelled, I/O): leave pending
}

func TestRealCapabilityBudgetHistoryIsLinearizable(t *testing.T) {
	for name, be := range backends(t) {
		ls := be.(leaseStore)
		t.Run(name, func(t *testing.T) {
			for round := 0; round < 3; round++ {
				recordBudgetRound(t, ls, int64(round))
			}
		})
	}
}

func recordBudgetRound(t *testing.T, ls leaseStore, seed int64) {
	ctx := context.Background()
	pfx := fmt.Sprintf("lin-%d-%d-", time.Now().UnixNano(), seed)
	id := func(s string) string { return pfx + s }
	tree := linearize.BudgetTree{
		Max: map[string]int{id("P"): 6, id("A"): 4, id("B"): 4, id("A1"): 3},
		Ancestors: map[string][]string{
			id("A"): {id("P")}, id("B"): {id("P")}, id("A1"): {id("A"), id("P")},
		},
	}
	now := time.Now().UTC()
	exp := now.Add(time.Hour).Format(time.RFC3339Nano)
	for _, l := range []string{"P", "A", "B", "A1"} {
		parent := ""
		if a := tree.Ancestors[id(l)]; len(a) > 0 {
			parent = a[0]
		}
		if err := ls.InsertLease(ctx, store.LeaseRow{LeaseID: id(l), ParentID: parent, LeaseJSON: "{}", MaxCalls: tree.Max[id(l)], ExpiresAt: exp, UpdatedAt: now.Format(time.RFC3339Nano)}); err != nil {
			t.Fatal(err)
		}
	}
	// ConsumeLeaseCall takes the ancestors leaf-upward in production; the
	// model checks every lease in the chain, so order only affects which
	// error wins. Pass them as the lease manager does.
	ancestorsUp := func(l string) []string {
		a := tree.Ancestors[l]
		out := make([]string, len(a))
		for i := range a {
			out[i] = a[len(a)-1-i]
		}
		return out
	}
	model := linearize.BudgetModel(tree)
	var rec linearize.Recorder[linearize.BudgetInput, linearize.BudgetOutput]
	var wg sync.WaitGroup
	leaves := []string{id("A"), id("B"), id("A1"), id("P")}
	for c := 0; c < 8; c++ {
		wg.Add(1)
		go func(c int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed*100 + int64(c)))
			for i := 0; i < 4; i++ {
				lease := leaves[rng.Intn(len(leaves))]
				switch roll := rng.Intn(10); {
				case roll == 0 && c == 3:
					op := rec.Invoke(c, linearize.BudgetInput{Kind: linearize.BudgetRevoke, Lease: id("B")})
					if _, err := ls.RevokeLease(ctx, id("B"), time.Now().UTC().Format(time.RFC3339Nano)); err == nil {
						rec.Return(op, linearize.BudgetOutput{Result: linearize.BudgetOK})
					}
				case roll <= 2:
					op := rec.Invoke(c, linearize.BudgetInput{Kind: linearize.BudgetRead, Lease: lease})
					row, ok, err := ls.GetLease(ctx, lease)
					if err == nil && ok {
						rec.Return(op, linearize.BudgetOutput{Result: linearize.BudgetOK, Used: row.UsedCalls, Revoked: row.Revoked})
					}
				default:
					cctx, cancel := ctx, context.CancelFunc(func() {})
					if roll == 9 { // may expire mid-call: outcome unknown
						cctx, cancel = context.WithTimeout(ctx, time.Duration(rng.Intn(400))*time.Microsecond)
					}
					op := rec.Invoke(c, linearize.BudgetInput{Kind: linearize.BudgetConsume, Lease: lease})
					err := ls.ConsumeLeaseCall(cctx, lease, ancestorsUp(lease), time.Now().UTC().Format(time.RFC3339Nano))
					cancel()
					if res, known := classify(err); known {
						rec.Return(op, linearize.BudgetOutput{Result: res})
					}
				}
			}
		}(c)
	}
	wg.Wait()
	// Final reads of every lease, after all clients finished.
	for _, l := range []string{"P", "A", "B", "A1"} {
		op := rec.Invoke(99, linearize.BudgetInput{Kind: linearize.BudgetRead, Lease: id(l)})
		row, _, err := ls.GetLease(ctx, id(l))
		if err != nil {
			t.Fatal(err)
		}
		rec.Return(op, linearize.BudgetOutput{Result: linearize.BudgetOK, Used: row.UsedCalls, Revoked: row.Revoked})
	}
	hist := rec.History()
	pending := 0
	for _, op := range hist {
		if op.Pending {
			pending++
		}
	}
	r, err := linearize.Check(model, hist, 2_000_000)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Conclusive {
		t.Fatalf("inconclusive after %d states", r.Explored)
	}
	if !r.Linearizable {
		t.Fatalf("real budget history not linearizable; longest prefix:\n%s", linearize.Explain(model, hist, r.Longest))
	}
	t.Logf("seed %d: %d ops (%d incomplete) linearizable; %d states explored", seed, len(hist), pending, r.Explored)
}

type runStore interface {
	CreateRunIfNotExists(ctx context.Context, r store.RunRecord) (store.RunRecord, bool, error)
}

func TestRealRunAdmissionHistoryIsLinearizable(t *testing.T) {
	for name, be := range backends(t) {
		rs := be.(runStore)
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			pfx := fmt.Sprintf("linrun-%d-", time.Now().UnixNano())
			model := linearize.AdmissionModel()
			var rec linearize.Recorder[linearize.AdmitInput, linearize.AdmitOutput]
			var wg sync.WaitGroup
			for c := 0; c < 12; c++ {
				wg.Add(1)
				go func(c int) {
					defer wg.Done()
					for i := 0; i < 3; i++ {
						key := fmt.Sprintf("%skey-%d", pfx, (c+i)%4)
						runID := fmt.Sprintf("%srun-%d-%d", pfx, c, i)
						now := time.Now().UTC().Format(time.RFC3339Nano)
						op := rec.Invoke(c, linearize.AdmitInput{Key: key, RunID: runID})
						got, created, err := rs.CreateRunIfNotExists(ctx, store.RunRecord{ID: runID, ActionName: "lin", IdempotencyKey: key, State: "PENDING", CreatedAt: now, UpdatedAt: now})
						if err == nil {
							rec.Return(op, linearize.AdmitOutput{RunID: got.ID, Created: created})
						}
					}
				}(c)
			}
			wg.Wait()
			hist := rec.History()
			r, err := linearize.Check(model, hist, 2_000_000)
			if err != nil || !r.Conclusive || !r.Linearizable {
				t.Fatalf("run admission not linearizable (err=%v conclusive=%v):\n%s", err, r.Conclusive, linearize.Explain(model, hist, r.Longest))
			}
			t.Logf("%d admissions linearizable; %d states explored", len(hist), r.Explored)
		})
	}
}
