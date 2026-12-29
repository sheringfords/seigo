package dst_test

// 500 runs are created at the same time while readers page through the filtered list,
// on one SQLite file in WAL mode that two stores have open, as two processes would.
// The storage faults come from a seed; the interleaving is that of the machine.

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/dst"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func TestDST_FilteredPagesUnderWriteContention(t *testing.T) {
	const writes, customers = 500, 5
	ctx, dir := context.Background(), t.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	var stores []store.Backend
	for range 2 {
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		stores = append(stores, st)
	}
	run := func(i int) store.RunRecord {
		at := fmt.Sprintf("2026-01-01T00:00:%02d.000000Z", i*37%60) // about 8 runs share a time
		return store.RunRecord{ID: fmt.Sprintf("run_%03d", i), TenantID: "acme", ActionName: "http:api:post:/pay", IdempotencyKey: fmt.Sprint("k", i), State: store.StatePending, CreatedAt: at, UpdatedAt: at,
			SearchAttributes: model.Attributes{"customer": {Type: model.AttributeString, Text: fmt.Sprint("c", i%customers)}, "n": {Type: model.AttributeInt, Int: int64(i)}}}
	}
	newestFirst := func(a, b store.RunRecord) int {
		return cmp.Or(strings.Compare(b.CreatedAt, a.CreatedAt), strings.Compare(b.ID, a.ID))
	}

	var mu sync.Mutex
	committed := map[string]bool{} // what a writer has heard of
	var writers, readers sync.WaitGroup
	start, done := make(chan struct{}), make(chan struct{})
	for w := range 50 {
		faults, err := dst.NewFaultInjector(uint64(w+1), dst.FaultConfig{StorageBusyRate: 0.1, StorageCrashRate: 0.1}, nil)
		if err != nil {
			t.Fatal(err)
		}
		be := dst.NewFaultyBackend(stores[w%2], faults)
		writers.Go(func() {
			<-start
			for i := w; i < writes; i += 50 {
				r := run(i)
				for {
					_, _, err := be.CreateRunWithEventIfNotExists(ctx, id, r, store.AdmittedEvent(r, "dst"))
					if err == nil {
						break
					}
					if !errors.Is(err, dst.ErrSQLiteBusy) && !errors.Is(err, dst.ErrStorageCrash) {
						t.Errorf("run %d: %v", i, err)
						return
					}
				}
				mu.Lock()
				committed[r.ID] = true
				mu.Unlock()
			}
		})
	}
	// scan reads all pages of one customer and checks them against what was
	// committed before the first page.
	scan := func(be store.Backend, customer, limit int) int {
		mu.Lock()
		var before []string
		for i := customer; i < writes; i += customers {
			if r := run(i); committed[r.ID] {
				before = append(before, r.ID)
			}
		}
		mu.Unlock()
		is := model.Attribute{Type: model.AttributeString, Text: fmt.Sprint("c", customer)}
		q := store.RunQuery{Tenant: "acme", State: store.StatePending, Limit: limit, Attributes: map[string]store.AttributeFilter{"customer": {Is: &is}}}
		seen := map[string]bool{}
		var last *store.RunRecord
		for {
			page, err := be.QueryRuns(ctx, q)
			if err != nil {
				t.Errorf("scan: %v", err)
				return 0
			}
			for _, r := range page.Runs {
				if last != nil && newestFirst(*last, r) >= 0 {
					t.Errorf("%s %s comes after %s %s", r.CreatedAt, r.ID, last.CreatedAt, last.ID)
				}
				if r.SearchAttributes["customer"] != is || len(r.SearchAttributes) != 2 {
					t.Errorf("run %s has %v", r.ID, r.SearchAttributes)
				}
				last, seen[r.ID] = &r, true
			}
			if q.Cursor = page.Next; q.Cursor == "" {
				break
			}
		}
		for _, id := range before {
			if !seen[id] {
				t.Errorf("run %s was committed before the scan, which skipped it", id)
			}
		}
		return len(seen)
	}
	partial := 0
	for n := range 4 {
		readers.Go(func() {
			<-start
			for i := 0; !t.Failed(); i++ {
				got := scan(stores[n%2], (n+i)%customers, 3+n)
				mu.Lock()
				if got > 0 && got < writes/customers {
					partial++
				}
				mu.Unlock()
				select {
				case <-done:
					return
				default:
				}
			}
		})
	}
	close(start)
	writers.Wait()
	close(done)
	readers.Wait()
	if t.Failed() {
		return
	}
	if partial == 0 {
		t.Fatal("no scan ran while the runs were written")
	}
	for customer := range customers {
		if got := scan(stores[0], customer, 7); got != writes/customers {
			t.Errorf("customer %d has %d runs at the end", customer, got)
		}
	}
	var want []store.RunRecord
	for i := range writes {
		want = append(want, run(i))
	}
	slices.SortFunc(want, newestFirst)
	q, at := store.RunQuery{Tenant: "acme"}, 0
	for {
		page, err := stores[1].QueryRuns(ctx, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range page.Runs {
			if at >= writes || r.ID != want[at].ID {
				t.Fatalf("place %d has run %s", at, r.ID)
			}
			at++
		}
		if q.Cursor = page.Next; q.Cursor == "" {
			break
		}
	}
	if at != writes {
		t.Fatalf("%d runs at the end", at)
	}
}
