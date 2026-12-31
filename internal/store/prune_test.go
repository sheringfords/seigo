package store

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/proof"
)

const testBundle = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// longAgo is when the runs of these tests ended.
var longAgo = time.Now().Add(-100 * 24 * time.Hour)

// endedRun stores a run in a state with its first event, and returns how a bundle has it.
func endedRun(t *testing.T, be Backend, id *proof.Identity, name, state string, at time.Time, change ...func(*RunRecord)) PruneRun {
	t.Helper()
	stamp := at.UTC().Format(time.RFC3339Nano)
	r := RunRecord{ID: name, ActionName: "pay", IdempotencyKey: "k-" + name, InputHash: "h", State: state, TenantID: "default", PrincipalID: "agent", CreatedAt: stamp, UpdatedAt: stamp}
	if state == StateReconciled {
		r.ReconciliationDisposition = DispositionSucceeded
	}
	for _, c := range change {
		c(&r)
	}
	if _, created, err := be.CreateRunWithEventIfNotExists(t.Context(), id, r, AdmittedEvent(r, "test")); err != nil || !created {
		t.Fatal(created, err)
	}
	return bundled(t, be, name)
}

func bundled(t *testing.T, be Backend, run string) PruneRun {
	t.Helper()
	evs, err := be.ListEvents(t.Context(), run)
	if err != nil || len(evs) == 0 {
		t.Fatal(len(evs), err)
	}
	return PruneRun{ID: run, Events: len(evs), Root: evs[len(evs)-1].EventHash}
}

// pruneOf cuts the epochs and returns the request for runs.
func pruneOf(t *testing.T, be Backend, id *proof.Identity, runs ...PruneRun) PruneRequest {
	t.Helper()
	scope, last, err := CutEpochs(t.Context(), be, id, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	r := PruneRequest{Runs: runs, Scope: scope, Bundle: testBundle, MinAge: 30 * 24 * time.Hour, Now: time.Now(), Ends: map[string]bool{}}
	for n := uint64(1); n <= last; n++ {
		e, err := getEpoch(t.Context(), be, scope, n)
		if err != nil {
			t.Fatal(err)
		}
		r.Ends[hex.EncodeToString(e.Leaves[len(e.Leaves)-32:])] = true
	}
	return r
}

func mustPrune(t *testing.T, be Backend, r PruneRequest) PruneResult {
	t.Helper()
	res, err := be.(Pruner).PruneRuns(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A pruned run leaves its key behind: nothing takes it for a new one.
func TestPrunedRunKeepsItsKey(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		old := endedRun(t, be, id, "old", StateReconciled, longAgo)
		young := endedRun(t, be, id, "young", StateVerified, time.Now().Add(-time.Hour))
		dry := pruneOf(t, be, id, old, young)
		dry.DryRun = true
		for i, r := range []PruneRequest{dry, pruneOf(t, be, id, old, young)} {
			if res := mustPrune(t, be, r); res.Pruned != 1 || res.Events != 1 || len(res.Kept) != 1 || !strings.Contains(res.Kept["young"], "ago") {
				t.Fatalf("prune %d: %+v", i, res)
			}
		}
		be = open()
		ctx := t.Context()
		for what, get := range map[string]func() (*RunRecord, error){
			"by ID":  func() (*RunRecord, error) { return be.GetRunByID(ctx, "old") },
			"by key": func() (*RunRecord, error) { return be.GetRunByIdempotencyKey(ctx, "k-old") },
			"by ID in a transaction": func() (r *RunRecord, err error) {
				_ = be.UpdateKVWithRuns(ctx, "test", "x", func(v RunView, _ []byte, _ bool) ([]byte, error) { r, err = v.RunByID(ctx, "old"); return nil, nil })
				return r, err
			},
			"by key in a transaction": func() (r *RunRecord, err error) {
				_ = be.UpdateKVWithRuns(ctx, "test", "x", func(v RunView, _ []byte, _ bool) ([]byte, error) { r, err = v.RunByKey(ctx, "k-old"); return nil, nil })
				return r, err
			},
		} {
			r, err := get()
			left := PrunedRun(err)
			if r != nil || !errors.Is(err, ErrRunPruned) || errors.Is(err, ErrNotFound) || left == nil {
				t.Fatalf("%s: %v %v", what, r, err)
			}
			if left.ID != "old" || left.State != StateReconciled || left.ReconciliationDisposition != DispositionSucceeded || left.TenantID != "default" || left.PrincipalID != "agent" || left.UpdatedAt == "" {
				t.Errorf("%s: what is left is %+v", what, left)
			}
		}
		at := time.Now().UTC().Format(time.RFC3339Nano)
		again := RunRecord{ID: "again", ActionName: "pay", IdempotencyKey: "k-old", InputHash: "h", State: StatePending, CreatedAt: at, UpdatedAt: at}
		if err := be.CreateRun(ctx, again); !errors.Is(err, ErrRunPruned) {
			t.Errorf("CreateRun: %v", err)
		}
		if _, _, err := be.CreateRunIfNotExists(ctx, again); !errors.Is(err, ErrRunPruned) {
			t.Errorf("CreateRunIfNotExists: %v", err)
		}
		if _, _, err := be.CreateRunWithEventIfNotExists(ctx, id, again, AdmittedEvent(again, "test")); !errors.Is(err, ErrRunPruned) {
			t.Errorf("CreateRunWithEventIfNotExists: %v", err)
		}
		if _, err := be.GetRunByID(ctx, "again"); !errors.Is(err, ErrNotFound) {
			t.Errorf("a refused run is there: %v", err)
		}
		if evs, err := be.ListEvents(ctx, "old"); err != nil || len(evs) != 0 {
			t.Errorf("%d events stay, %v", len(evs), err)
		}
		if _, err := be.GetRunByID(ctx, "young"); err != nil {
			t.Error(err)
		}
		if res := mustPrune(t, be, pruneOf(t, be, id, old, young)); res.Pruned != 0 || res.Gone != 1 {
			t.Errorf("a second prune: %+v", res)
		}
	})
}

// Whatever still needs a run keeps it.
func TestPruneKeepsWhatIsNeeded(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		var runs []PruneRun
		want := map[string]string{}
		keep := func(why string, r PruneRun) { runs, want[r.ID] = append(runs, r), why }
		for _, state := range AllRunStates() {
			if !IsTerminal(state) {
				keep("it is "+state, endedRun(t, be, id, "s-"+state, state, longAgo))
			}
		}
		sqlRun := func(q string, args ...any) {
			t.Helper()
			var err error
			switch be := be.(type) {
			case *Store:
				_, err = sqliteShadowTx{be.db}.exec(t.Context(), q, args...)
			case *PostgresStore:
				_, err = be.pool.Exec(t.Context(), q, args...)
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
		keep("its lease is not over", endedRun(t, be, id, "leased", StateFailed, longAgo))
		sqlRun(`UPDATE runs SET lease_expires_at = $1 WHERE id = 'leased'`, later)
		keep("the time of its end cannot be read", endedRun(t, be, id, "no-time", StateFailed, longAgo, func(r *RunRecord) { r.UpdatedAt = "0" }))
		keep("30 ago", endedRun(t, be, id, "young", StateFailed, longAgo, func(r *RunRecord) {
			r.UpdatedAt = time.Now().Add(-29 * 24 * time.Hour).UTC().Format(time.RFC3339Nano)
		}))
		want["young"] = "ago"
		keep("saga one needs it", endedRun(t, be, id, "step", StateVerified, longAgo))
		keep("saga two needs it", endedRun(t, be, id, "keyed", StateVerified, longAgo))
		keep("somebody waits for it", endedRun(t, be, id, "awaited", StateFailed, longAgo))
		sqlRun(`INSERT INTO run_awakeables (run_id, authority_incarnation, tenant_id, created_at, updated_at) VALUES ('awaited', 1, 'default', 'x', 'x')`)
		keep("a shadow session from before it is open", endedRun(t, be, id, "promoted", StateFailed, longAgo, func(r *RunRecord) { r.TenantID = "team" }))
		sqlRun(`INSERT INTO shadow_sessions (id, tenant_id, created_by, app, state, live, created_at, updated_at, body_json) VALUES ('sh', 'team', 'a', 'a', 'PROMOTING', 0, $1, 'x', '{}')`,
			longAgo.Add(-time.Hour).UTC().Format(time.RFC3339Nano))
		// A session reads what became of its own calls. Those came after it.
		older := endedRun(t, be, id, "older-than-the-session", StateFailed, longAgo.Add(-2*time.Hour), func(r *RunRecord) { r.TenantID = "team" })
		runs = append(runs, older)
		changed := endedRun(t, be, id, "changed", StateFailed, longAgo)
		appendEvents(t, be, id, "changed", 1)
		keep("its events are not those of the bundle", changed)
		forged := endedRun(t, be, id, "forged", StateFailed, longAgo)
		forged.Root = strings.Repeat("0", 64)
		keep("its events are not those of the bundle", forged)
		keep("it is not in this store", PruneRun{ID: "unknown", Events: 1, Root: testBundle})
		free := endedRun(t, be, id, "free", StateFailed, longAgo)
		runs = append(runs, free)

		r := pruneOf(t, be, id, runs...)
		sagas := map[string]string{"one": "step", "two": "k-keyed", "done": ""}
		for tx, ref := range sagas {
			if err := be.UpdateKV(t.Context(), "sagas", tx, func([]byte, bool) ([]byte, error) { return json.Marshal(ref) }); err != nil {
				t.Fatal(err)
			}
		}
		r.Holds = []PruneHold{{Namespace: "sagas", Needs: func(_ string, raw []byte) (refs []string, err error) {
			var ref string
			err = json.Unmarshal(raw, &ref)
			return []string{ref}, err
		}}}
		res := mustPrune(t, be, r)
		if res.Pruned != 2 || len(res.Kept) != len(want) {
			t.Errorf("%+v", res)
		}
		for run, why := range want {
			if !strings.Contains(res.Kept[run], why) {
				t.Errorf("%s stays because %q, want %q", run, res.Kept[run], why)
			}
			if run != "unknown" {
				if _, err := be.GetRunByID(t.Context(), run); err != nil {
					t.Errorf("%s: %v", run, err)
				}
			}
		}
		for _, run := range []string{"free", older.ID} {
			if _, err := be.GetRunByID(t.Context(), run); !errors.Is(err, ErrRunPruned) {
				t.Errorf("nothing needs %s: %v", run, err)
			}
		}
		r.Holds[0].Needs = func(string, []byte) ([]string, error) { return nil, errors.New("damaged") }
		if _, err := be.(Pruner).PruneRuns(t.Context(), r); err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Errorf("an entry that cannot be read: %v", err)
		}
	})
}

func TestPruneRequestIsChecked(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		good := pruneOf(t, be, id, endedRun(t, be, id, "r", StateFailed, longAgo))
		good = pruneOf(t, be, id, good.Runs...)
		for what, change := range map[string]func(*PruneRequest){
			"too young":   func(r *PruneRequest) { r.MinAge = MinPruneAge - 1 },
			"no bundle":   func(r *PruneRequest) { r.Bundle = "" },
			"no log":      func(r *PruneRequest) { r.Scope = "" },
			"another log": func(r *PruneRequest) { r.Scope = "store:other" },
		} {
			r := good
			change(&r)
			if res, err := be.(Pruner).PruneRuns(t.Context(), r); !errors.Is(err, ErrPruneRequest) || res.Pruned != 0 {
				t.Errorf("%s: %+v %v", what, res, err)
			}
		}
		if err := NewEpochLog(t.Context(), be); err != nil {
			t.Fatal(err)
		}
		if _, err := be.(Pruner).PruneRuns(t.Context(), good); !errors.Is(err, ErrPruneRequest) {
			t.Errorf("a bundle of the log before: %v", err)
		}
	})
}

// The epochs, the anchor check and the audit sink go on after the events that they point
// to were pruned, and still notice when events are gone in another way.
func TestLogGoesOnAfterPrune(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		sink := &memorySink{}
		a := endedRun(t, be, id, "a", StateFailed, longAgo)
		if _, err := PumpAudit(t.Context(), be, "siem", sink); err != nil {
			t.Fatal(err)
		}
		pruneOf(t, be, id)
		b := endedRun(t, be, id, "b", StateFailed, longAgo)
		r := pruneOf(t, be, id, a, b)
		if res := mustPrune(t, be, r); res.Pruned != 1 || !strings.Contains(res.Kept["b"], "audit sink siem") {
			t.Fatalf("%+v", res)
		}
		// The sink points to an event that is gone.
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		if res := mustPrune(t, be, r); res.Pruned != 1 || res.Gone != 1 {
			t.Fatalf("%+v", res)
		}
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err != nil || n != 0 {
			t.Error(n, err)
		}
		for n := range uint64(2) {
			if _, _, err := CheckEpoch(t.Context(), be, n+1); err != nil {
				t.Errorf("epoch %d: %v", n+1, err)
			}
		}
		be = open()
		c := endedRun(t, be, id, "c", StateFailed, longAgo)
		if _, last, err := CutEpochs(t.Context(), be, id, time.Now()); err != nil || last != 3 {
			t.Fatal(last, err)
		}
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err != nil || n != 1 {
			t.Error(n, err)
		}
		// Only the end of its epoch points to c, once the sink is further.
		endedRun(t, be, id, "d", StateFailed, longAgo)
		r = pruneOf(t, be, id, c)
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err != nil || n != 1 {
			t.Fatal(n, err)
		}
		if res := mustPrune(t, be, r); res.Pruned != 1 {
			t.Fatalf("%+v", res)
		}
		if _, _, err := CheckEpoch(t.Context(), be, 3); err != nil {
			t.Error(err)
		}
		recs, err := AnchoredEpochs(t.Context(), be, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := proof.TrustEd25519(id.PublicKey).VerifyAnchorLog(recs); err != nil {
			t.Error(err)
		}
	})
}

// Pruning does not make room for a second effect with the same declared identity, also
// when the window gets longer later.
func TestPrunedRunKeepsItsEffect(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		effect := func(run, tenant string, window time.Duration) string {
			t.Helper()
			other, err := be.RegisterEffect(t.Context(), EffectIdentity{RunID: run, TenantID: tenant, Digest: "invoice-1", Now: time.Now(), Window: window})
			if err != nil {
				t.Fatal(err)
			}
			return other
		}
		year := 365 * 24 * time.Hour
		var runs []PruneRun
		for _, state := range []string{StateFailed, StateReconciled, StateVerified} {
			runs = append(runs, endedRun(t, be, id, state, state, longAgo, func(r *RunRecord) {
				if state == StateReconciled {
					r.ReconciliationDisposition = DispositionRolledBack
				}
			}))
			effect(state, "default", year)
		}
		if res := mustPrune(t, be, pruneOf(t, be, id, runs...)); res.Pruned != 3 {
			t.Fatalf("%+v", res)
		}
		endedRun(t, be, id, "new", StatePending, time.Now())
		if other := effect("new", "default", year); other != StateVerified {
			t.Errorf("the effect of a pruned run is that of %q", other)
		}
		if other := effect("new", "default", 24*time.Hour); other != "" {
			t.Errorf("out of the window: %q", other)
		}
		endedRun(t, be, id, "foreign", StatePending, time.Now())
		if other := effect("foreign", "team", year); other != "" {
			t.Errorf("a run of another tenant: %q", other)
		}
	})
}

// A run and the prune of its key exclude each other, whichever is first.
func TestPruneAgainstAdmission(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		for i := range 20 {
			old := endedRun(t, be, id, fmt.Sprint("old", i), StateVerified, longAgo)
			r := pruneOf(t, be, id, old)
			again := RunRecord{ID: fmt.Sprint("again", i), ActionName: "pay", IdempotencyKey: "k-" + old.ID, InputHash: "h", State: StatePending, CreatedAt: "x", UpdatedAt: "x"}
			done := make(chan error)
			go func() {
				_, err := be.(Pruner).PruneRuns(context.Background(), r)
				done <- err
			}()
			got, created, err := be.CreateRunWithEventIfNotExists(t.Context(), id, again, AdmittedEvent(again, "test"))
			if created || err == nil && got.ID != old.ID || err != nil && !errors.Is(err, ErrRunPruned) {
				t.Errorf("the key was used twice: %+v %v %v", got.ID, created, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
	})
}

// A crash in the middle leaves whole runs, and the same prune does the rest.
func TestPruneGoesOnAfterAFailure(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id := epochIdentity(t)
	var runs []PruneRun
	for i := range pruneBatch + 10 {
		runs = append(runs, endedRun(t, st, id, fmt.Sprint("r", i), StateFailed, longAgo))
	}
	r := pruneOf(t, st, id, runs...)
	broken := errors.New("the disk is full")
	commits := 0
	st.testHookCommit = func() error {
		if commits++; commits == 2 {
			return broken
		}
		return nil
	}
	if res, err := st.PruneRuns(t.Context(), r); !errors.Is(err, broken) || res.Pruned != pruneBatch {
		t.Fatalf("%+v %v", res, err)
	}
	st.testHookCommit = nil
	if res, err := st.PruneRuns(t.Context(), r); err != nil || res.Pruned != 10 || res.Gone != pruneBatch {
		t.Fatalf("%+v %v", res, err)
	}
}

// Whoever creates a run while its key is being pruned waits, and then finds that the key
// was used.
func TestAdmissionWaitsForPrune(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		old := endedRun(t, be, id, "old", StateVerified, longAgo)
		r := pruneOf(t, be, id, old)
		deleted, commit, done := make(chan bool), make(chan bool), make(chan error, 1)
		paused := func(run func(shadowTx) error, tx shadowTx) error {
			err := run(tx)
			close(deleted)
			<-commit
			return err
		}
		lock, write := "", shadowRunner(nil)
		switch be := be.(type) {
		case *Store:
			write = func(ctx context.Context, fn func(shadowTx) error) error {
				return be.shadowWrite(ctx, func(tx shadowTx) error { return paused(fn, tx) })
			}
		case *PostgresStore:
			lock, write = forUpdate, func(ctx context.Context, fn func(shadowTx) error) error {
				return pgx.BeginTxFunc(ctx, be.pool, createTx, func(tx pgx.Tx) error { return paused(fn, pgShadowTx{tx}) })
			}
		}
		go func() {
			_, err := pruneRuns(context.Background(), r, lock, write)
			done <- err
		}()
		<-deleted
		again := RunRecord{ID: "again", ActionName: "pay", IdempotencyKey: "k-old", InputHash: "h", State: StatePending, CreatedAt: "x", UpdatedAt: "x"}
		created := make(chan error, 1)
		go func() {
			_, _, err := be.CreateRunWithEventIfNotExists(context.Background(), id, again, AdmittedEvent(again, "test"))
			created <- err
		}()
		select {
		case err := <-created:
			t.Errorf("the creation did not wait: %v", err)
			created <- err
		case <-time.After(300 * time.Millisecond):
		}
		close(commit)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if err := <-created; !errors.Is(err, ErrRunPruned) {
			t.Errorf("the key was used twice: %v", err)
		}
	})
}
