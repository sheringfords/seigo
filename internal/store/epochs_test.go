package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

func epochIdentity(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func appendEvents(t *testing.T, be Backend, id *proof.Identity, run string, n int) (hashes []string) {
	t.Helper()
	for range n {
		ev, err := be.AppendEvent(t.Context(), id, proof.Event{RunID: run, ActionName: "a", IdempotencyKey: "k-" + run, EventType: proof.EventAuthorized, TimestampUTC: "2026-01-01T00:00:00Z"})
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, ev.EventHash)
	}
	return hashes
}

// Every event gets into one epoch, whoever cuts, and the epochs verify with nothing
// but the public key.
func TestEpochsHaveEveryEvent(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		keys := proof.TrustEd25519(id.PublicKey)
		if recs, err := AnchoredEpochs(t.Context(), be, 0, 10); err != nil || len(recs) != 0 {
			t.Fatalf("a new store: %d epochs, %v", len(recs), err)
		}
		if _, last, err := CutEpochs(t.Context(), be, id, time.Now()); err != nil || last != 0 {
			t.Fatalf("no events: epoch %d, %v", last, err)
		}
		var hashes []string
		for i := range 3 {
			run := fmt.Sprint("r", i)
			eventRun(t, be, run)
			hashes = append(hashes, appendEvents(t, be, id, run, 5)...)
			var wg sync.WaitGroup
			for range 4 { // several servers
				wg.Go(func() {
					if _, _, err := CutEpochs(context.Background(), be, id, time.Now()); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
		}
		be = open() // a restart
		scope, last, err := CutEpochs(t.Context(), be, id, time.Now())
		if err != nil || last < 3 {
			t.Fatalf("epoch %d, %v", last, err)
		}
		recs, err := NewReplicator(be).AnchoredEpochs(t.Context(), 0, 1000)
		if err != nil || uint64(len(recs)) != last {
			t.Fatalf("%d epochs, %v", len(recs), err)
		}
		log, err := keys.VerifyAnchorLog(recs)
		if err != nil || log.Head().Scope != scope {
			t.Fatal(err)
		}
		size := 0
		for _, r := range recs {
			size += r.Root.Size
		}
		if size != len(hashes) {
			t.Errorf("%d leaves for %d events", size, len(hashes))
		}
		p, err := ProveAnchored(t.Context(), be, hashes)
		if err != nil {
			t.Fatal(err)
		}
		in, err := log.VerifyProof(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := in.Require(hashes); err != nil {
			t.Error(err)
		}
		late := appendEvents(t, be, id, "r0", 1)
		if _, err := ProveAnchored(t.Context(), be, late); !errors.Is(err, ErrNotInEpoch) {
			t.Errorf("an event of no epoch: %v", err)
		}
	})
}

// The store is not the one that the last epoch was cut from.
func TestEpochsOfAnotherHistory(t *testing.T) {
	st, err := OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id := epochIdentity(t)
	eventRun(t, st, "r")
	appendEvents(t, st, id, "r", 3)
	if _, _, err := CutEpochs(t.Context(), st, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	sink := &memorySink{}
	if n, err := PumpAudit(t.Context(), st, "siem", sink); err != nil || n != 3 {
		t.Fatal(n, err)
	}
	if rec, _, err := CheckEpoch(t.Context(), st, 1); err != nil || rec.Root.Epoch != 1 {
		t.Fatalf("%+v %v", rec, err)
	}
	if _, _, err := CheckEpoch(t.Context(), st, 2); !errors.Is(err, ErrRegressed) {
		t.Errorf("an epoch that the store never had: %v", err)
	}
	if _, err := st.db.Exec(`DELETE FROM events WHERE seq = 3`); err != nil {
		t.Fatal(err)
	}
	check := func(what string) {
		t.Helper()
		if _, _, err := CheckEpoch(t.Context(), st, 1); !errors.Is(err, ErrRegressed) {
			t.Errorf("%s: the epoch counts as held: %v", what, err)
		}
		if _, _, err := CutEpochs(t.Context(), st, id, time.Now()); !errors.Is(err, ErrEpochLog) {
			t.Errorf("%s: %v", what, err)
		}
		if _, err := PumpAudit(t.Context(), st, "siem", sink); !errors.Is(err, ErrEpochLog) {
			t.Errorf("%s: the audit sink: %v", what, err)
		}
	}
	check("the last event is gone")
	appendEvents(t, st, id, "r", 1)
	eventRun(t, st, "other")
	appendEvents(t, st, id, "other", 1)
	check("another event is after its place")
	if _, err := st.db.Exec(`UPDATE events SET id = 3 WHERE id = (SELECT MAX(id) FROM events)`); err != nil {
		t.Fatal(err)
	}
	check("another event has its number, as after a restore")

	old, _, _, err := epochStateOf(t, st)
	if err != nil {
		t.Fatal(err)
	}
	if err := NewEpochLog(t.Context(), st); err != nil {
		t.Fatal(err)
	}
	scope, last, err := CutEpochs(t.Context(), st, id, time.Now())
	if err != nil || scope == old || last != 1 {
		t.Errorf("a new log: %s, epoch %d, %v", scope, last, err)
	}
	if recs, err := AnchoredEpochs(t.Context(), st, 0, 10); err != nil || len(recs) != 1 || recs[0].Root.Size != 4 {
		t.Errorf("%+v %v", recs, err)
	}
}

func epochStateOf(t *testing.T, be Backend) (scope string, epoch uint64, last *storedEpoch, err error) {
	st, last, err := epochLog(t.Context(), be, false, false)
	return st.Scope, st.Epoch, last, err
}

type memorySink struct {
	fail   int // this many calls
	events []StoredEvent
}

func (m *memorySink) WriteAudit(_ context.Context, events []StoredEvent) error {
	if m.fail > 0 {
		m.fail--
		return errors.New("the sink is down")
	}
	m.events = append(m.events, events...)
	return nil
}

// A sink gets every event in order. What it did not acknowledge comes again.
func TestAuditSink(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		be, id := open(), epochIdentity(t)
		eventRun(t, be, "r")
		want := appendEvents(t, be, id, "r", sinkBatch+7)
		sink := &memorySink{fail: 1}
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err == nil || n != 0 {
			t.Fatalf("a sink that is down: %d %v", n, err)
		}
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err != nil || n != len(want) {
			t.Fatalf("%d %v", n, err)
		}
		be = open()
		want = append(want, appendEvents(t, be, id, "r", 2)...)
		if n, err := PumpAudit(t.Context(), be, "siem", sink); err != nil || n != 2 {
			t.Errorf("after a restart: %d %v", n, err)
		}
		var got []string
		for _, ev := range sink.events {
			got = append(got, ev.Event.EventHash)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%d events for %d", len(got), len(want))
		}
		other := &memorySink{}
		if n, err := PumpAudit(t.Context(), be, "archive", other); err != nil || n != len(want) {
			t.Errorf("a second sink: %d %v", n, err)
		}
		if _, err := PumpAudit(t.Context(), be, "", other); err == nil {
			t.Error("a sink without a name")
		}
	})
}

// A follower cannot get at what writes.
func TestReplicatorCannotWrite(t *testing.T) {
	st, err := OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id := epochIdentity(t)
	eventRun(t, st, "r")
	want := appendEvents(t, st, id, "r", 3)
	r := NewReplicator(st)
	if _, ok := r.(Backend); ok {
		t.Error("it is a Backend")
	}
	if _, ok := r.(interface {
		UpdateKV(context.Context, string, string, func([]byte, bool) ([]byte, error)) error
	}); ok {
		t.Error("it writes")
	}
	latest, err := r.LatestEvent(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	events, err := r.ListEventsSince(t.Context(), EventCursor{}, 10)
	if err != nil || len(events) != 3 || events[2].Event.EventHash != want[2] || events[2].Cursor != latest {
		t.Errorf("%+v %v", events, err)
	}
}

// slowBackend lets another server cut the same epoch right before this one stores it.
type slowBackend struct {
	Backend
	before func()
}

func (b *slowBackend) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	if ns == epochNamespace && key != epochStateKey && b.before != nil {
		f := b.before
		b.before = nil
		f()
	}
	return b.Backend.UpdateKV(ctx, ns, key, fn)
}

// Of two servers that cut one epoch, the first counts. The second one's root, over
// fewer events, is never seen.
func TestEpochIsCutOnce(t *testing.T) {
	st, err := OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id := epochIdentity(t)
	eventRun(t, st, "r")
	appendEvents(t, st, id, "r", 2)
	var first []proof.AnchorRecord
	slow := &slowBackend{Backend: st, before: func() {
		appendEvents(t, st, id, "r", 1)
		if _, _, err := CutEpochs(t.Context(), st, id, time.Now()); err != nil {
			t.Error(err)
		}
		if first, err = AnchoredEpochs(t.Context(), st, 0, 10); err != nil {
			t.Error(err)
		}
	}}
	if _, _, err := CutEpochs(t.Context(), slow, id, time.Now()); err != nil {
		t.Fatal(err)
	}
	now, err := AnchoredEpochs(t.Context(), st, 0, 10)
	if err != nil || len(first) != 1 || first[0].Root.Size != 3 || !slices.Equal(now, first) {
		t.Errorf("%+v, then %+v, %v", first, now, err)
	}
}
