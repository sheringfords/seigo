package archive_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/archive"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

type world struct {
	t  *testing.T
	be store.Backend
	id *proof.Identity
	a  *archive.Archive
}

func onEach(t *testing.T, test func(w *world)) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		be := open()
		test(&world{t, be, id, &archive.Archive{Store: be, Keys: proof.TrustEd25519(id.PublicKey), MinAge: archive.DefaultMinAge, Now: time.Now}})
	})
}

func (w *world) run(id, state string, ended time.Duration) {
	w.t.Helper()
	at := time.Now().Add(-ended).UTC().Format(time.RFC3339Nano)
	r := store.RunRecord{ID: id, ActionName: "pay", IdempotencyKey: "k-" + id, InputHash: "h", State: state, Inputs: map[string]string{"password": "p4ss"}, CreatedAt: at, UpdatedAt: at}
	if _, _, err := w.be.CreateRunWithEventIfNotExists(w.t.Context(), w.id, r, store.AdmittedEvent(r, "test")); err != nil {
		w.t.Fatal(err)
	}
	if _, err := w.be.AppendEvent(w.t.Context(), w.id, proof.Event{RunID: id, ActionName: "pay", IdempotencyKey: "k-" + id, EventType: proof.EventAuthorized, TimestampUTC: at, Details: map[string]any{"n": 12345678.5}}); err != nil {
		w.t.Fatal(err)
	}
}

// cut puts all events into epochs and returns the records of the log.
func (w *world) cut() []proof.AnchorRecord {
	w.t.Helper()
	if _, _, err := store.CutEpochs(w.t.Context(), w.be, w.id, time.Now()); err != nil {
		w.t.Fatal(err)
	}
	recs, err := store.AnchoredEpochs(w.t.Context(), w.be, 0, 100)
	if err != nil {
		w.t.Fatal(err)
	}
	return recs
}

func (w *world) anchor(recs []proof.AnchorRecord) {
	w.t.Helper()
	var err error
	if w.a.Log, err = w.a.Keys.VerifyAnchorLog(recs); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) export() (out []proof.EpochBundle, done archive.Exported) {
	w.t.Helper()
	done, err := w.a.Export(w.t.Context(), w.id, func(b proof.EpochBundle, _ *proof.VerifiedEpochBundle) error {
		raw, err := json.Marshal(b)
		if err != nil {
			return err
		}
		b, err = proof.ParseEpochBundle(raw) // as it comes back from a file
		out = append(out, b)
		return err
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return out, done
}

const day = 24 * time.Hour

// Only runs that are over for long enough, whose events the anchor has, leave the store.
func TestExportAndPrune(t *testing.T) {
	onEach(t, func(w *world) {
		w.run("old", store.StateVerified, 40*day)
		w.run("open", store.StateUncertain, 40*day)
		w.run("young", store.StateVerified, 20*day)
		w.run("step", store.StateVerified, 40*day)
		saga := `{"tx_id":"t1","state":"OPEN","steps":{"s":{"id":"s","run_id":"step","state":"COMMITTED"}}}`
		if err := w.be.UpdateKV(t.Context(), "sagas", "t1", func([]byte, bool) ([]byte, error) { return []byte(saga), nil }); err != nil {
			t.Fatal(err)
		}
		first := w.cut()
		w.run("late", store.StateFailed, 40*day)
		all := w.cut()

		w.anchor(first)
		bundles, done := w.export()
		if len(bundles) != 1 || done.Runs != 1 || done.Events != 2 || bundles[0].Runs[0].Run.RunID != "old" {
			t.Fatalf("%d bundles, %+v", len(bundles), done)
		}
		if done.Kept["the anchor does not have all of its events"] != 1 || done.Kept["saga t1 needs it"] != 1 {
			t.Errorf("%+v", done.Kept)
		}
		if raw, _ := json.Marshal(bundles[0]); strings.Contains(string(raw), "p4ss") {
			t.Error("the bundle has a secret that a proof leaves out")
		}
		if dry, err := w.a.Prune(t.Context(), bundles[0], true); err != nil || dry.Pruned != 1 {
			t.Fatalf("%+v %v", dry, err)
		}
		if _, err := w.be.GetRunByID(t.Context(), "old"); err != nil {
			t.Errorf("a dry run: %v", err)
		}
		if res, err := w.a.Prune(t.Context(), bundles[0], false); err != nil || res.Pruned != 1 || len(res.Kept) != 0 {
			t.Fatalf("%+v %v", res, err)
		}
		for id, want := range map[string]error{"old": store.ErrRunPruned, "open": nil, "young": nil, "step": nil, "late": nil} {
			if _, err := w.be.GetRunByID(t.Context(), id); !errors.Is(err, want) {
				t.Errorf("%s: %v, want %v", id, err, want)
			}
		}

		w.anchor(all)
		bundles, done = w.export()
		if len(bundles) != 1 || done.Runs != 1 || bundles[0].Runs[0].Run.RunID != "late" || len(bundles[0].Epochs) != 1 {
			t.Fatalf("%d bundles, %+v", len(bundles), done)
		}
	})
}

// A bundle that the anchor does not vouch for deletes nothing, although its signature is
// good.
func TestPruneNeedsTheAnchor(t *testing.T) {
	onEach(t, func(w *world) {
		w.run("a", store.StateVerified, 40*day)
		first := w.cut()
		w.run("b", store.StateVerified, 40*day)
		w.anchor(w.cut())
		bundles, _ := w.export()
		if len(bundles) != 1 || len(bundles[0].Runs) != 2 {
			t.Fatalf("%+v", bundles)
		}
		b := bundles[0]
		refused := func(what string, want error, b proof.EpochBundle) {
			t.Helper()
			if res, err := w.a.Prune(t.Context(), b, false); !errors.Is(err, want) || res.Pruned != 0 {
				t.Errorf("%s: %+v %v", what, res, err)
			}
			for _, id := range []string{"a", "b"} {
				if _, err := w.be.GetRunByID(t.Context(), id); err != nil {
					t.Errorf("%s: run %s: %v", what, id, err)
				}
			}
		}
		whole := w.a.Log
		w.a.Log = nil
		refused("no anchor log", archive.ErrNotAnchored, b)
		w.anchor(first)
		refused("an epoch that is not anchored yet", proof.ErrNotAnchored, b)
		w.a.Log = whole
		changed := b
		changed.CreatedAt = "x"
		refused("a changed bundle", proof.ErrEpochBundle, changed)

		if err := store.NewEpochLog(t.Context(), w.be); err != nil {
			t.Fatal(err)
		}
		w.cut()
		refused("a new log", store.ErrRegressed, b)
	})
}

func TestExportFillsSeveralBundles(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t, st, id, &archive.Archive{Store: st, Keys: proof.TrustEd25519(id.PublicKey), MinAge: archive.DefaultMinAge, Now: time.Now}}
	for i := range 1100 {
		w.run(fmt.Sprintf("r%04d", i), store.StateFailed, 40*day)
	}
	w.anchor(w.cut())
	bundles, done := w.export()
	if len(bundles) != 2 || done.Runs != 1100 {
		t.Fatalf("%d bundles, %+v", len(bundles), done)
	}
	for _, b := range bundles {
		if _, err := w.a.Prune(t.Context(), b, false); err != nil {
			t.Fatal(err)
		}
	}
	if left, err := st.ListRuns(t.Context(), 10); err != nil || len(left) != 0 {
		t.Errorf("%d runs stay, %v", len(left), err)
	}
}
