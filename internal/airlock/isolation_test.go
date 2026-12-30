package airlock_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/store"
)

// kvOnly hides the relational tables of a store, as an older backend would.
type kvOnly struct{ store.Backend }

// each runs fn with every place where an airlock can keep its state. open
// opens the same state again, as after a restart.
func each(t *testing.T, fn func(t *testing.T, open func() *airlock.Airlock)) {
	t.Run("file", func(t *testing.T) {
		dir := t.TempDir()
		fn(t, func() *airlock.Airlock {
			al, err := airlock.New(dir)
			if err != nil {
				t.Fatal(err)
			}
			return al
		})
	})
	for name, wrap := range map[string]func(store.Backend) store.Backend{
		"tables":    func(be store.Backend) store.Backend { return be },
		"key value": func(be store.Backend) store.Backend { return kvOnly{be} },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var last *store.Store
			t.Cleanup(func() { _ = last.Close() })
			fn(t, func() *airlock.Airlock {
				if last != nil {
					_ = last.Close()
				}
				st, err := store.Open(dir)
				if err != nil {
					t.Fatal(err)
				}
				last = st
				return airlock.NewWithBackend(wrap(st))
			})
		})
	}
}

func record(t *testing.T, al *airlock.Airlock, edges ...[4]string) {
	t.Helper()
	for _, e := range edges {
		if err := al.RecordProvenance(t.Context(), e[0], e[1], e[2], e[3]); err != nil {
			t.Fatal(err)
		}
	}
}

func blocked(t *testing.T, al *airlock.Airlock, sub airlock.Subject) bool {
	t.Helper()
	err := al.Check(t.Context(), sub)
	if err != nil && !errors.Is(err, airlock.ErrQuarantined) {
		t.Fatal(err)
	}
	return err != nil
}

// acme limits a cut to one tenant, as the server does for its operators.
var acme = airlock.Limits{
	Run:   func(id string) (bool, error) { return strings.HasPrefix(id, "acme-"), nil },
	Agent: func(id string) (bool, error) { return strings.HasPrefix(id, "acme-"), nil },
}

// A cut by one tenant's operator neither fences another tenant nor passes
// through it, also when the lineage does.
func TestQuarantineStaysInItsTenant(t *testing.T) {
	each(t, func(t *testing.T, open func() *airlock.Airlock) {
		al := open()
		record(t, al,
			[4]string{"acme-root", "acme-a", "", "tx-shared"},
			[4]string{"acme-child", "acme-b", "acme-root", ""},
			[4]string{"globex-child", "globex-x", "acme-root", "tx-shared"},
			[4]string{"acme-behind", "acme-c", "globex-child", ""},
			// A run of acme in which an agent of another tenant acted.
			[4]string{"acme-mixed", "globex-y", "acme-root", ""})
		rep, err := al.QuarantineWithin(t.Context(), airlock.KindRun, "acme-root", "loop", acme)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"acme-child", "acme-mixed", "acme-root"}; !slices.Equal(rep.QuarantinedRuns, want) {
			t.Errorf("runs %v, want %v", rep.QuarantinedRuns, want)
		}
		if want := []string{"acme-a", "acme-b"}; !slices.Equal(rep.QuarantinedAgents, want) {
			t.Errorf("agents %v, want %v", rep.QuarantinedAgents, want)
		}
		for _, free := range []airlock.Subject{{AgentID: "globex-x"}, {AgentID: "globex-y"}, {RunID: "globex-child"}, {ParentRunID: "globex-child"}, {TxID: "tx-shared"}, {AgentID: "acme-c"}} {
			if blocked(t, al, free) {
				t.Errorf("%+v is blocked by a cut of another tenant", free)
			}
		}
		for _, fenced := range []airlock.Subject{{AgentID: "acme-a"}, {RunID: "acme-child"}, {AgentID: "acme-new", ParentRunID: "acme-mixed"}} {
			if !blocked(t, al, fenced) {
				t.Errorf("%+v is not blocked", fenced)
			}
		}
		// The same through a shared transaction.
		if rep, err = al.QuarantineWithin(t.Context(), airlock.KindTx, "tx-shared", "loop", acme); err != nil || slices.Contains(rep.QuarantinedRuns, "globex-child") {
			t.Errorf("%+v %v", rep, err)
		}
	})
}

// IDs of one kind never act as IDs of another.
func TestQuarantineKindsDoNotMix(t *testing.T) {
	each(t, func(t *testing.T, open func() *airlock.Airlock) {
		al := open()
		if _, err := al.QuarantineWithin(t.Context(), airlock.KindTx, "same", "r", airlock.Limits{}); err != nil {
			t.Fatal(err)
		}
		if blocked(t, al, airlock.Subject{AgentID: "same", RunID: "same", ParentRunID: "same"}) {
			t.Error("a transaction fences an agent or a run of the same name")
		}
		if !blocked(t, al, airlock.Subject{TxID: "same"}) {
			t.Error("the transaction is not fenced")
		}
		if _, err := al.QuarantineWithin(t.Context(), airlock.KindAgent, "*", "r", airlock.Limits{}); err == nil {
			t.Error("an agent named * was taken as an ordinary one")
		}
		if blocked(t, al, airlock.Subject{AgentID: "anybody"}) {
			t.Error("everybody is fenced")
		}
	})
}

// A deep, branching and even circular lineage is followed to its end.
func TestQuarantineFollowsTheWholeLineage(t *testing.T) {
	each(t, func(t *testing.T, open func() *airlock.Airlock) {
		al := open()
		record(t, al,
			[4]string{"r0", "a0", "r3", ""}, // closes a circle
			[4]string{"r1", "a1", "r0", ""}, [4]string{"r2", "a2", "r1", ""}, [4]string{"r3", "a3", "r2", ""},
			[4]string{"side", "a4", "r1", ""}, [4]string{"other", "a5", "", ""})
		rep, err := al.Quarantine(t.Context(), "r1", "bad input")
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"r0", "r1", "r2", "r3", "side"}; !slices.Equal(rep.QuarantinedRuns, want) {
			t.Errorf("runs %v, want %v", rep.QuarantinedRuns, want)
		}
		if blocked(t, al, airlock.Subject{AgentID: "a5", RunID: "other"}) {
			t.Error("an unrelated run is fenced")
		}
		// A run that names a fenced parent is fenced itself, and so are its own children.
		if !blocked(t, al, airlock.Subject{AgentID: "new", ParentRunID: "side", RunID: "late"}) || !blocked(t, al, airlock.Subject{AgentID: "newer", ParentRunID: "late"}) {
			t.Error("a later descendant got through")
		}
	})
}

// A cut that cannot be finished leaves nothing behind: not half a quarantine,
// and no quarantine without its report.
func TestFailedQuarantineWritesNothing(t *testing.T) {
	each(t, func(t *testing.T, open func() *airlock.Airlock) {
		al := open()
		record(t, al, [4]string{"r1", "a1", "", ""}, [4]string{"r2", "a2", "r1", ""}, [4]string{"r3", "a3", "r2", ""})
		broken := errors.New("the store went away")
		for name, lim := range map[string]airlock.Limits{
			"on a run":    {Run: func(id string) (bool, error) { return id != "r3", map[bool]error{true: broken}[id == "r3"] }},
			"on an agent": {Agent: func(id string) (bool, error) { return id != "a3", map[bool]error{true: broken}[id == "a3"] }},
		} {
			if rep, err := al.QuarantineWithin(t.Context(), airlock.KindRun, "r1", "x", lim); !errors.Is(err, broken) || rep != nil {
				t.Errorf("%s: %+v %v", name, rep, err)
			}
		}
		if _, err := al.QuarantineWithin(t.Context(), "saga", "r1", "x", airlock.Limits{}); err == nil {
			t.Error("an unknown kind was taken")
		}
		if _, err := al.QuarantineWithin(t.Context(), airlock.KindRun, "  ", "x", airlock.Limits{}); err == nil {
			t.Error("a blank target was taken")
		}
		for _, again := range []func() *airlock.Airlock{func() *airlock.Airlock { return al }, open} { // open closes al
			if agents, runs, err := again().Status(t.Context()); err != nil || len(agents)+len(runs) != 0 {
				t.Errorf("left behind: %v %v %v", agents, runs, err)
			}
		}
	})
}

// What was recorded and fenced holds after a restart. To send the same again
// changes nothing, and does not take a run out of its lineage.
func TestQuarantineSurvivesRestartAndReplay(t *testing.T) {
	each(t, func(t *testing.T, open func() *airlock.Airlock) {
		al := open()
		record(t, al, [4]string{"r1", "a1", "", "tx1"}, [4]string{"r2", "a2", "r1", ""})
		// A retry of r2 that claims to come from nowhere.
		record(t, al, [4]string{"r2", "innocent", "", ""})
		al = open()
		first, err := al.Quarantine(t.Context(), "r1", "first")
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{"r1", "r2"}; !slices.Equal(first.QuarantinedRuns, want) || !slices.Equal(first.QuarantinedAgents, []string{"a1", "a2"}) {
			t.Fatalf("a replayed record changed the lineage: %+v", first)
		}
		second, err := al.Quarantine(t.Context(), "r1", "second")
		if err != nil || !slices.Equal(second.QuarantinedRuns, first.QuarantinedRuns) || !slices.Equal(second.QuarantinedAgents, first.QuarantinedAgents) {
			t.Errorf("the same cut again: %+v %v", second, err)
		}
		al = open()
		for _, sub := range []airlock.Subject{{AgentID: "a1"}, {RunID: "r2"}, {ParentRunID: "r2", RunID: "r9"}} {
			if !blocked(t, al, sub) {
				t.Errorf("%+v is free after a restart", sub)
			}
		}
		if blocked(t, al, airlock.Subject{AgentID: "innocent"}) {
			t.Error("an agent that is only named in a replay is fenced")
		}
	})
}

// A state file that cannot be read may hold a quarantine.
func TestUnreadableStateFileIsAnError(t *testing.T) {
	for _, content := range []string{"", "{", `{"quarantined_agents": ["a1"]}`} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "airlock.json"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if al, err := airlock.New(dir); err == nil {
			t.Errorf("%q: started with %+v", content, al)
		}
	}
}
