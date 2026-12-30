package reconcile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

type fixedDriver struct {
	name string
	v    Verdict
}

func (f fixedDriver) Name() string { return f.name }
func (f fixedDriver) Probe(context.Context, ProbeRequest) ProbeResult {
	return ProbeResult{Verdict: f.v, Driver: f.name, Reason: "fixed"}
}

func TestWitnesses_ConflictEscalatesAndAbsenceNeedsUnanimity(t *testing.T) {
	C, A, I, X := VerdictConfirmedCommitted, VerdictConfirmedAbsent, VerdictInconclusive, VerdictConflicting
	for _, c := range []struct {
		in       []Verdict
		want     Verdict
		conflict bool
	}{
		{[]Verdict{C, A}, X, true},
		{[]Verdict{A, C}, X, true},
		{[]Verdict{C, I, A}, X, true},
		{[]Verdict{A, A}, A, false},
		{[]Verdict{A, A, A}, A, false},
		{[]Verdict{A, I}, I, false}, // an unreachable witness cannot be outvoted on absence
		{[]Verdict{I, A}, I, false},
		{[]Verdict{C, C}, C, false},
		{[]Verdict{C, I}, C, false},
		{[]Verdict{I, I}, I, false},
	} {
		ds := make([]Driver, len(c.in))
		for i, v := range c.in {
			ds[i] = fixedDriver{name: "d", v: v}
		}
		got := Witnesses(ds...).Probe(context.Background(), ProbeRequest{RunID: "r"})
		if got.Verdict != c.want {
			t.Fatalf("%v: verdict %s, want %s (%s)", c.in, got.Verdict, c.want, got.Reason)
		}
		if isConflict := strings.HasPrefix(got.Reason, ReasonConflictingEvidence); isConflict != c.conflict {
			t.Fatalf("%v: conflict reason=%v (%s)", c.in, isConflict, got.Reason)
		}
		if w, _ := got.Evidence["witnesses"].([]map[string]any); len(w) != len(c.in) {
			t.Fatalf("%v: per-witness evidence missing: %v", c.in, got.Evidence)
		}
	}
	if d := Witnesses(fixedDriver{name: "only", v: A}, nil); d.Name() != "only" {
		t.Fatalf("a single driver must not be wrapped: %s", d.Name())
	}
}

func TestWitnesses_FromConfigRealHTTPProbes(t *testing.T) {
	found := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"status":"committed"}`)) }))
	defer found.Close()
	missing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer missing.Close()
	probe := func(primary, witness string) ProbeResult {
		rc := &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: primary + "/refunds/{{.run_id}}",
			Witnesses: []config.ReconcileConfig{{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: witness + "/ledger/{{.run_id}}"}}}
		d, err := FromConfig(rc)
		if err != nil {
			t.Fatal(err)
		}
		return d.Probe(context.Background(), ProbeRequest{RunID: "run1", ActionName: "a", IdempotencyKey: "k"})
	}
	if r := probe(found.URL, missing.URL); r.Verdict != VerdictConflicting || !strings.HasPrefix(r.Reason, ReasonConflictingEvidence) {
		t.Fatalf("committed vs absent: %s %s", r.Verdict, r.Reason)
	}
	if r := probe(missing.URL, missing.URL); r.Verdict != VerdictConfirmedAbsent {
		t.Fatalf("both absent: %s %s", r.Verdict, r.Reason)
	}
	if r := probe(found.URL, found.URL); r.Verdict != VerdictConfirmedCommitted {
		t.Fatalf("both committed: %s %s", r.Verdict, r.Reason)
	}
	nested := &config.ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: found.URL, Witnesses: []config.ReconcileConfig{{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: found.URL,
		Witnesses: []config.ReconcileConfig{{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: found.URL}}}}}
	if _, err := FromConfig(nested); err == nil {
		t.Fatal("nested witnesses accepted")
	}
}

// TestWitnessesNest checks every way to nest every list of up to five verdicts:
// the result is always that of the flat list. A driver that is not one of ours
// may answer CONFLICTING_EVIDENCE by itself.
func TestWitnessesNest(t *testing.T) {
	all := []Verdict{VerdictConfirmedCommitted, VerdictConfirmedAbsent, VerdictInconclusive, VerdictConflicting}
	probe := func(d Driver) Verdict { return d.Probe(t.Context(), ProbeRequest{}).Verdict }
	// trees returns every bracketing of ds into groups of two.
	var trees func(ds []Driver) []Driver
	trees = func(ds []Driver) (out []Driver) {
		if len(ds) == 1 {
			return ds
		}
		for cut := 1; cut < len(ds); cut++ {
			for _, l := range trees(ds[:cut]) {
				for _, r := range trees(ds[cut:]) {
					out = append(out, Witnesses(l, r))
				}
			}
		}
		return out
	}
	checked := 0
	for n := 2; n <= 5; n++ {
		for code := range 1 << (2 * n) {
			ds, conflict := make([]Driver, n), map[Verdict]bool{}
			for i := range ds {
				v := all[code>>(2*i)&3]
				ds[i], conflict[v] = fixedDriver{name: "d", v: v}, true
			}
			want := probe(Witnesses(ds...))
			if (want == VerdictConflicting) != (conflict[VerdictConflicting] || conflict[VerdictConfirmedCommitted] && conflict[VerdictConfirmedAbsent]) {
				t.Fatalf("%v: %s", ds, want)
			}
			for _, tree := range trees(ds) {
				checked++
				if got := probe(tree); got != want {
					t.Fatalf("%s of %v: %s, flat %s", tree.Name(), ds, got, want)
				}
			}
		}
	}
	t.Logf("%d trees", checked)
	if v := probe(Witnesses()); v != VerdictInconclusive {
		t.Errorf("no witness at all: %s", v)
	}
}
