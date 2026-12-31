package metrics

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var sampleRe = regexp.MustCompile(`^([a-z_]+)(?:\{([a-z]+="[^"]*"(?:,[a-z]+="[^"]*")*)\})? (\S+)$`)

// parse checks the syntax of OpenMetrics 1.0 as far as it is used here, and returns
// the samples by name and labels.
func parse(t *testing.T, text string) map[string]float64 {
	t.Helper()
	if !strings.HasSuffix(text, "\n# EOF\n") || strings.Count(text, "# EOF") != 1 {
		t.Fatalf("it does not end with # EOF: %q", text)
	}
	out, types, family := map[string]float64{}, map[string]string{}, ""
	lines := bufio.NewScanner(strings.NewReader(strings.TrimSuffix(text, "# EOF\n")))
	for lines.Scan() {
		line := lines.Text()
		if rest, ok := strings.CutPrefix(line, "# TYPE "); ok {
			name, kind, _ := strings.Cut(rest, " ")
			if types[name] != "" {
				t.Errorf("%s comes twice", name)
			}
			family, types[name] = name, kind
			if strings.HasSuffix(name, "_total") {
				t.Errorf("the family %s has the suffix of its samples", name)
			}
			continue
		}
		if strings.HasPrefix(line, "# HELP "+family+" ") || line == "# UNIT "+family+" seconds" && strings.HasSuffix(family, "_seconds") {
			continue
		}
		m := sampleRe.FindStringSubmatch(line)
		if m == nil {
			t.Errorf("not a sample: %q", line)
			continue
		}
		suffixes := map[string]string{"counter": "_total", "gauge": "", "histogram": "_bucket _count _sum"}[types[family]]
		suffix, ok := strings.CutPrefix(m[1], family)
		if !ok || !strings.Contains(" "+suffixes+" ", " "+suffix+" ") {
			t.Errorf("%s does not belong to the %s %s", m[1], types[family], family)
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			t.Errorf("%q: %v", line, err)
		}
		if _, twice := out[m[1]+"{"+m[2]+"}"]; twice {
			t.Errorf("twice: %s", line)
		}
		out[m[1]+"{"+m[2]+"}"] = v
	}
	return out
}

func ptr[T any](v T) *T { return &v }

func TestExposition(t *testing.T) {
	r := New()
	var b strings.Builder
	if err := r.Write(&b, Now{OpenUncertain: ptr(0), OldestUncertain: ptr(time.Duration(0)), AuditGaps: ptr(int64(0))}); err != nil {
		t.Fatal(err)
	}
	empty := parse(t, b.String())
	for _, name := range []string{`seigo_gate_latency_seconds_count{result="sent"}`, `seigo_runs_total{state="uncertain"}`, "seigo_open_uncertain_runs{}",
		"seigo_audit_gaps_total{}", "seigo_resource_queue_depth{}", "seigo_dispatch_lease_expirations_total{}", `seigo_reconcile_probes_total{verdict="absent"}`,
		"seigo_oldest_uncertain_age_seconds{}", `seigo_alert_failures_total{channel="anchor"}`, `seigo_alerts_dropped_total{channel="webhook"}`} {
		if v, ok := empty[name]; !ok || v != 0 {
			t.Errorf("%s is %v, there: %v", name, v, ok)
		}
	}

	r.Gate(Sent, time.Millisecond) // a bound belongs to its bucket
	r.Gate(Sent, 3*time.Millisecond)
	r.Gate(Sent, time.Minute)
	r.Gate(Held, -time.Second)
	r.Gate("what\"\n", time.Second)
	r.Reached("verified")
	r.Reached("nowhere")
	r.LeaseExpired()
	r.Probed("absent")
	r.AlertFailed(Notification, false)
	r.AlertFailed(Notification, true)
	r.AlertFailed("pigeon", false)
	b.Reset()
	if err := r.Write(&b, Now{OpenUncertain: ptr(4), OldestUncertain: ptr(90 * time.Second), AuditGaps: ptr(int64(5)), QueueDepth: 6, Disk: &Disk{Free: 7, Total: 8}}); err != nil {
		t.Fatal(err)
	}
	got := parse(t, b.String())
	for name, want := range map[string]float64{
		`seigo_gate_latency_seconds_bucket{result="sent",le="0.001"}`:  1,
		`seigo_gate_latency_seconds_bucket{result="sent",le="0.0025"}`: 1,
		`seigo_gate_latency_seconds_bucket{result="sent",le="0.005"}`:  2,
		`seigo_gate_latency_seconds_bucket{result="sent",le="1.0"}`:    2,
		`seigo_gate_latency_seconds_bucket{result="sent",le="10.0"}`:   2,
		`seigo_gate_latency_seconds_bucket{result="sent",le="+Inf"}`:   3,
		`seigo_gate_latency_seconds_count{result="sent"}`:              3,
		`seigo_gate_latency_seconds_sum{result="sent"}`:                60.004,
		`seigo_gate_latency_seconds_sum{result="held"}`:                0,
		`seigo_gate_latency_seconds_count{result="other"}`:             1,
		`seigo_runs_total{state="verified"}`:                           1,
		`seigo_runs_total{state="other"}`:                              1,
		`seigo_dispatch_lease_expirations_total{}`:                     1,
		`seigo_reconcile_probes_total{verdict="absent"}`:               1,
		`seigo_open_uncertain_runs{}`:                                  4,
		`seigo_audit_gaps_total{}`:                                     5,
		`seigo_resource_queue_depth{}`:                                 6,
		`seigo_alert_failures_total{channel="notification"}`:           2,
		`seigo_alerts_dropped_total{channel="notification"}`:           1,
		`seigo_alert_failures_total{channel="other"}`:                  1,
		`seigo_alerts_dropped_total{channel="callback"}`:               0,
		`seigo_oldest_uncertain_age_seconds{}`:                         90,
		`seigo_state_disk_free_bytes{}`:                                7,
		`seigo_state_disk_size_bytes{}`:                                8,
		`seigo_store_up{}`:                                             1,
	} {
		if v, ok := got[name]; !ok || v < want-1e-9 || v > want+1e-9 {
			t.Errorf("%s is %v (there: %v), want %v", name, v, ok, want)
		}
	}
}

// What the store does not say is left out. 0 would say that all is well.
func TestExpositionWithoutTheStore(t *testing.T) {
	var b strings.Builder
	if err := New().Write(&b, Now{OpenUncertain: ptr(1)}); err != nil {
		t.Fatal(err)
	}
	got := parse(t, b.String())
	for _, name := range []string{"seigo_oldest_uncertain_age_seconds{}", "seigo_state_disk_free_bytes{}"} {
		if v, ok := got[name]; ok {
			t.Errorf("%s is %v, and nobody knows it", name, v)
		}
	}
	if _, ok := got["seigo_audit_gaps_total{}"]; ok || got["seigo_store_up{}"] != 0 || got["seigo_open_uncertain_runs{}"] != 1 {
		t.Errorf("%v", got)
	}
}

func TestCountingFromManyGoroutines(t *testing.T) {
	r := New()
	(*Registry)(nil).Gate(Sent, 0) // nil counts nothing
	(*Registry)(nil).Reached("failed")
	(*Registry)(nil).LeaseExpired()
	(*Registry)(nil).Probed("absent")
	(*Registry)(nil).AlertFailed(Webhook, true)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 100 {
				r.Gate(Sent, time.Duration(i)*time.Millisecond)
				r.Reached("failed")
				_ = r.Write(&strings.Builder{}, Now{})
			}
		})
	}
	wg.Wait()
	var b strings.Builder
	_ = r.Write(&b, Now{})
	got := parse(t, b.String())
	if got[`seigo_runs_total{state="failed"}`] != 800 || got[`seigo_gate_latency_seconds_count{result="sent"}`] != 800 {
		t.Error(fmt.Sprint(got))
	}
}
