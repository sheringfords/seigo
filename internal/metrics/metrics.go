// Package metrics counts what the effect kernel of one process does, and writes it as
// OpenMetrics 1.0. It has no labels that a caller can choose: every series is there
// from the start, with the value 0.
package metrics

import (
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ContentType is that of what Write writes.
const ContentType = "application/openmetrics-text; version=1.0.0; charset=utf-8"

// Results of the gate.
const (
	Sent     = "sent"     // nothing stood in the way
	Held     = "held"     // waits for an approval
	Refused  = "refused"  // by a policy, a guard or a check
	Repeated = "repeated" // the run of the key was there already
	Failed   = "failed"   // Seigo could not decide
)

// Channels on which Seigo tells somebody something.
const (
	Webhook      = "webhook"      // --webhook: one attempt for each alert
	Notification = "notification" // --notify-url
	Callback     = "callback"     // X-Seigo-Callback-URL of a caller
	Anchor       = "anchor"       // --anchor-file and --anchor-url
)

// other is the value of a label that is not in its list.
const other = "other"

var (
	results  = []string{Sent, Held, Refused, Repeated, Failed}
	states   = []string{"reported", "verified", "failed", "uncertain", "reconciled"}
	verdicts = []string{"committed", "absent", "inconclusive"}
	channels = []string{Webhook, Notification, Callback, Anchor}

	// buckets are the upper bounds of the gate latency in seconds.
	buckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
)

type histogram struct {
	counts [14]uint64 // one for each bucket, and the rest
	sum    float64
}

// Registry has the counters of one process. Nil counts nothing.
type Registry struct {
	mu      sync.Mutex
	gate    map[string]*histogram
	runs    map[string]uint64
	probes  map[string]uint64
	failed  map[string]uint64 // attempts to deliver
	dropped map[string]uint64 // messages that nobody sends again
	expired uint64
}

// New returns a registry in which every series is 0.
func New() *Registry {
	r := &Registry{gate: map[string]*histogram{}, runs: map[string]uint64{}, probes: map[string]uint64{},
		failed: map[string]uint64{}, dropped: map[string]uint64{}}
	for _, name := range results {
		r.gate[name] = &histogram{}
	}
	return r
}

func known(names []string, name string) string {
	if slices.Contains(names, name) {
		return name
	}
	return other
}

// Gate counts a request that the kernel decided about after took.
func (r *Registry) Gate(result string, took time.Duration) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	result = known(results, result)
	h := r.gate[result]
	if h == nil {
		h = &histogram{}
		r.gate[result] = h
	}
	s := max(took.Seconds(), 0)
	i, _ := slices.BinarySearch(buckets, s) // the first bound that is not less
	h.counts[i]++
	h.sum += s
}

// Reached counts a run that came to a state with an outcome.
func (r *Registry) Reached(state string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs[known(states, state)]++
}

// LeaseExpired counts a dispatched run whose holder was gone.
func (r *Registry) LeaseExpired() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.expired++
}

// Probed counts an answer of a target to the question what became of a run.
func (r *Registry) Probed(verdict string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.probes[known(verdicts, verdict)]++
}

// AlertFailed counts an attempt to deliver a message that failed. dropped means that no
// other attempt follows, so nobody was told.
func (r *Registry) AlertFailed(channel string, dropped bool) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	channel = known(channels, channel)
	r.failed[channel]++
	if dropped {
		r.dropped[channel]++
	}
}

// Disk is the room on the disk of the state directory, in bytes.
type Disk struct{ Free, Total uint64 }

// Now is what is read when somebody asks, and not counted here.
type Now struct {
	// OpenUncertain and AuditGaps are nil when the store did not answer. Their series
	// are then left out: 0 would say that all is well.
	OpenUncertain *int
	// OldestUncertain is the age of the run that is UNCERTAIN for the longest time, and 0
	// if there is none.
	OldestUncertain *time.Duration
	AuditGaps       *int64
	QueueDepth      int
	Disk            *Disk // nil: not known
}

// Write writes everything as one exposition.
func (r *Registry) Write(w io.Writer, now Now) error {
	var b strings.Builder
	family := func(name, kind, help string) {
		if kind == "histogram" {
			fmt.Fprintf(&b, "# TYPE %s %s\n# UNIT %s seconds\n# HELP %s %s\n", name, kind, name, name, help)
			return
		}
		fmt.Fprintf(&b, "# TYPE %s %s\n# HELP %s %s\n", name, kind, name, help)
	}
	labelled := func(name, label string, names []string, of map[string]uint64) {
		for _, n := range names {
			fmt.Fprintf(&b, "%s_total{%s=%q} %d\n", name, label, n, of[n])
		}
		if n := of[other]; n > 0 {
			fmt.Fprintf(&b, "%s_total{%s=%q} %d\n", name, label, other, n)
		}
	}

	r.mu.Lock()
	const gate = "seigo_gate_latency_seconds"
	family(gate, "histogram", "Time from a request to the decision of the gate, without the time of the target.")
	names := results
	if r.gate[other] != nil {
		names = append(slices.Clone(names), other)
	}
	for _, name := range names {
		h, n := r.gate[name], uint64(0)
		for i, count := range h.counts {
			bound := math.Inf(1)
			if i < len(buckets) {
				bound = buckets[i]
			}
			n += count
			fmt.Fprintf(&b, "%s_bucket{result=%q,le=%q} %d\n", gate, name, number(bound), n)
		}
		fmt.Fprintf(&b, "%s_count{result=%q} %d\n%s_sum{result=%q} %s\n", gate, name, n, gate, name, number(h.sum))
	}
	family("seigo_runs", "counter", "Runs that reached a state with an outcome, recorded by this process.")
	labelled("seigo_runs", "state", states, r.runs)
	family("seigo_dispatch_lease_expirations", "counter", "Dispatched runs that this process found without a holder and marked UNCERTAIN.")
	fmt.Fprintf(&b, "seigo_dispatch_lease_expirations_total %d\n", r.expired)
	family("seigo_reconcile_probes", "counter", "Questions to targets about the outcome of a run, by their answer.")
	labelled("seigo_reconcile_probes", "verdict", verdicts, r.probes)
	family("seigo_alert_failures", "counter", "Attempts to deliver an alert, a notification, a callback or an anchor that failed.")
	labelled("seigo_alert_failures", "channel", channels, r.failed)
	family("seigo_alerts_dropped", "counter", "Messages that were not delivered and that Seigo does not send again.")
	labelled("seigo_alerts_dropped", "channel", channels, r.dropped)
	r.mu.Unlock()

	family("seigo_resource_queue_depth", "gauge", "Requests that wait in this process for a lock of a resource.")
	fmt.Fprintf(&b, "seigo_resource_queue_depth %d\n", now.QueueDepth)
	if now.OpenUncertain != nil {
		family("seigo_open_uncertain_runs", "gauge", "Runs in the store whose outcome is unknown.")
		fmt.Fprintf(&b, "seigo_open_uncertain_runs %d\n", *now.OpenUncertain)
	}
	if now.OldestUncertain != nil {
		family("seigo_oldest_uncertain_age_seconds", "gauge", "Time since the run that is UNCERTAIN for the longest time became so, or 0.")
		fmt.Fprintf(&b, "seigo_oldest_uncertain_age_seconds %s\n", number(max(now.OldestUncertain.Seconds(), 0)))
	}
	if now.Disk != nil {
		family("seigo_state_disk_free_bytes", "gauge", "Free bytes on the disk of the state directory.")
		fmt.Fprintf(&b, "seigo_state_disk_free_bytes %d\n", now.Disk.Free)
		family("seigo_state_disk_size_bytes", "gauge", "Size of the disk of the state directory in bytes.")
		fmt.Fprintf(&b, "seigo_state_disk_size_bytes %d\n", now.Disk.Total)
	}
	if now.AuditGaps != nil {
		family("seigo_audit_gaps", "counter", "Audit events that could not be stored.")
		fmt.Fprintf(&b, "seigo_audit_gaps_total %d\n", *now.AuditGaps)
	}
	family("seigo_store_up", "gauge", "1 if the store answered this scrape.")
	up := 0
	if now.OpenUncertain != nil && now.OldestUncertain != nil && now.AuditGaps != nil {
		up = 1
	}
	fmt.Fprintf(&b, "seigo_store_up %d\n# EOF\n", up)
	_, err := io.WriteString(w, b.String())
	return err
}

// number writes f as OpenMetrics wants the bounds of buckets: 1.0 and not 1.
func number(f float64) string {
	if math.IsInf(f, 1) {
		return "+Inf"
	}
	s := strconv.FormatFloat(f, 'g', -1, 64)
	if !strings.ContainsAny(s, ".e") {
		s += ".0"
	}
	return s
}
