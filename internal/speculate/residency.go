package speculate

// Scheduler hints and bounded residency (T13, invariant I9).
//
// Hints are advisory metadata for an inference engine adapter. They never
// change effect admission: nothing in this file is consulted by the
// admission path. Canonical names follow RFC 6648 (no "X-" prefix); the
// legacy X-Seigo-Wait-Class alias is still accepted, but if both are present
// and disagree the whole hint set is discarded. An unknown hint version is
// ignored, never interpreted.
//
// ResidencyManager bounds the GPU/KV state an engine may retain on behalf of
// paused workflows: per-tenant byte caps, and a hold ceiling that no hint can
// raise. Human-approval and reconciliation waits get a short ceiling by
// default, so a forged "resume soon" hint on an indefinite approval cannot
// pin memory and starve other tenants.
//
// The inference adapter (internal/adapters/inference) turns the wait class into
// a request priority of vLLM or SGLang. Neither engine offers a way to keep or
// drop the state of one request, so nothing connects ResidencyManager to them.

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Canonical hint header names (proposed Seigo hint profile, version 1).
const (
	HeaderHintVersion        = "Seigo-Hint-Version"
	HeaderSeigoWaitClass     = "Seigo-Wait-Class"
	HeaderResumeEstimateMs   = "Seigo-Resume-Estimate-Ms"
	HeaderSpeculation        = "Seigo-Speculation"
	HeaderMemoryEpoch        = "Seigo-Memory-Epoch"
	HeaderObservationVersion = "Seigo-Observation-Version"
)

// Hint is a parsed, validated hint set. The zero Hint means "no hints".
type Hint struct {
	Version          int
	WaitClass        WaitClass
	ResumeEstimateMs int64
}

// ErrHintConflict means aliases disagreed; the hint set is ignored.
var ErrHintConflict = errors.New("speculate: conflicting hint aliases; hint set ignored")

// ParseHints reads a hint set from headers. Errors are informational: the
// caller must treat any error as "no hints".
func ParseHints(h http.Header) (Hint, error) {
	if strings.TrimSpace(h.Get(HeaderHintVersion)) != "1" {
		return Hint{}, nil
	}
	canon, legacy := strings.TrimSpace(h.Get(HeaderSeigoWaitClass)), strings.TrimSpace(h.Get(HeaderWaitClass))
	if canon != "" && legacy != "" && canon != legacy {
		return Hint{}, ErrHintConflict
	}
	wc := WaitClass(canon)
	if wc == "" {
		wc = WaitClass(legacy)
	}
	switch wc {
	case WaitFastFenced, WaitReconciling, WaitHumanApprovalLong:
	default:
		wc = WaitHumanApprovalLong // unknown or absent: conservative
	}
	est, _ := strconv.ParseInt(strings.TrimSpace(h.Get(HeaderResumeEstimateMs)), 10, 64)
	if est < 0 {
		est = 0
	}
	return Hint{Version: 1, WaitClass: wc, ResumeEstimateMs: est}, nil
}

// ResidencyPolicy bounds retained engine state.
type ResidencyPolicy struct {
	PerTenantMaxBytes int64
	// MaxHold is the absolute ceiling on any retention.
	MaxHold time.Duration
	// ApprovalMaxHold caps human-approval and reconciliation waits.
	ApprovalMaxHold time.Duration
}

// ErrResidencyCap means the tenant is at its byte cap.
var ErrResidencyCap = errors.New("speculate: tenant residency cap reached; offload or evict")

type hold struct {
	tenant  string
	bytes   int64
	expires time.Time
}

// ResidencyManager tracks retained state for paused workflows.
type ResidencyManager struct {
	Policy ResidencyPolicy
	Now    func() time.Time

	mu    sync.Mutex
	holds map[string]hold // workflow -> hold
	used  map[string]int64
}

func (m *ResidencyManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Retain asks to keep bytes of state for a paused workflow. The returned
// expiry is min(hint estimate, class ceiling, MaxHold); a hint can shorten a
// hold but never extend it past the ceiling.
func (m *ResidencyManager) Retain(tenant, workflow string, bytes int64, hint Hint) (time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.holds == nil {
		m.holds, m.used = map[string]hold{}, map[string]int64{}
	}
	m.sweepLocked()
	if old, ok := m.holds[workflow]; ok {
		m.used[old.tenant] -= old.bytes
		delete(m.holds, workflow)
	}
	if bytes <= 0 || m.used[tenant]+bytes > m.Policy.PerTenantMaxBytes {
		return time.Time{}, ErrResidencyCap
	}
	ceiling := m.Policy.MaxHold
	if hint.WaitClass != WaitFastFenced && m.Policy.ApprovalMaxHold < ceiling {
		ceiling = m.Policy.ApprovalMaxHold
	}
	d := ceiling
	if hint.ResumeEstimateMs > 0 {
		if est := time.Duration(hint.ResumeEstimateMs) * time.Millisecond; est < d {
			d = est
		}
	}
	if d <= 0 {
		return time.Time{}, ErrResidencyCap // TTL zero: evict now
	}
	exp := m.now().Add(d)
	m.holds[workflow] = hold{tenant: tenant, bytes: bytes, expires: exp}
	m.used[tenant] += bytes
	return exp, nil
}

// Release drops a workflow's hold (terminal or resumed).
func (m *ResidencyManager) Release(workflow string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if h, ok := m.holds[workflow]; ok {
		m.used[h.tenant] -= h.bytes
		delete(m.holds, workflow)
	}
}

// Sweep evicts expired holds and returns the evicted workflows.
func (m *ResidencyManager) Sweep() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.sweepLocked()
}

func (m *ResidencyManager) sweepLocked() []string {
	now := m.now()
	var out []string
	for wf, h := range m.holds {
		if !now.Before(h.expires) {
			m.used[h.tenant] -= h.bytes
			delete(m.holds, wf)
			out = append(out, wf)
		}
	}
	return out
}

// Used reports a tenant's retained bytes.
func (m *ResidencyManager) Used(tenant string) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.used[tenant]
}
