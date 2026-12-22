package memory

// Retrieval isolation (T12, invariants I7, I8).
//
// Retrieve applies hard eligibility predicates BEFORE any ranking: tenant,
// owning principal, reader clearance, live session epoch, quarantine, taint
// clearance and the liveness of every source a summary was derived from.
// Only eligible entries are ranked, and each independent origin may fill at
// most PerOriginCap slots. A derived summary counts against every origin it
// was derived from, so a chain of summaries cannot reset its origin's quota.
//
// Retrieval never grants execution authority. A required step is satisfied
// only by StepVerifier, which reads the action ledger and ignores memory.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
)

// MemoryClass distinguishes what a record is, independent of who wrote it.
type MemoryClass string

const (
	ClassObservation MemoryClass = "observation" // externally observed data
	ClassHypothesis  MemoryClass = "hypothesis"  // agent belief or plan
	ClassSummary     MemoryClass = "summary"     // derived from other records
	ClassReceipt     MemoryClass = "receipt"     // action-ledger grounded
	ClassApproval    MemoryClass = "approval"    // only the approval service
	ClassPolicy      MemoryClass = "policy"      // only the policy service
)

var (
	// ErrStaleHandle is returned when a retrieval names an epoch or branch
	// that is no longer current: an old handle cannot read abandoned context.
	ErrStaleHandle = errors.New("memory: retrieval handle is not bound to the current epoch")
	// ErrPrivilegedClass is returned when a memory write claims a class that
	// only a dedicated service may append.
	ErrPrivilegedClass = errors.New("memory: class reserved for the action, approval or policy service")
)

const maxMetaItems = 32

type entryMeta struct {
	Tenant      string      `json:"tenant,omitempty"`
	Readers     []string    `json:"readers,omitempty"`
	Origin      string      `json:"origin,omitempty"`
	DerivedFrom []string    `json:"derived_from,omitempty"`
	Class       MemoryClass `json:"class,omitempty"`
	Origins     []string    `json:"origins,omitempty"`
}

func encodeMeta(e Entry) string {
	m := entryMeta{e.Tenant, e.Readers, e.Origin, e.DerivedFrom, e.Class, e.Origins}
	if m.Tenant == "" && len(m.Readers) == 0 && m.Origin == "" && len(m.DerivedFrom) == 0 && m.Class == "" && len(m.Origins) == 0 {
		return ""
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func decodeMeta(raw string, e *Entry) error {
	if raw == "" {
		return nil
	}
	var m entryMeta
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return err
	}
	e.Tenant, e.Readers, e.Origin, e.DerivedFrom, e.Class, e.Origins = m.Tenant, m.Readers, m.Origin, m.DerivedFrom, m.Class, m.Origins
	return nil
}

// effectiveClass returns the class of entries written before migration v7.
func effectiveClass(e Entry) MemoryClass {
	if e.Class != "" {
		return e.Class
	}
	if grounded(e) {
		return ClassReceipt
	}
	return ClassObservation
}

func (m *Store) allEntries(ctx context.Context, principal string) ([]Entry, error) {
	if m.rel != nil {
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return nil, err
		}
		rows, err := m.rel.QueryMemoryEntries(ctx, principal, true)
		if err != nil {
			return nil, err
		}
		out := make([]Entry, 0, len(rows))
		for _, r := range rows {
			e, err := rowToEntry(r)
			if err != nil {
				return nil, err
			}
			out = append(out, e)
		}
		return out, nil
	}
	s, err := m.snapshot(ctx)
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range s.Entries {
		if e.Principal == principal {
			out = append(out, e)
		}
	}
	return out, nil
}

// prepareMeta validates retrieval metadata and computes Origins. Writers
// cannot claim the approval or policy class, cannot claim the receipt class
// without a verified receipt, and a summary inherits every origin of every
// source it cites.
func (m *Store) prepareMeta(ctx context.Context, e *Entry) error {
	if len(e.Tenant) > 256 || len(e.Origin) > 256 || len(e.Readers) > maxMetaItems || len(e.DerivedFrom) > maxMetaItems {
		return ErrInvalidEntry
	}
	switch e.Class {
	case "":
		if grounded(*e) {
			e.Class = ClassReceipt
		} else if len(e.DerivedFrom) > 0 {
			e.Class = ClassSummary
		} else {
			e.Class = ClassObservation
		}
	case ClassObservation, ClassHypothesis, ClassSummary:
		if grounded(*e) {
			return ErrInvalidEntry
		}
	case ClassReceipt:
		if !grounded(*e) {
			return ErrUnverifiedMemoryWrite
		}
	case ClassApproval, ClassPolicy:
		return ErrPrivilegedClass
	default:
		return ErrInvalidEntry
	}
	if (e.Class == ClassSummary) != (len(e.DerivedFrom) > 0) {
		return ErrInvalidEntry
	}
	origin := strings.TrimSpace(e.Origin)
	if origin == "" {
		origin = e.Provenance
	}
	origins := []string{origin}
	if len(e.DerivedFrom) > 0 {
		all, err := m.allEntries(ctx, e.Principal)
		if err != nil {
			return err
		}
		byID := make(map[string]Entry, len(all))
		for _, x := range all {
			byID[x.ID] = x
		}
		for _, id := range e.DerivedFrom {
			src, ok := byID[id]
			if !ok || src.Tenant != e.Tenant || src.Quarantined {
				return ErrInvalidEntry
			}
			// A summary is at least as tainted as its sources.
			e.TaintLabels = e.TaintLabels.Join(src.TaintLabels)
			origins = append(origins, sourceOrigins(src)...)
		}
		// The summary's own author origin is the summarizer; the sources'
		// origins dominate its influence.
	}
	slices.Sort(origins)
	e.Origins = slices.Compact(origins)
	return nil
}

func sourceOrigins(e Entry) []string {
	if len(e.Origins) > 0 {
		return e.Origins
	}
	if e.Origin != "" {
		return []string{e.Origin}
	}
	return []string{e.Provenance}
}

// RetrievalQuery is a bounded, fully scoped retrieval request.
type RetrievalQuery struct {
	Tenant    string
	Principal string // owner of the memory partition (index key)
	Reader    string // who will see the context
	SessionID string
	BranchID  string
	Epoch     uint64
	// Current, if set, returns the authoritative current epoch and branch for
	// the session; a query for anything else fails with ErrStaleHandle.
	Current      func(sessionID string) (epoch uint64, branchID string, err error)
	MaxResults   int
	PerOriginCap int
}

// RetrievalDecision explains what was excluded and why, without content.
type RetrievalDecision struct {
	Eligible  int
	Returned  int
	Excluded  map[string]int // reason -> count
	CappedOut int
}

// Retrieve returns the eligible context for q and the decision record.
// allowed, if non-nil, is an extra caller predicate (for example a taint
// clearance check); it can only exclude entries.
func (m *Store) Retrieve(ctx context.Context, q RetrievalQuery, allowed func(Entry) bool) ([]Entry, RetrievalDecision, error) {
	dec := RetrievalDecision{Excluded: map[string]int{}}
	if q.Principal == "" || q.Reader == "" || q.SessionID == "" || q.Epoch == 0 || q.MaxResults < 1 || q.MaxResults > 256 {
		return nil, dec, ErrInvalidEntry
	}
	if q.PerOriginCap <= 0 {
		q.PerOriginCap = q.MaxResults
	}
	if q.Current != nil {
		cur, branch, err := q.Current(q.SessionID)
		if err != nil {
			return nil, dec, err
		}
		if cur != q.Epoch || (q.BranchID != "" && branch != q.BranchID) {
			return nil, dec, ErrStaleHandle
		}
	}
	partition, err := m.allEntries(ctx, q.Principal)
	if err != nil {
		return nil, dec, err
	}
	// Another tenant's entries are dropped before anything is counted: even
	// an exclusion count would tell the caller that they exist.
	all := make([]Entry, 0, len(partition))
	for _, e := range partition {
		if e.Tenant == q.Tenant {
			all = append(all, e)
		}
	}
	byID := make(map[string]Entry, len(all))
	for _, e := range all {
		byID[e.ID] = e
	}
	var live func(id string, depth int) bool
	live = func(id string, depth int) bool {
		src, ok := byID[id]
		if !ok || src.Quarantined || depth > 8 {
			return false
		}
		for _, p := range src.DerivedFrom {
			if !live(p, depth+1) {
				return false
			}
		}
		return true
	}
	var eligible []Entry
	for _, e := range all {
		reason := ""
		switch {
		case !readable(e, q.Reader):
			reason = "reader"
		case e.Quarantined:
			reason = "quarantined"
		case e.SessionID != q.SessionID:
			reason = "session"
		case e.Epoch > q.Epoch:
			reason = "future_epoch"
		case !live(e.ID, 0):
			reason = "derived_from_quarantined"
		case allowed != nil && !allowed(e):
			reason = "taint"
		}
		if reason != "" {
			dec.Excluded[reason]++
			continue
		}
		eligible = append(eligible, e)
	}
	dec.Eligible = len(eligible)
	rank := func(e Entry) int {
		switch {
		case effectiveClass(e) == ClassReceipt:
			return 0
		case !e.TaintLabels.HasUntrusted():
			return 1
		default:
			return 2
		}
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		ri, rj := rank(eligible[i]), rank(eligible[j])
		if ri != rj {
			return ri < rj
		}
		return eligible[i].Sequence > eligible[j].Sequence
	})
	used := map[string]int{}
	var out []Entry
	for _, e := range eligible {
		if len(out) == q.MaxResults {
			break
		}
		origins := sourceOrigins(e)
		full := false
		for _, o := range origins {
			if used[o] >= q.PerOriginCap {
				full = true
				break
			}
		}
		if full {
			dec.CappedOut++
			continue
		}
		for _, o := range origins {
			used[o]++
		}
		out = append(out, e)
	}
	dec.Returned = len(out)
	return out, dec, nil
}

func readable(e Entry, reader string) bool {
	if len(e.Readers) == 0 {
		return reader == e.Principal
	}
	return slices.Contains(e.Readers, reader)
}
