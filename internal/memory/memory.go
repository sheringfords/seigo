// Package memory implements receipt-grounded, taint-partitioned agent memory.
// Its APIs are trusted server boundaries; use Handler for untrusted HTTP callers.
package memory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

const Namespace = "agent_memory"
const stateKey = "state"

type EntryKind string

const (
	Fact                EntryKind = "fact"
	Assertion           EntryKind = "assertion"
	ExecutionOutcome    EntryKind = "execution_outcome"
	TrustedUser                   = "trusted_user"
	UntrustedWeb                  = "untrusted_web"
	UntrustedToolOutput           = "untrusted_tool_output"
	ReceiptPrefix                 = "execution_receipt:"
)

var (
	ErrUnverifiedMemoryWrite = errors.New("memory: unverified execution receipt")
	ErrInvalidEntry          = errors.New("memory: invalid entry")
	ErrEntryExists           = errors.New("memory: immutable entry already exists")
	ErrCapacity              = errors.New("memory: occupancy limit reached")
	ErrRolledBack            = errors.New("memory: epoch, branch or transaction was rolled back")
)

type Entry struct {
	ID          string       `json:"id"`
	Content     string       `json:"content"`
	Provenance  string       `json:"provenance"`
	Principal   string       `json:"principal"`
	SessionID   string       `json:"session_id"`
	Epoch       uint64       `json:"epoch"`
	BranchID    string       `json:"branch_id"`
	TxID        string       `json:"tx_id,omitempty"`
	TaintLabels ifc.LabelSet `json:"taint_labels"`
	EntryKind   EntryKind    `json:"entry_kind"`
	RunID       string       `json:"run_id,omitempty"`
	EventHash   string       `json:"event_hash,omitempty"`
	Sequence    uint64       `json:"sequence"`
	Quarantined bool         `json:"quarantined"`
	// Retrieval metadata (T12). Tenant and Readers are hard retrieval
	// predicates; Origins (computed at write) caps one influence domain's
	// share of a context, including summaries derived from it.
	Tenant      string      `json:"tenant,omitempty"`
	Readers     []string    `json:"readers,omitempty"`
	Origin      string      `json:"origin,omitempty"`
	DerivedFrom []string    `json:"derived_from,omitempty"`
	Class       MemoryClass `json:"class,omitempty"`
	Origins     []string    `json:"origins,omitempty"`
}

type Options struct {
	PerPrincipalCap int
	PerPartitionCap int
	MaxPartitions   int
}

type QueryOptions struct {
	SessionID    string
	PerOriginCap int
	Eligible     func(Entry) bool
	Principal    string
	AllowedTaint ifc.LabelSet
	MaxResults   int
	// False includes quarantined entries for audit only. Never feed them to inference.
	ExcludeQuarantined bool
	// Tenant confines the result to entries of the caller's tenant ("" is
	// the default tenant).
	Tenant string
}

type epochFence struct {
	Tenant    string `json:"tenant,omitempty"`
	Principal string `json:"principal,omitempty"`
	SessionID string `json:"session_id"`
	BranchID  string `json:"branch_id"`
	FromEpoch uint64 `json:"from_epoch"`
}

type txFence struct {
	Tenant    string `json:"tenant,omitempty"`
	Principal string `json:"principal,omitempty"`
	TxID      string `json:"tx_id"`
}

type state struct {
	Entries     []Entry                 `json:"entries"`
	Sequence    uint64                  `json:"sequence"`
	EpochFences []epochFence            `json:"epoch_fences"`
	TxFences    []txFence               `json:"tx_fences"`
	Reads       []store.MemoryInfluence `json:"reads,omitempty"`
}

type Store struct {
	mu       sync.Mutex
	be       store.Backend
	rel      store.RelationalStore
	migrated bool
	pub      ed25519.PublicKey
	opts     Options
	data     []byte
}

// New uses an isolated in-memory fallback when be is nil. Receipt writes always
// require a real backend and the server's pinned public key, even in fallback mode.
func New(be store.Backend, identity *proof.Identity, opts Options) *Store {
	if opts.PerPrincipalCap <= 0 {
		opts.PerPrincipalCap = 256
	}
	if opts.PerPartitionCap <= 0 {
		opts.PerPartitionCap = 64
	}
	if opts.MaxPartitions <= 0 {
		opts.MaxPartitions = 16
	}
	m := &Store{be: be, opts: opts}
	if rel, ok := be.(store.RelationalStore); ok {
		m.rel = rel
	}
	if identity != nil {
		m.pub = append(ed25519.PublicKey(nil), identity.PublicKey...)
	}
	return m
}

// ensureLegacyMigrated performs a one-time idempotent migration from legacy
// kv_state ("agent_memory"/"state") into the indexed memory_entries and
// memory_fences tables, then removes the legacy KV blob.
func (m *Store) ensureLegacyMigrated(ctx context.Context) error {
	if m.rel == nil {
		return nil
	}
	m.mu.Lock()
	if m.migrated {
		m.mu.Unlock()
		return nil
	}
	m.mu.Unlock()

	raw, exists, err := m.be.GetKV(ctx, Namespace, stateKey)
	if err != nil {
		return err
	}
	if exists && len(raw) > 0 {
		legacy, err := decode(raw)
		if err != nil {
			return err
		}
		nowUTC := time.Now().UTC().Format(time.RFC3339Nano)
		entries := make([]store.MemoryEntryRow, 0, len(legacy.Entries))
		for _, e := range legacy.Entries {
			entries = append(entries, entryToRow(e, nowUTC))
		}
		fences := make([]store.MemoryFenceRow, 0, len(legacy.EpochFences)+len(legacy.TxFences))
		for _, f := range legacy.EpochFences {
			fences = append(fences, store.MemoryFenceRow{
				ID:        "epoch:" + f.Principal + ":" + f.SessionID + ":" + f.BranchID,
				FenceKind: "epoch",
				Principal: f.Principal,
				SessionID: f.SessionID,
				BranchID:  f.BranchID,
				FromEpoch: f.FromEpoch,
				CreatedAt: nowUTC,
				TenantID:  legacyFenceTenant(f.Tenant),
			})
		}
		for _, f := range legacy.TxFences {
			fences = append(fences, store.MemoryFenceRow{
				ID:        "tx:" + f.Principal + ":" + f.TxID,
				FenceKind: "tx",
				Principal: f.Principal,
				TxID:      f.TxID,
				CreatedAt: nowUTC,
				TenantID:  legacyFenceTenant(f.Tenant),
			})
		}
		if err := m.rel.ImportLegacyMemory(ctx, entries, fences); err != nil {
			return err
		}
		if err := m.be.UpdateKV(ctx, Namespace, stateKey, func(_ []byte, _ bool) ([]byte, error) { return nil, nil }); err != nil {
			return fmt.Errorf("clear the moved memory: %w", err)
		}
	}
	m.mu.Lock()
	m.migrated = true
	m.mu.Unlock()
	return nil
}

// legacyFenceTenant: a fence stored without a tenant predates tenant-scoped
// fences (or covers the default tenant) and keeps covering every tenant.
func legacyFenceTenant(tenant string) string {
	if tenant == "" {
		return "*"
	}
	return tenant
}

func entryToRow(e Entry, nowUTC string) store.MemoryEntryRow {
	taintJSON, _ := json.Marshal(e.TaintLabels)
	return store.MemoryEntryRow{
		ID:              e.ID,
		Principal:       e.Principal,
		SessionID:       e.SessionID,
		BranchID:        e.BranchID,
		Epoch:           e.Epoch,
		TxID:            e.TxID,
		EntryKind:       string(e.EntryKind),
		Provenance:      e.Provenance,
		Content:         e.Content,
		TaintLabelsJSON: string(taintJSON),
		RunID:           e.RunID,
		EventHash:       e.EventHash,
		Sequence:        e.Sequence,
		Quarantined:     e.Quarantined,
		CreatedAt:       nowUTC,
		Grounded:        grounded(e),
		Partition:       partition(e),
		Evictable:       evictable(e),
		MetaJSON:        encodeMeta(e),
	}
}

func rowToEntry(r store.MemoryEntryRow) (Entry, error) {
	var labels ifc.LabelSet
	if r.TaintLabelsJSON != "" && r.TaintLabelsJSON != "[]" {
		if err := json.Unmarshal([]byte(r.TaintLabelsJSON), &labels); err != nil {
			return Entry{}, err
		}
	}
	e := Entry{
		ID:          r.ID,
		Content:     r.Content,
		Provenance:  r.Provenance,
		Principal:   r.Principal,
		SessionID:   r.SessionID,
		Epoch:       r.Epoch,
		BranchID:    r.BranchID,
		TxID:        r.TxID,
		TaintLabels: labels,
		EntryKind:   EntryKind(r.EntryKind),
		RunID:       r.RunID,
		EventHash:   r.EventHash,
		Sequence:    r.Sequence,
		Quarantined: r.Quarantined,
	}
	if err := decodeMeta(r.MetaJSON, &e); err != nil {
		return Entry{}, err
	}
	return e, nil
}

func decode(raw []byte) (state, error) {
	var s state
	if len(raw) == 0 {
		return s, nil
	}
	err := json.Unmarshal(raw, &s)
	return s, err
}

func (m *Store) update(ctx context.Context, fn func(*state) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	apply := func(raw []byte, _ bool) ([]byte, error) {
		s, err := decode(raw)
		if err != nil {
			return nil, err
		}
		if err := fn(&s); err != nil {
			return nil, err
		}
		return json.Marshal(s)
	}
	if m.be != nil {
		return m.be.UpdateKV(ctx, Namespace, stateKey, apply)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	next, err := apply(m.data, len(m.data) != 0)
	if err == nil {
		m.data = next
	}
	return err
}

func (m *Store) snapshot(ctx context.Context) (state, error) {
	if err := ctx.Err(); err != nil {
		return state{}, err
	}
	if m.be != nil {
		raw, _, err := m.be.GetKV(ctx, Namespace, stateKey)
		if err != nil {
			return state{}, err
		}
		return decode(raw)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return decode(m.data)
}

func grounded(e Entry) bool { return strings.HasPrefix(e.Provenance, ReceiptPrefix) }

func partition(e Entry) string {
	trust := "trusted"
	if e.TaintLabels.HasUntrusted() {
		trust = "untrusted"
	}
	if grounded(e) {
		trust = "receipt"
	}
	return trust + ":" + e.TaintLabels.String()
}

func evictable(e Entry) bool { return !grounded(e) && e.TaintLabels.HasUntrusted() }

func (m *Store) verify(ctx context.Context, e Entry) error {
	if e.EntryKind != ExecutionOutcome && !grounded(e) {
		return nil
	}
	if m.be == nil || len(m.pub) != ed25519.PublicKeySize || !grounded(e) || e.RunID == "" || e.EventHash == "" || e.Provenance != ReceiptPrefix+e.EventHash {
		return ErrUnverifiedMemoryWrite
	}
	run, err := m.be.GetRunByID(ctx, e.RunID)
	if err != nil || run == nil || run.Inputs["_seigo_submitter"] != e.Principal || !committedRun(run) {
		return ErrUnverifiedMemoryWrite
	}
	events, err := m.be.ListEvents(ctx, e.RunID)
	if err != nil || len(events) == 0 {
		return ErrUnverifiedMemoryWrite
	}
	found := false
	for _, ev := range events {
		if ev.EventHash == e.EventHash {
			// Ground the actual claim, not merely an unrelated receipt hash.
			if e.Content != ev.Summary || !successEvent(ev.EventType) {
				return ErrUnverifiedMemoryWrite
			}
			found = true
		}
	}
	if err := verifyRunEvents(run, events, m.pub); err != nil || !found {
		return ErrUnverifiedMemoryWrite
	}
	return nil
}

// verifyRunEvents verifies the signed events of run under the pinned key pub.
func verifyRunEvents(run *store.RunRecord, events []proof.Event, pub ed25519.PublicKey) error {
	_, err := proof.VerifyBundleWithKeys(proof.Bundle{
		SchemaVersion: proof.SchemaVersion, KeyID: proof.KeyIDFor(pub),
		Run:      proof.RunSummary{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey},
		RootHash: events[len(events)-1].EventHash, Events: events,
	}, map[string]ed25519.PublicKey{proof.KeyIDFor(pub): pub})
	return err
}

func committedRun(run *store.RunRecord) bool {
	switch run.State {
	case store.StateVerified, "CONFIRMED", store.StateReported:
		return true
	case store.StateReconciled:
		return run.ReconciliationDisposition == store.DispositionSucceeded || run.ReconciliationDisposition == "CONFIRMED_PRESENT"
	default:
		return false
	}
}

func successEvent(eventType string) bool {
	return eventType == proof.EventIndependentlyVerified || eventType == proof.EventProbeConfirmedCommitted || eventType == proof.EventTargetReported
}

func valid(e Entry) bool {
	return strings.TrimSpace(e.Principal) != "" && len(e.Principal) <= 256 && e.SessionID != "" && len(e.SessionID) <= 256 && e.BranchID != "" && len(e.BranchID) <= 256 && e.Epoch > 0 && len(e.TxID) <= 256 && e.Content != "" && len(e.Content) <= 32768 && len(e.ID) <= 256 && e.TaintLabels.Len() <= 32 && (e.EntryKind == Fact || e.EntryKind == Assertion || e.EntryKind == ExecutionOutcome)
}

func blocked(s *state, e Entry) bool {
	for _, f := range s.EpochFences {
		if f.Tenant == e.Tenant && (f.Principal == "" || f.Principal == e.Principal) && f.SessionID == e.SessionID && f.BranchID == e.BranchID && e.Epoch >= f.FromEpoch {
			return true
		}
	}
	for _, f := range s.TxFences {
		if f.Tenant == e.Tenant && (f.Principal == "" || f.Principal == e.Principal) && e.TxID != "" && f.TxID == e.TxID {
			return true
		}
	}
	return false
}

// Write is append-only. IDs cannot be overwritten, including after quarantine.
// Admission order is assigned by the transaction, never supplied by the caller.
func (m *Store) Write(ctx context.Context, e Entry) (Entry, error) {
	if !valid(e) {
		return Entry{}, ErrInvalidEntry
	}
	switch e.Provenance {
	case TrustedUser, UntrustedWeb, UntrustedToolOutput:
		ls, _ := ifc.NewLabelSet(ifc.Label(e.Provenance))
		e.TaintLabels = e.TaintLabels.Join(ls)
	default:
		if !grounded(e) {
			return Entry{}, ErrInvalidEntry
		}
	}
	if err := m.verify(ctx, e); err != nil {
		return Entry{}, err
	}
	if err := m.prepareMeta(ctx, &e); err != nil {
		return Entry{}, err
	}
	if e.ID == "" {
		e.ID = rand.Text()
	}
	e.Sequence, e.Quarantined = 0, false
	if m.rel != nil {
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return Entry{}, err
		}
		seq, err := m.rel.InsertMemoryEntry(ctx, entryToRow(e, time.Now().UTC().Format(time.RFC3339Nano)), m.opts.PerPrincipalCap, m.opts.PerPartitionCap, m.opts.MaxPartitions)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrMemoryRolledBack):
				return Entry{}, ErrRolledBack
			case errors.Is(err, store.ErrMemoryEntryExists):
				return Entry{}, ErrEntryExists
			case errors.Is(err, store.ErrMemoryCapacity):
				return Entry{}, ErrCapacity
			default:
				return Entry{}, err
			}
		}
		e.Sequence = seq
		return e, nil
	}
	err := m.update(ctx, func(s *state) error {
		// Verified external-effect facts remain admissible even when their
		// reporting races rollback. A fence only invalidates episodic beliefs.
		if !grounded(e) && blocked(s, e) {
			return ErrRolledBack
		}
		for _, parent := range e.DerivedFrom {
			if !lineageLive(s.Entries, nil)(parent) {
				return ErrRolledBack
			}
		}
		for _, old := range s.Entries {
			if old.Principal == e.Principal && (old.ID == e.ID || (grounded(e) && old.EventHash == e.EventHash)) {
				return ErrEntryExists
			}
		}
		count, partCount := 0, 0
		parts := map[string]bool{}
		for _, old := range s.Entries {
			if old.Principal != e.Principal {
				continue
			}
			count++
			parts[partition(old)] = true
			if partition(old) == partition(e) {
				partCount++
			}
		}
		if !parts[partition(e)] && len(parts) >= m.opts.MaxPartitions {
			return ErrCapacity
		}
		// A single eviction must satisfy both limits; choose oldest eligible.
		for count >= m.opts.PerPrincipalCap || partCount >= m.opts.PerPartitionCap {
			victim := -1
			for i, old := range s.Entries {
				if old.Principal != e.Principal || !evictable(old) {
					continue
				}
				if partCount >= m.opts.PerPartitionCap && partition(old) != partition(e) {
					continue
				}
				if victim == -1 || old.Sequence < s.Entries[victim].Sequence {
					victim = i
				}
			}
			if victim == -1 {
				return ErrCapacity
			}
			count--
			if partition(s.Entries[victim]) == partition(e) {
				partCount--
			}
			s.Entries = append(s.Entries[:victim], s.Entries[victim+1:]...)
		}
		if s.Sequence == ^uint64(0) {
			return ErrCapacity
		}
		s.Sequence++
		e.Sequence = s.Sequence
		s.Entries = append(s.Entries, e)
		quarantineDescendants(s)
		return nil
	})
	if err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Query filters before ranking. Protected entries precede untrusted entries;
// each taint partition then receives one slot per round, newest first.
func (m *Store) Query(ctx context.Context, opts QueryOptions) ([]Entry, error) {
	if opts.Principal == "" || opts.MaxResults < 1 || opts.MaxResults > 256 {
		return nil, ErrInvalidEntry
	}
	all, err := m.allEntries(ctx, opts.Principal)
	if err != nil {
		return nil, err
	}
	live := lineageLive(all, func(e Entry) bool { return e.Tenant == opts.Tenant && (opts.Eligible == nil || opts.Eligible(e)) })

	parts := map[string][]Entry{}
	for _, e := range all {
		if e.Tenant != opts.Tenant || e.Principal != opts.Principal || (opts.ExcludeQuarantined && !live(e.ID)) || !readable(e, opts.Principal) || !e.TaintLabels.FlowsTo(opts.AllowedTaint) {
			continue
		}
		parts[partition(e)] = append(parts[partition(e)], e)
	}
	keys := make([]string, 0, len(parts))
	for k := range parts {
		keys = append(keys, k)
		sort.Slice(parts[k], func(i, j int) bool { return parts[k][i].Sequence > parts[k][j].Sequence })
	}
	sort.Strings(keys) // receipt, trusted, untrusted; stable within trust tiers.
	out := []Entry{}
	used := map[string]int{}
	cap := opts.PerOriginCap
	if cap <= 0 {
		cap = opts.MaxResults
	}
	for _, untrusted := range []bool{false, true} {
		for round := 0; len(out) < opts.MaxResults; round++ {
			added := false
			for _, k := range keys {
				if strings.HasPrefix(k, "untrusted:") != untrusted || round >= len(parts[k]) {
					continue
				}
				candidate := parts[k][round]
				capped := false
				for _, o := range sourceOrigins(candidate) {
					if used[o] >= cap {
						capped = true
						break
					}
				}
				added = true
				if capped {
					continue
				}
				for _, o := range sourceOrigins(candidate) {
					used[o]++
				}
				out = append(out, candidate)
				added = true
				if len(out) == opts.MaxResults {
					break
				}
			}
			if !added {
				break
			}
		}
	}
	if opts.ExcludeQuarantined {
		if err := m.recordRead(ctx, opts.Tenant, opts.Principal, opts.SessionID, out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (m *Store) rollbackEpoch(ctx context.Context, tenant, principal, sessionID, branchID string, fromEpoch uint64) error {
	if sessionID == "" || branchID == "" || fromEpoch == 0 {
		return ErrInvalidEntry
	}
	if m.rel != nil {
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return err
		}
		return m.rel.AddMemoryEpochFence(ctx, tenant, principal, sessionID, branchID, fromEpoch, time.Now().UTC().Format(time.RFC3339Nano))
	}
	return m.update(ctx, func(s *state) error {
		f := epochFence{tenant, principal, sessionID, branchID, fromEpoch}
		for i, old := range s.EpochFences {
			if old.Tenant == tenant && old.Principal == principal && old.SessionID == sessionID && old.BranchID == branchID {
				if fromEpoch < old.FromEpoch {
					s.EpochFences[i] = f
				}
				goto quarantine
			}
		}
		s.EpochFences = append(s.EpochFences, f)
	quarantine:
		for i := range s.Entries {
			if !grounded(s.Entries[i]) && blocked(s, s.Entries[i]) {
				s.Entries[i].Quarantined = true
			}
		}
		quarantineDescendants(s)
		return nil
	})
}

// RollbackEpoch is an operator API spanning all principals of one tenant (""
// is the default tenant) with these coordinates.
func (m *Store) RollbackEpoch(ctx context.Context, tenant, sessionID, branchID string, fromEpoch uint64) error {
	return m.rollbackEpoch(ctx, tenant, "", sessionID, branchID, fromEpoch)
}

func (m *Store) rollbackTx(ctx context.Context, tenant, principal, txID string) error {
	if txID == "" {
		return ErrInvalidEntry
	}
	if m.rel != nil {
		if err := m.ensureLegacyMigrated(ctx); err != nil {
			return err
		}
		return m.rel.AddMemoryTxFence(ctx, tenant, principal, txID, time.Now().UTC().Format(time.RFC3339Nano))
	}
	return m.update(ctx, func(s *state) error {
		f := txFence{tenant, principal, txID}
		found := false
		for _, old := range s.TxFences {
			if old == f {
				found = true
				break
			}
		}
		if !found {
			s.TxFences = append(s.TxFences, f)
		}
		for i := range s.Entries {
			if !grounded(s.Entries[i]) && blocked(s, s.Entries[i]) {
				s.Entries[i].Quarantined = true
			}
		}
		quarantineDescendants(s)
		return nil
	})
}

// RollbackTx is an operator API spanning all principals of one tenant.
func (m *Store) RollbackTx(ctx context.Context, tenant, txID string) error {
	return m.rollbackTx(ctx, tenant, "", txID)
}
