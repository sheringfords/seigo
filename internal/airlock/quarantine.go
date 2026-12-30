package airlock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/store"
)

var ErrQuarantined = errors.New("operation blocked by airlock quarantine")

const (
	kvNamespace = "airlock"
	kvStateKey  = "state"
)

// ProvenanceNode records a single swarm execution node in the provenance DAG.
type ProvenanceNode struct {
	RunID       string `json:"run_id"`
	AgentID     string `json:"agent_id"`
	ParentRunID string `json:"parent_run_id,omitempty"`
	TxID        string `json:"tx_id,omitempty"`
	RecordedAt  string `json:"recorded_at"`
}

// QuarantineReport summarizes a surgical Fence-then-Prune containment cut.
type QuarantineReport struct {
	Target            string   `json:"target"`
	Reason            string   `json:"reason"`
	QuarantinedAgents []string `json:"quarantined_agents"`
	QuarantinedRuns   []string `json:"quarantined_runs"`
	QuarantinedTxs    []string `json:"quarantined_txs,omitempty"`
	QuarantinedAt     string   `json:"quarantined_at"`
}

type persistedState struct {
	Nodes             map[string]ProvenanceNode `json:"nodes"`
	QuarantinedAgents map[string]string         `json:"quarantined_agents"`
	QuarantinedRuns   map[string]string         `json:"quarantined_runs"`
	QuarantinedTxs    map[string]string         `json:"quarantined_txs"`
}

func newPersistedState() *persistedState {
	return &persistedState{
		Nodes:             make(map[string]ProvenanceNode),
		QuarantinedAgents: make(map[string]string),
		QuarantinedRuns:   make(map[string]string),
		QuarantinedTxs:    make(map[string]string),
	}
}

// Airlock tracks swarm provenance DAG edges and performs surgical Fence-then-Prune
// quarantine over tainted workers and their downstream subgraphs without disturbing
// unrelated healthy swarm branches.
type Airlock struct {
	mu        sync.Mutex
	be        store.Backend
	rel       store.RelationalStore
	migrated  bool
	state     *persistedState
	stateFile string
}

// NewWithBackend creates a durable Airlock persisted transactionally in store.Backend
// (SQLite WAL or PostgreSQL) so concurrent CLI + server calls never lose updates.
func NewWithBackend(be store.Backend) *Airlock {
	a := &Airlock{
		be:    be,
		state: newPersistedState(),
	}
	if rel, ok := be.(store.RelationalStore); ok {
		a.rel = rel
	}
	return a
}

func (a *Airlock) ensureLegacyMigrated(ctx context.Context) error {
	if a.rel == nil {
		return nil
	}
	a.mu.Lock()
	if a.migrated {
		a.mu.Unlock()
		return nil
	}
	a.mu.Unlock()

	cur, exists, err := a.be.GetKV(ctx, kvNamespace, kvStateKey)
	if err != nil {
		return err
	}
	if exists && len(cur) > 0 {
		ps := newPersistedState()
		if err := json.Unmarshal(cur, ps); err != nil {
			return err
		}
		normalizeState(ps)
		nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
		for _, n := range ps.Nodes {
			if err := a.rel.UpsertProvenanceNode(ctx, store.ProvenanceRow{
				ID:          n.RunID,
				AgentID:     n.AgentID,
				RunID:       n.RunID,
				TxID:        n.TxID,
				ParentRunID: n.ParentRunID,
				RecordedAt:  n.RecordedAt,
			}); err != nil {
				return err
			}
		}
		var qrows []store.QuarantineRow
		for id, reason := range ps.QuarantinedAgents {
			qrows = append(qrows, store.QuarantineRow{TargetID: "agent:" + id, Kind: "agent", Reason: reason, QuarantinedAt: nowStr, Active: true})
		}
		for id, reason := range ps.QuarantinedRuns {
			qrows = append(qrows, store.QuarantineRow{TargetID: "run:" + id, Kind: "run", Reason: reason, QuarantinedAt: nowStr, Active: true})
		}
		for id, reason := range ps.QuarantinedTxs {
			qrows = append(qrows, store.QuarantineRow{TargetID: "tx:" + id, Kind: "tx", Reason: reason, QuarantinedAt: nowStr, Active: true})
		}
		if err := a.rel.UpsertQuarantines(ctx, qrows); err != nil {
			return err
		}
		// The old state must not come back: it would quarantine what was released since.
		if err := a.be.UpdateKV(ctx, kvNamespace, kvStateKey, func(_ []byte, _ bool) ([]byte, error) { return nil, nil }); err != nil {
			return fmt.Errorf("clear the moved quarantines: %w", err)
		}
	}
	a.mu.Lock()
	a.migrated = true
	a.mu.Unlock()
	return nil
}

func (a *Airlock) loadRelationalState(ctx context.Context) (*persistedState, error) {
	if err := a.ensureLegacyMigrated(ctx); err != nil {
		return nil, err
	}
	nodes, err := a.rel.ListProvenanceNodes(ctx)
	if err != nil {
		return nil, err
	}
	qrows, err := a.rel.ListActiveQuarantines(ctx)
	if err != nil {
		return nil, err
	}
	ps := newPersistedState()
	for _, n := range nodes {
		ps.Nodes[n.RunID] = ProvenanceNode{
			RunID:       n.RunID,
			AgentID:     n.AgentID,
			ParentRunID: n.ParentRunID,
			TxID:        n.TxID,
			RecordedAt:  n.RecordedAt,
		}
	}
	for _, q := range qrows {
		switch q.Kind {
		case "agent":
			ps.QuarantinedAgents[strings.TrimPrefix(q.TargetID, "agent:")] = q.Reason
		case "run":
			ps.QuarantinedRuns[strings.TrimPrefix(q.TargetID, "run:")] = q.Reason
		case "tx":
			ps.QuarantinedTxs[strings.TrimPrefix(q.TargetID, "tx:")] = q.Reason
		}
	}
	return ps, nil
}

// New constructs an Airlock, optionally persisting state to <stateDir>/airlock.json
// when a store.Backend is not supplied.
func New(stateDir string) (*Airlock, error) {
	a := &Airlock{state: newPersistedState()}
	if strings.TrimSpace(stateDir) != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return nil, err
		}
		a.stateFile = filepath.Join(stateDir, "airlock.json")
		data, err := os.ReadFile(a.stateFile)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			// A file that cannot be read may hold a quarantine: starting without
			// it would let the quarantined agent go on.
			ps := newPersistedState()
			if err := json.Unmarshal(data, ps); err != nil {
				return nil, fmt.Errorf("airlock state %s: %w", a.stateFile, err)
			}
			normalizeState(ps)
			a.state = ps
		}
	}
	return a, nil
}

func normalizeState(ps *persistedState) {
	if ps.Nodes == nil {
		ps.Nodes = make(map[string]ProvenanceNode)
	}
	if ps.QuarantinedAgents == nil {
		ps.QuarantinedAgents = make(map[string]string)
	}
	if ps.QuarantinedRuns == nil {
		ps.QuarantinedRuns = make(map[string]string)
	}
	if ps.QuarantinedTxs == nil {
		ps.QuarantinedTxs = make(map[string]string)
	}
}

func (a *Airlock) mutate(ctx context.Context, fn func(ps *persistedState) error) error {
	if a.be != nil {
		return a.be.UpdateKV(ctx, kvNamespace, kvStateKey, func(cur []byte, exists bool) ([]byte, error) {
			ps := newPersistedState()
			if exists && len(cur) > 0 {
				if err := json.Unmarshal(cur, ps); err != nil {
					return nil, err
				}
				normalizeState(ps)
			}
			if err := fn(ps); err != nil {
				return nil, err
			}
			return json.Marshal(ps)
		})
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := fn(a.state); err != nil {
		return err
	}
	if a.stateFile != "" {
		b, err := json.MarshalIndent(a.state, "", "  ")
		if err != nil {
			return err
		}
		return atomicfile.Write(a.stateFile, b, 0o600)
	}
	return nil
}

func (a *Airlock) loadReadOnly() (*persistedState, error) {
	if a.rel != nil {
		return a.loadRelationalState(context.Background())
	}
	if a.be != nil {
		cur, exists, err := a.be.GetKV(context.Background(), kvNamespace, kvStateKey)
		if err != nil {
			return nil, err
		}
		ps := newPersistedState()
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, ps); err != nil {
				return nil, err
			}
			normalizeState(ps)
		}
		return ps, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	b, _ := json.Marshal(a.state)
	ps := newPersistedState()
	_ = json.Unmarshal(b, ps)
	normalizeState(ps)
	return ps, nil
}

// RecordProvenance registers a swarm run's provenance edges (agent_id, parent_run_id, tx_id).
func (a *Airlock) RecordProvenance(runID, agentID, parentRunID, txID string) error {
	return a.RecordProvenanceContext(context.Background(), runID, agentID, parentRunID, txID)
}

// RecordProvenanceContext is RecordProvenance for work that ctx bounds.
func (a *Airlock) RecordProvenanceContext(ctx context.Context, runID, agentID, parentRunID, txID string) error {
	runID = strings.TrimSpace(runID)
	agentID = strings.TrimSpace(agentID)
	parentRunID = strings.TrimSpace(parentRunID)
	if runID == "" {
		return errors.New("run_id is required")
	}
	if a.rel != nil {
		if err := a.ensureLegacyMigrated(ctx); err != nil {
			return err
		}
		return a.rel.UpsertProvenanceNode(ctx, store.ProvenanceRow{
			ID:          runID,
			AgentID:     agentID,
			RunID:       runID,
			TxID:        strings.TrimSpace(txID),
			ParentRunID: parentRunID,
			RecordedAt:  time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
		})
	}
	return a.mutate(ctx, func(ps *persistedState) error {
		if _, exists := ps.Nodes[runID]; exists {
			return nil
		}
		ps.Nodes[runID] = ProvenanceNode{
			RunID:       runID,
			AgentID:     agentID,
			ParentRunID: parentRunID,
			TxID:        strings.TrimSpace(txID),
			RecordedAt:  time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
		}
		return nil
	})
}

// Kind says what a quarantine target names.
type Kind string

const (
	KindAgent Kind = "agent"
	KindRun   Kind = "run"
	KindTx    Kind = "tx"
	// KindAll fences every agent. Only this kind does: the agent, run and
	// saga kinds never act as a wildcard, whatever ID they are given.
	KindAll Kind = "all"
)

// wildcard is the stored agent ID of a KindAll quarantine, and the target
// that Resolve reads as one. It is not a usable agent name.
const wildcard = "*"

// Limits confines a quarantine to the runs and agents its operator may act
// on. A run the limit refuses is neither fenced nor followed, so the cut
// cannot pass through it. A nil function allows everything. An error aborts
// the quarantine before anything is written.
type Limits struct {
	Run   func(runID string) (bool, error)
	Agent func(agentID string) (bool, error)
}

func (l Limits) run(id string) (bool, error) {
	if l.Run == nil {
		return true, nil
	}
	return l.Run(id)
}

func (l Limits) agent(id string) (bool, error) {
	if l.Agent == nil {
		return true, nil
	}
	return l.Agent(id)
}

// Resolve reports what target names when the caller did not say: "*" is every
// agent, then a recorded
// run, then a transaction (recorded, or with the prefix tx: or tx_), then an
// agent.
func (a *Airlock) Resolve(target string) (Kind, error) {
	ps, err := a.loadReadOnly()
	if err != nil {
		return "", err
	}
	return resolveKind(ps, strings.TrimSpace(target)), nil
}

func resolveKind(ps *persistedState, target string) Kind {
	if target == wildcard {
		return KindAll
	}
	if _, ok := ps.Nodes[target]; ok {
		return KindRun
	}
	if strings.HasPrefix(target, "tx:") || strings.HasPrefix(target, "tx_") {
		return KindTx
	}
	for _, n := range ps.Nodes {
		if n.TxID != "" && n.TxID == target {
			return KindTx
		}
	}
	return KindAgent
}

// Quarantine performs a surgical Fence-then-Prune cut starting at target (an
// agent, run or transaction ID, see Resolve), fencing ONLY the tainted worker
// and its reachable downstream provenance subgraph while leaving healthy
// unrelated branches intact.
func (a *Airlock) Quarantine(target, reason string) (*QuarantineReport, error) {
	return a.QuarantineWithin("", target, reason, Limits{})
}

// QuarantineTx explicitly quarantines a transaction ID (including unprefixed unseen tx IDs
// like "payroll-batch-7") along with any recorded runs/agents belonging to that tx and their
// downstream provenance subgraphs.
func (a *Airlock) QuarantineTx(txID, reason string) (*QuarantineReport, error) {
	return a.QuarantineWithin(KindTx, txID, reason, Limits{})
}

// QuarantineWithin quarantines exactly the target of the given kind and those
// of its recorded descendants that lim allows. The caller authorizes the
// target itself. An empty kind is resolved (see Resolve).
func (a *Airlock) QuarantineWithin(kind Kind, target, reason string, lim Limits) (*QuarantineReport, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("quarantine target (agent_id, run_id or tx_id) is required")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "quarantined by operator/airlock"
	}
	if a.rel != nil {
		ctx := context.Background()
		ps, err := a.loadRelationalState(ctx)
		if err != nil {
			return nil, err
		}
		report, err := computeQuarantine(ps, kind, target, reason, lim)
		if err != nil {
			return nil, err
		}
		var qrows []store.QuarantineRow
		add := func(kind Kind, ids []string) {
			for _, id := range ids {
				qrows = append(qrows, store.QuarantineRow{TargetID: string(kind) + ":" + id, Kind: string(kind), Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
			}
		}
		add(KindTx, report.QuarantinedTxs)
		add(KindRun, report.QuarantinedRuns)
		add(KindAgent, report.QuarantinedAgents)
		if err := a.rel.UpsertQuarantines(ctx, qrows); err != nil {
			return nil, err
		}
		return report, nil
	}
	var report *QuarantineReport
	err := a.mutate(context.Background(), func(ps *persistedState) (err error) {
		report, err = computeQuarantine(ps, kind, target, reason, lim)
		return err
	})
	if err != nil {
		return nil, err
	}
	return report, nil
}

// computeQuarantine walks the provenance graph and, only when the whole walk
// succeeded, records the cut in ps.
func computeQuarantine(ps *persistedState, kind Kind, target, reason string, lim Limits) (*QuarantineReport, error) {
	children := make(map[string][]string)
	for _, n := range ps.Nodes {
		if n.ParentRunID != "" {
			children[n.ParentRunID] = append(children[n.ParentRunID], n.RunID)
		}
	}
	if kind == "" {
		kind = resolveKind(ps, target)
	}
	runs, agents, txs := map[string]bool{}, map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	var queue []string
	visit := func(id string) error {
		if seen[id] {
			return nil
		}
		seen[id] = true
		ok, err := lim.run(id)
		if err != nil || !ok {
			return err
		}
		runs[id] = true
		queue = append(queue, id)
		if agent := ps.Nodes[id].AgentID; agent != "" && agent != wildcard && !agents[agent] {
			if ok, err = lim.agent(agent); err != nil {
				return err
			}
			if ok {
				agents[agent] = true
			}
		}
		return nil
	}
	switch kind {
	case KindAll:
		target = wildcard
		agents[wildcard] = true
	case KindRun:
		if err := visit(target); err != nil {
			return nil, err
		}
	case KindTx, KindAgent:
		if kind == KindAgent && target == wildcard {
			return nil, errors.New("an agent named \"*\" cannot be quarantined: \"*\" is the wildcard for every agent")
		}
		if kind == KindTx {
			txs[target] = true
		} else {
			agents[target] = true
		}
		for _, n := range ps.Nodes {
			if (kind == KindTx && n.TxID == target) || (kind == KindAgent && n.AgentID == target) {
				if err := visit(n.RunID); err != nil {
					return nil, err
				}
			}
		}
	default:
		return nil, fmt.Errorf("unknown quarantine kind %q", kind)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, child := range children[cur] {
			if err := visit(child); err != nil {
				return nil, err
			}
		}
	}
	record := func(set map[string]bool, into map[string]string) []string {
		var ids []string
		for id := range set {
			into[id] = reason
			ids = append(ids, id)
		}
		sort.Strings(ids)
		return ids
	}
	return &QuarantineReport{
		Target:            target,
		Reason:            reason,
		QuarantinedAgents: record(agents, ps.QuarantinedAgents),
		QuarantinedRuns:   record(runs, ps.QuarantinedRuns),
		QuarantinedTxs:    record(txs, ps.QuarantinedTxs),
		QuarantinedAt:     time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	}, nil
}

// Subject names what an operation acts as. Each ID is compared only with
// quarantines of its own kind, so a saga and a run with equal IDs never fence
// each other. Empty fields are not checked.
type Subject struct {
	AgentID, ParentRunID, RunID, TxID string
}

// CheckAllowed is Check for an ID that may be a run or a transaction: it is
// compared with both. Use Check when the kind is known.
func (a *Airlock) CheckAllowed(agentID, parentRunID, txOrRunID string) error {
	return a.Check(Subject{AgentID: agentID, ParentRunID: parentRunID, RunID: txOrRunID, TxID: txOrRunID})
}

// Check fails closed with ErrQuarantined if every agent ("*") or the
// subject's agent, parent run, run or transaction is quarantined. A run whose
// parent is quarantined is recorded as quarantined too.
func (a *Airlock) Check(sub Subject) error {
	return a.CheckContext(context.Background(), sub)
}

// CheckContext is Check for work that ctx bounds.
func (a *Airlock) CheckContext(ctx context.Context, sub Subject) error {
	aid, prid := strings.TrimSpace(sub.AgentID), strings.TrimSpace(sub.ParentRunID)
	rid, txid := strings.TrimSpace(sub.RunID), strings.TrimSpace(sub.TxID)
	if a.rel != nil {
		if err := a.ensureLegacyMigrated(ctx); err != nil {
			return fmt.Errorf("%w: airlock state error: %v", ErrQuarantined, err)
		}
		candidates := []string{"agent:*"}
		if aid != "" {
			candidates = append(candidates, "agent:"+aid)
		}
		if prid != "" {
			candidates = append(candidates, "run:"+prid)
		}
		if rid != "" {
			candidates = append(candidates, "run:"+rid)
		}
		if txid != "" {
			candidates = append(candidates, "tx:"+txid)
		}
		hit, reason, bad, err := a.rel.IsAnyQuarantined(ctx, candidates)
		if err != nil {
			return fmt.Errorf("%w: airlock state error: %v", ErrQuarantined, err)
		}
		if bad {
			refusal := fmt.Errorf("%w: %s is quarantined (%s)", ErrQuarantined, hit, reason)
			if prid != "" && hit == "run:"+prid && rid != "" {
				err := a.rel.UpsertQuarantines(ctx, []store.QuarantineRow{{
					TargetID:      "run:" + rid,
					Kind:          "run",
					Reason:        "descendant of quarantined run " + prid,
					QuarantinedAt: time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
					Active:        true,
				}})
				return notRecorded(refusal, rid, err)
			}
			return refusal
		}
		return nil
	}
	ps, err := a.loadReadOnly()
	if err != nil {
		return fmt.Errorf("%w: airlock state error: %v", ErrQuarantined, err)
	}
	if reason, global := ps.QuarantinedAgents["*"]; global {
		return fmt.Errorf("%w: global quarantine (*) active (%s)", ErrQuarantined, reason)
	}
	if reason, bad := ps.QuarantinedAgents[aid]; bad {
		return fmt.Errorf("%w: agent %q is quarantined (%s)", ErrQuarantined, aid, reason)
	}
	if reason, bad := ps.QuarantinedRuns[prid]; bad {
		refusal := fmt.Errorf("%w: parent_run_id %q is quarantined (%s)", ErrQuarantined, prid, reason)
		if rid != "" {
			return notRecorded(refusal, rid, a.mutate(context.Background(), func(s *persistedState) error {
				s.QuarantinedRuns[rid] = "descendant of quarantined run " + prid
				return nil
			}))
		}
		return refusal
	}
	if reason, bad := ps.QuarantinedRuns[rid]; bad {
		return fmt.Errorf("%w: run %q is quarantined (%s)", ErrQuarantined, rid, reason)
	}
	if reason, bad := ps.QuarantinedTxs[txid]; bad {
		return fmt.Errorf("%w: tx %q is quarantined (%s)", ErrQuarantined, txid, reason)
	}
	return nil
}

// notRecorded adds to the refusal of a run that its own quarantine could not be
// stored. The run is refused either way, but its descendants are not fenced yet.
func notRecorded(refusal error, run string, err error) error {
	if err == nil {
		return refusal
	}
	return fmt.Errorf("%w; the quarantine of run %s itself is not recorded: %w", refusal, run, err)
}

// Status returns all currently quarantined agents and runs. Without an answer of the
// store nobody knows them, which is not the same as none.
func (a *Airlock) Status() (agents map[string]string, runs map[string]string, _ error) {
	ps, err := a.loadReadOnly()
	if err != nil {
		return nil, nil, fmt.Errorf("read the quarantines: %w", err)
	}
	return ps.QuarantinedAgents, ps.QuarantinedRuns, nil
}
