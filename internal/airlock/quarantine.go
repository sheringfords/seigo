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
		_ = a.be.UpdateKV(ctx, kvNamespace, kvStateKey, func(_ []byte, _ bool) ([]byte, error) { return nil, nil })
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
		if data, err := os.ReadFile(a.stateFile); err == nil && len(data) > 0 {
			var ps persistedState
			if err := json.Unmarshal(data, &ps); err == nil {
				normalizeState(&ps)
				a.state = &ps
			}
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

func (a *Airlock) mutate(fn func(ps *persistedState) error) error {
	if a.be != nil {
		return a.be.UpdateKV(context.Background(), kvNamespace, kvStateKey, func(cur []byte, exists bool) ([]byte, error) {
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
		tmp := a.stateFile + ".tmp"
		if err := os.WriteFile(tmp, b, 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, a.stateFile)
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
	runID = strings.TrimSpace(runID)
	agentID = strings.TrimSpace(agentID)
	parentRunID = strings.TrimSpace(parentRunID)
	if runID == "" {
		return errors.New("run_id is required")
	}
	if a.rel != nil {
		ctx := context.Background()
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
	return a.mutate(func(ps *persistedState) error {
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

// Quarantine performs a surgical Fence-then-Prune cut starting at target (either
// an agent_id or a run_id), fencing ONLY the tainted worker and its reachable
// downstream provenance subgraph while leaving healthy unrelated branches intact.
func (a *Airlock) Quarantine(target, reason string) (*QuarantineReport, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("quarantine target (agent_id or run_id) is required")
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
		report := computeQuarantine(ps, target, reason)
		var qrows []store.QuarantineRow
		for _, aid := range report.QuarantinedAgents {
			qrows = append(qrows, store.QuarantineRow{TargetID: "agent:" + aid, Kind: "agent", Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
		}
		for _, rid := range report.QuarantinedRuns {
			qrows = append(qrows, store.QuarantineRow{TargetID: "run:" + rid, Kind: "run", Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
		}
		for _, tid := range report.QuarantinedTxs {
			qrows = append(qrows, store.QuarantineRow{TargetID: "tx:" + tid, Kind: "tx", Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
		}
		if err := a.rel.UpsertQuarantines(ctx, qrows); err != nil {
			return nil, err
		}
		return &report, nil
	}

	var report QuarantineReport
	err := a.mutate(func(ps *persistedState) error {
		report = computeQuarantine(ps, target, reason)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &report, nil
}

func computeQuarantine(ps *persistedState, target, reason string) QuarantineReport {
	children := make(map[string][]string)
	agentRuns := make(map[string][]string)
	txRuns := make(map[string][]string)
	for _, n := range ps.Nodes {
		if n.ParentRunID != "" {
			children[n.ParentRunID] = append(children[n.ParentRunID], n.RunID)
		}
		if n.AgentID != "" {
			agentRuns[n.AgentID] = append(agentRuns[n.AgentID], n.RunID)
		}
		if n.TxID != "" {
			txRuns[n.TxID] = append(txRuns[n.TxID], n.RunID)
		}
	}

	var queue []string
	taintedRuns := make(map[string]bool)
	taintedAgents := make(map[string]bool)
	taintedTxs := make(map[string]bool)

	if node, isRun := ps.Nodes[target]; isRun {
		taintedRuns[node.RunID] = true
		queue = append(queue, node.RunID)
		if node.AgentID != "" {
			taintedAgents[node.AgentID] = true
		}
	} else if runsForTx, isTx := txRuns[target]; isTx || strings.HasPrefix(target, "tx:") || strings.HasPrefix(target, "tx_") {
		taintedTxs[target] = true
		for _, rid := range runsForTx {
			if !taintedRuns[rid] {
				taintedRuns[rid] = true
				queue = append(queue, rid)
				if n, ok := ps.Nodes[rid]; ok && n.AgentID != "" {
					taintedAgents[n.AgentID] = true
				}
			}
		}
	} else {
		taintedAgents[target] = true
		for _, rid := range agentRuns[target] {
			if !taintedRuns[rid] {
				taintedRuns[rid] = true
				queue = append(queue, rid)
			}
		}
	}

	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, childRunID := range children[curr] {
			if !taintedRuns[childRunID] {
				taintedRuns[childRunID] = true
				queue = append(queue, childRunID)
				if childNode, ok := ps.Nodes[childRunID]; ok && childNode.AgentID != "" {
					taintedAgents[childNode.AgentID] = true
				}
			}
		}
	}

	var runsOut []string
	for rid := range taintedRuns {
		ps.QuarantinedRuns[rid] = reason
		runsOut = append(runsOut, rid)
	}
	var agentsOut []string
	for aid := range taintedAgents {
		ps.QuarantinedAgents[aid] = reason
		agentsOut = append(agentsOut, aid)
	}
	var txsOut []string
	for tid := range taintedTxs {
		ps.QuarantinedTxs[tid] = reason
		txsOut = append(txsOut, tid)
	}
	sort.Strings(runsOut)
	sort.Strings(agentsOut)
	sort.Strings(txsOut)

	return QuarantineReport{
		Target:            target,
		Reason:            reason,
		QuarantinedAgents: agentsOut,
		QuarantinedRuns:   runsOut,
		QuarantinedTxs:    txsOut,
		QuarantinedAt:     time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
}

// QuarantineTx explicitly quarantines a transaction ID (including unprefixed unseen tx IDs
// like "payroll-batch-7") along with any recorded runs/agents belonging to that tx and their
// downstream provenance subgraphs.
func (a *Airlock) QuarantineTx(txID, reason string) (*QuarantineReport, error) {
	tid := strings.TrimSpace(txID)
	if tid == "" {
		return nil, errors.New("tx_id is required")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "tx quarantined by operator/airlock"
	}
	if a.rel != nil {
		ctx := context.Background()
		ps, err := a.loadRelationalState(ctx)
		if err != nil {
			return nil, err
		}
		report := computeQuarantineTx(ps, tid, reason)
		var qrows []store.QuarantineRow
		qrows = append(qrows, store.QuarantineRow{TargetID: "tx:" + tid, Kind: "tx", Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
		for _, rid := range report.QuarantinedRuns {
			qrows = append(qrows, store.QuarantineRow{TargetID: "run:" + rid, Kind: "run", Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
		}
		for _, aid := range report.QuarantinedAgents {
			qrows = append(qrows, store.QuarantineRow{TargetID: "agent:" + aid, Kind: "agent", Reason: reason, QuarantinedAt: report.QuarantinedAt, Active: true})
		}
		if err := a.rel.UpsertQuarantines(ctx, qrows); err != nil {
			return nil, err
		}
		return &report, nil
	}
	var report QuarantineReport
	err := a.mutate(func(ps *persistedState) error {
		report = computeQuarantineTx(ps, tid, reason)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &report, nil
}

func computeQuarantineTx(ps *persistedState, tid, reason string) QuarantineReport {
	children := make(map[string][]string)
	var queue []string
	taintedRuns := make(map[string]bool)
	taintedAgents := make(map[string]bool)
	for _, n := range ps.Nodes {
		if n.ParentRunID != "" {
			children[n.ParentRunID] = append(children[n.ParentRunID], n.RunID)
		}
		if n.TxID == tid {
			taintedRuns[n.RunID] = true
			queue = append(queue, n.RunID)
			if n.AgentID != "" {
				taintedAgents[n.AgentID] = true
			}
		}
	}
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, childRunID := range children[curr] {
			if !taintedRuns[childRunID] {
				taintedRuns[childRunID] = true
				queue = append(queue, childRunID)
				if childNode, ok := ps.Nodes[childRunID]; ok && childNode.AgentID != "" {
					taintedAgents[childNode.AgentID] = true
				}
			}
		}
	}
	ps.QuarantinedTxs[tid] = reason
	var runsOut, agentsOut []string
	for rid := range taintedRuns {
		ps.QuarantinedRuns[rid] = reason
		runsOut = append(runsOut, rid)
	}
	for aid := range taintedAgents {
		ps.QuarantinedAgents[aid] = reason
		agentsOut = append(agentsOut, aid)
	}
	sort.Strings(runsOut)
	sort.Strings(agentsOut)
	return QuarantineReport{
		Target:            tid,
		Reason:            reason,
		QuarantinedAgents: agentsOut,
		QuarantinedRuns:   runsOut,
		QuarantinedTxs:    []string{tid},
		QuarantinedAt:     time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
}

// CheckAllowed fails closed with ErrQuarantined if global wildcard ("*"),
// the agent, parent run, run ID, or tx ID lies inside a quarantined provenance
// subgraph. Healthy branches return nil.
func (a *Airlock) CheckAllowed(agentID, parentRunID, txOrRunID string) error {
	if a.rel != nil {
		ctx := context.Background()
		if err := a.ensureLegacyMigrated(ctx); err != nil {
			return fmt.Errorf("%w: airlock state error: %v", ErrQuarantined, err)
		}
		aid := strings.TrimSpace(agentID)
		prid := strings.TrimSpace(parentRunID)
		id := strings.TrimSpace(txOrRunID)
		candidates := []string{"agent:*"}
		if aid != "" {
			candidates = append(candidates, "agent:"+aid)
		}
		if prid != "" {
			candidates = append(candidates, "run:"+prid)
		}
		if id != "" {
			candidates = append(candidates, "run:"+id, "tx:"+id)
		}
		hit, reason, bad, err := a.rel.IsAnyQuarantined(ctx, candidates)
		if err != nil {
			return fmt.Errorf("%w: airlock state error: %v", ErrQuarantined, err)
		}
		if bad {
			if prid != "" && hit == "run:"+prid && id != "" {
				_ = a.rel.UpsertQuarantines(ctx, []store.QuarantineRow{{
					TargetID:      "run:" + id,
					Kind:          "run",
					Reason:        "descendant of quarantined run " + parentRunID,
					QuarantinedAt: time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
					Active:        true,
				}})
			}
			return fmt.Errorf("%w: %s is quarantined (%s)", ErrQuarantined, hit, reason)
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
	if reason, bad := ps.QuarantinedAgents[strings.TrimSpace(agentID)]; bad {
		return fmt.Errorf("%w: agent %q is quarantined (%s)", ErrQuarantined, agentID, reason)
	}
	if reason, bad := ps.QuarantinedRuns[strings.TrimSpace(parentRunID)]; bad {
		if rid := strings.TrimSpace(txOrRunID); rid != "" {
			_ = a.mutate(func(s *persistedState) error {
				s.QuarantinedRuns[rid] = "descendant of quarantined run " + parentRunID
				return nil
			})
		}
		return fmt.Errorf("%w: parent_run_id %q is quarantined (%s)", ErrQuarantined, parentRunID, reason)
	}
	id := strings.TrimSpace(txOrRunID)
	if id != "" {
		if reason, bad := ps.QuarantinedRuns[id]; bad {
			return fmt.Errorf("%w: run %q is quarantined (%s)", ErrQuarantined, id, reason)
		}
		if reason, bad := ps.QuarantinedTxs[id]; bad {
			return fmt.Errorf("%w: tx %q is quarantined (%s)", ErrQuarantined, id, reason)
		}
	}
	return nil
}

// Status returns all currently quarantined agents and runs.
func (a *Airlock) Status() (agents map[string]string, runs map[string]string) {
	ps, err := a.loadReadOnly()
	if err != nil {
		return map[string]string{}, map[string]string{}
	}
	return ps.QuarantinedAgents, ps.QuarantinedRuns
}
