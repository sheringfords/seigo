package airlock

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var ErrQuarantined = errors.New("operation blocked by airlock quarantine")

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
	QuarantinedAt     string   `json:"quarantined_at"`
}

type persistedState struct {
	Nodes             map[string]ProvenanceNode `json:"nodes"`
	QuarantinedAgents map[string]string         `json:"quarantined_agents"`
	QuarantinedRuns   map[string]string         `json:"quarantined_runs"`
}

// Airlock tracks swarm provenance DAG edges and performs surgical Fence-then-Prune
// quarantine over tainted workers and their downstream subgraphs without disturbing
// unrelated healthy swarm branches.
type Airlock struct {
	mu                sync.Mutex
	nodes             map[string]ProvenanceNode
	children          map[string][]string // parentRunID -> []childRunID
	agentRuns         map[string][]string // agentID -> []runID
	quarantinedAgents map[string]string   // agentID -> reason
	quarantinedRuns   map[string]string   // runID -> reason
	stateFile         string
}

// New constructs an Airlock, optionally persisting state to <stateDir>/airlock.json.
func New(stateDir string) (*Airlock, error) {
	a := &Airlock{
		nodes:             make(map[string]ProvenanceNode),
		children:          make(map[string][]string),
		agentRuns:         make(map[string][]string),
		quarantinedAgents: make(map[string]string),
		quarantinedRuns:   make(map[string]string),
	}
	if strings.TrimSpace(stateDir) != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return nil, err
		}
		a.stateFile = filepath.Join(stateDir, "airlock.json")
		if data, err := os.ReadFile(a.stateFile); err == nil && len(data) > 0 {
			var ps persistedState
			if err := json.Unmarshal(data, &ps); err == nil {
				if ps.Nodes != nil {
					a.nodes = ps.Nodes
				}
				if ps.QuarantinedAgents != nil {
					a.quarantinedAgents = ps.QuarantinedAgents
				}
				if ps.QuarantinedRuns != nil {
					a.quarantinedRuns = ps.QuarantinedRuns
				}
				for _, n := range a.nodes {
					if n.ParentRunID != "" {
						a.children[n.ParentRunID] = append(a.children[n.ParentRunID], n.RunID)
					}
					if n.AgentID != "" {
						a.agentRuns[n.AgentID] = append(a.agentRuns[n.AgentID], n.RunID)
					}
				}
			}
		}
	}
	return a, nil
}

func (a *Airlock) saveLocked() error {
	if a.stateFile == "" {
		return nil
	}
	b, err := json.MarshalIndent(persistedState{
		Nodes:             a.nodes,
		QuarantinedAgents: a.quarantinedAgents,
		QuarantinedRuns:   a.quarantinedRuns,
	}, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.stateFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, a.stateFile)
}

// RecordProvenance registers a swarm run's provenance edges (agent_id, parent_run_id, tx_id).
func (a *Airlock) RecordProvenance(runID, agentID, parentRunID, txID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	runID = strings.TrimSpace(runID)
	agentID = strings.TrimSpace(agentID)
	parentRunID = strings.TrimSpace(parentRunID)
	if runID == "" {
		return errors.New("run_id is required")
	}
	if _, exists := a.nodes[runID]; exists {
		return nil
	}
	a.nodes[runID] = ProvenanceNode{
		RunID:       runID,
		AgentID:     agentID,
		ParentRunID: parentRunID,
		TxID:        strings.TrimSpace(txID),
		RecordedAt:  time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	}
	if parentRunID != "" {
		a.children[parentRunID] = append(a.children[parentRunID], runID)
	}
	if agentID != "" {
		a.agentRuns[agentID] = append(a.agentRuns[agentID], runID)
	}
	return a.saveLocked()
}

// Quarantine performs a surgical Fence-then-Prune cut starting at target (either
// an agent_id or a run_id), fencing ONLY the tainted worker and its reachable
// downstream provenance subgraph while leaving healthy unrelated branches intact.
func (a *Airlock) Quarantine(target, reason string) (*QuarantineReport, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	target = strings.TrimSpace(target)
	if target == "" {
		return nil, errors.New("quarantine target (agent_id or run_id) is required")
	}
	if strings.TrimSpace(reason) == "" {
		reason = "quarantined by operator/airlock"
	}

	var queue []string
	taintedRuns := make(map[string]bool)
	taintedAgents := make(map[string]bool)

	// Determine whether target is a known run_id or an agent_id (or both).
	if node, isRun := a.nodes[target]; isRun {
		taintedRuns[node.RunID] = true
		queue = append(queue, node.RunID)
		if node.AgentID != "" {
			taintedAgents[node.AgentID] = true
		}
	} else {
		// Treat as agent_id even if it hasn't emitted runs yet (pre-emptive fence).
		taintedAgents[target] = true
		for _, rid := range a.agentRuns[target] {
			if !taintedRuns[rid] {
				taintedRuns[rid] = true
				queue = append(queue, rid)
			}
		}
	}

	// BFS along directed downstream provenance edges (parent_run_id -> child_run_id).
	for len(queue) > 0 {
		curr := queue[0]
		queue = queue[1:]
		for _, childRunID := range a.children[curr] {
			if !taintedRuns[childRunID] {
				taintedRuns[childRunID] = true
				queue = append(queue, childRunID)
				if childNode, ok := a.nodes[childRunID]; ok && childNode.AgentID != "" {
					taintedAgents[childNode.AgentID] = true
				}
			}
		}
	}

	var runsOut []string
	for rid := range taintedRuns {
		a.quarantinedRuns[rid] = reason
		runsOut = append(runsOut, rid)
	}
	var agentsOut []string
	for aid := range taintedAgents {
		a.quarantinedAgents[aid] = reason
		agentsOut = append(agentsOut, aid)
	}
	sort.Strings(runsOut)
	sort.Strings(agentsOut)

	if err := a.saveLocked(); err != nil {
		return nil, err
	}
	return &QuarantineReport{
		Target:            target,
		Reason:            reason,
		QuarantinedAgents: agentsOut,
		QuarantinedRuns:   runsOut,
		QuarantinedAt:     time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
	}, nil
}

// CheckAllowed fails closed with ErrQuarantined if the agent, parent run, or run
// lies inside a quarantined provenance subgraph. Healthy branches return nil.
func (a *Airlock) CheckAllowed(agentID, parentRunID, runID string) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if reason, bad := a.quarantinedAgents[strings.TrimSpace(agentID)]; bad {
		return fmt.Errorf("%w: agent %q is quarantined (%s)", ErrQuarantined, agentID, reason)
	}
	if reason, bad := a.quarantinedRuns[strings.TrimSpace(parentRunID)]; bad {
		// Transitive containment: a child spawned from a quarantined parent is also fenced.
		if rid := strings.TrimSpace(runID); rid != "" {
			a.quarantinedRuns[rid] = "descendant of quarantined run " + parentRunID
		}
		return fmt.Errorf("%w: parent_run_id %q is quarantined (%s)", ErrQuarantined, parentRunID, reason)
	}
	if reason, bad := a.quarantinedRuns[strings.TrimSpace(runID)]; bad {
		return fmt.Errorf("%w: run %q is quarantined (%s)", ErrQuarantined, runID, reason)
	}
	return nil
}

// Status returns all currently quarantined agents and runs.
func (a *Airlock) Status() (agents map[string]string, runs map[string]string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	agents = make(map[string]string, len(a.quarantinedAgents))
	for k, v := range a.quarantinedAgents {
		agents[k] = v
	}
	runs = make(map[string]string, len(a.quarantinedRuns))
	for k, v := range a.quarantinedRuns {
		runs[k] = v
	}
	return agents, runs
}
