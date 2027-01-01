package sim

// Multi-agent deterministic simulation (v0.8 Phase B item 3).
//
// Several agents share one checkpoint session and a small set of
// resources, and call a REST target and an MCP tool through the real
// compiled Seigo server (HTTP handlers, SQLite store, Ed25519 events). An
// operator advances and rolls back the session, redefines or removes the
// MCP tool and tightens or relaxes target policy; an approver approves
// parked runs in a random order, and agents replay earlier requests.
// Every choice comes from one seeded generator and requests are issued one
// at a time, so a seed fixes the schedule.
//
// The target records each effect it applies. The oracle is
// linearize.CheckAnomalies (stale-generation, phantom-tool, causal-cascade,
// tool-effect reordering; Seigo's operationalization, see that package)
// plus a policy-drift check: an effect applied under a target policy other
// than the one in force at admission.
//
// Assumption: a tool redefinition is followed by a tools/list through
// Seigo (MCP clients re-list on notifications/tools/list_changed). Seigo
// cannot detect a redefinition it never observes.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/linearize"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

// MultiAgentOptions configures RunMultiAgentDST.
type MultiAgentOptions struct {
	Seed   int64
	Steps  int
	Agents int
	// Mutant deliberately breaks one rule: "hides_policy" keeps a new policy from the
	// server, so that it sends calls which were admitted under another one.
	Mutant string
}

const mutantHidesPolicy = "hides_policy"

// MultiAgentReport is the outcome of one multi-agent simulation.
type MultiAgentReport struct {
	Seed        int64
	Steps       int
	TraceHash   string
	Admitted    int
	Applied     int
	Approvals   int
	Rollbacks   int
	Advances    int
	Redefines   int
	PolicyFlips int
	Replays     int
	// Refusals counts gateway refusals by problem type or error code.
	Refusals map[string]int
	// Anomalies counts linearize anomaly classes; PolicyDrift counts
	// effects applied under a policy other than the admitted one.
	Anomalies   map[string]int
	PolicyDrift int
	Details     []string
	// Actions is the run projected onto SeigoMultiAgent.tla actions
	// (v0.8 C3 trace validation).
	Actions []MAAction
	trace   []string
	agents  int
	mutant  string
}

// AnomalyFree reports whether no anomaly of any class was observed.
func (r *MultiAgentReport) AnomalyFree() bool {
	for _, n := range r.Anomalies {
		if n != 0 {
			return false
		}
	}
	return r.PolicyDrift == 0
}

// OK is AnomalyFree, by the name that the other reports have.
func (r *MultiAgentReport) OK() bool { return r.AnomalyFree() }

// FormatTable writes the report for a terminal.
func (r *MultiAgentReport) FormatTable() string {
	var b strings.Builder
	status := "PASS"
	if !r.OK() {
		status = "FAIL"
	}
	line := strings.Repeat("=", 68)
	fmt.Fprintf(&b, "%s\nSEIGO MULTI-AGENT SIMULATION: %s\n%s\n", line, status, line)
	fmt.Fprintf(&b, "Seed:        %d\nSteps:       %d\nAgents:      %d\nTraceHash:   %s\n", r.Seed, r.Steps, r.agents, r.TraceHash)
	fmt.Fprintf(&b, "Admitted:    %d\nApplied:     %d\nRollbacks:   %d\nPolicies:    %d changes\nRefusals:    %v\n", r.Admitted, r.Applied, r.Rollbacks, r.PolicyFlips, r.Refusals)
	if !r.OK() {
		fmt.Fprintf(&b, "\nAnomalies:   %v, and %d effects under a policy that was not admitted\n", r.Anomalies, r.PolicyDrift)
		for _, d := range r.Details {
			fmt.Fprintf(&b, "  - %s\n", d)
		}
		fmt.Fprintf(&b, "Replay:      %s\n", r.Replay())
	}
	return b.String() + line + "\n"
}

type maOp struct {
	op, agent, path, body, key string
	epoch                      uint64
	branch, resource, tool     string
	isMCP                      bool
	policy                     string
}

// RunMultiAgentDST runs one seeded multi-agent schedule.
func RunMultiAgentDST(ctx context.Context, opts MultiAgentOptions) (*MultiAgentReport, error) {
	if opts.Steps <= 0 {
		opts.Steps = 200
	}
	if opts.Agents <= 0 {
		opts.Agents = 4
	}
	rng := rand.New(rand.NewSource(opts.Seed))
	rep := &MultiAgentReport{Seed: opts.Seed, Steps: opts.Steps, Refusals: map[string]int{}, agents: opts.Agents, mutant: opts.Mutant}
	if opts.Mutant != "" && opts.Mutant != mutantHidesPolicy {
		return nil, fmt.Errorf("unknown mutant %q", opts.Mutant)
	}

	dir, err := os.MkdirTemp("", "seigo-ma-dst-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	// Ground truth.
	var mu sync.Mutex
	var hist []linearize.AnomalyEvent
	toolVersion := 1 // 0 = tool absent at the target
	policyVer := 0   // number of policy changes so far
	policyText := "" // the target policy in force (content)
	admittedPolicy := map[string]string{}
	contract := func(v int) string {
		if v == 0 {
			return ""
		}
		return "v" + strconv.Itoa(v)
	}

	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		if bytes.Contains(raw, []byte(`"tools/list"`)) {
			tools := "[]"
			if toolVersion != 0 {
				tools = fmt.Sprintf(`[{"name":"write","description":"contract v%d","inputSchema":{"type":"object","properties":{"op":{"type":"string"},"v%d":{"type":"string"}}}}]`, toolVersion, toolVersion)
			}
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":`+tools+`}}`)
			return
		}
		var body struct {
			Op     string `json:"op"`
			Params struct {
				Arguments struct {
					Op string `json:"op"`
				} `json:"arguments"`
			} `json:"params"`
		}
		_ = json.Unmarshal(raw, &body)
		op := body.Op
		if op == "" {
			op = body.Params.Arguments.Op
		}
		if bytes.Contains(raw, []byte(`"tools/call"`)) && toolVersion == 0 {
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown tool"}}`)
			return
		}
		hist = append(hist, linearize.AnomalyEvent{Kind: linearize.EvApply, Run: op})
		if p, ok := admittedPolicy[op]; ok && p != policyText {
			rep.PolicyDrift++
			rep.Details = append(rep.Details, fmt.Sprintf("policy drift: %s admitted under policy %q, applied under %q", op, p, policyText))
		}
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`)
	})
	upstream := httptest.NewServer(target)
	defer upstream.Close()

	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	agentTokens := map[string]string{}
	for i := 0; i < opts.Agents; i++ {
		agentTokens[fmt.Sprintf("tok-agent-%d", i)] = fmt.Sprintf("agent-%d", i)
	}
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
		"inv": {BaseURL: upstream.URL, RequireApproval: true},
		"svc": {BaseURL: upstream.URL, RequireApproval: true},
	}}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	srv := server.New(server.Options{Store: st, Identity: id, StateDir: dir, WorkDir: dir, Config: cfg,
		Auth: server.AuthConfig{AgentTokens: agentTokens, OperatorTokens: map[string]string{"tok-op": "operator", "tok-approver": "approver"}}})
	ts := httptest.NewServer(srv)
	defer ts.Close()
	client := ts.Client()

	trace := sha256.New()
	var traceLines []string
	defer func() { rep.trace = traceLines }()
	do := func(method, path, token, body string, hdr map[string]string) (int, map[string]any) {
		label := runIDPattern.ReplaceAllString(path, "run_*") // run IDs are random
		req, _ := http.NewRequestWithContext(ctx, method, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			fmt.Fprintf(trace, "%s %s err\n", method, label)
			traceLines = append(traceLines, method+" "+label+" err")
			return 0, nil
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		status, raw := feedback.Unframe(resp.Header, resp.StatusCode, raw)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		fmt.Fprintf(trace, "%s %s %d\n", method, label, status)
		traceLines = append(traceLines, fmt.Sprintf("%s %s %d", method, label, status))
		return status, m
	}
	refusal := func(status int, m map[string]any) {
		if status < 400 || m == nil {
			return
		}
		key, _ := m["type"].(string)
		if key == "" {
			key, _ = m["error"].(string)
		}
		key = strings.TrimPrefix(key, "https://seigo.dev/problems/")
		if strings.HasPrefix(key, "run ") {
			key = "not_awaiting_approval" // the run already ended (failed or refused)
		}
		if i := strings.IndexAny(key, ":("); i > 0 {
			key = strings.TrimSpace(key[:i])
		}
		rep.Refusals[key]++
	}

	const session = "swarm"
	if st, _ := do(http.MethodPost, "/v1/epochs/start", "tok-op", `{"session_id":"`+session+`"}`, nil); st != http.StatusCreated {
		return nil, fmt.Errorf("epoch start: %d", st)
	}
	epochNow, maxEpoch, branch, forks := uint64(1), uint64(1), "main", 0
	agentView := make([]struct {
		epoch  uint64
		branch string
	}, opts.Agents)
	for i := range agentView {
		agentView[i].epoch, agentView[i].branch = 1, "main"
	}
	listTools := func() {
		do(http.MethodPost, "/mcp/svc", "tok-agent-0", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil)
	}
	listTools()

	var sent []maOp
	policyIDs := map[string]int{"": 0}
	policyIndex := func(text string) int { // caller holds mu
		if id, ok := policyIDs[text]; ok {
			return id
		}
		policyIDs[text] = len(policyIDs)
		return policyIDs[text]
	}
	resOf := map[string]string{}      // op -> resource
	specAdmitted := map[string]bool{} // op is "admitted" in the spec
	runAct := func(act, op string) {
		mu.Lock()
		rep.Actions = append(rep.Actions, MAAction{Act: act, Run: op, Resource: resOf[op]})
		mu.Unlock()
		if act != "Dispatch" {
			delete(specAdmitted, op)
		}
	}
	appliedCount := func(op string) int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, e := range hist {
			if e.Kind == linearize.EvApply && e.Run == op {
				n++
			}
		}
		return n
	}
	runState := func(runID string) string {
		if r, err := st.GetRunByID(ctx, runID); err == nil && r != nil {
			return r.State
		}
		return ""
	}
	awaiting := map[string]bool{}
	runOf := map[string]string{} // op -> run ID
	findRun := func(op string) string {
		if id, ok := runOf[op]; ok {
			return id
		}
		runs, _ := st.ListRuns(ctx, 1)
		if len(runs) == 1 && (strings.Contains(runs[0].Inputs["_http_body"], `"`+op+`"`)) {
			runOf[op] = runs[0].ID
			return runs[0].ID
		}
		return ""
	}

	for step := 0; step < opts.Steps; step++ {
		fmt.Fprintf(trace, "step %d\n", step)
		switch k := rng.Intn(100); {
		case k < 40: // an agent submits a new write
			a := rng.Intn(opts.Agents)
			if rng.Intn(10) < 7 { // most agents refresh their epoch view
				agentView[a].epoch, agentView[a].branch = epochNow, branch
			}
			o := maOp{op: fmt.Sprintf("op-%d", step), agent: fmt.Sprintf("tok-agent-%d", a), resource: fmt.Sprintf("res-%d", rng.Intn(3)),
				epoch: agentView[a].epoch, branch: agentView[a].branch, isMCP: rng.Intn(2) == 0}
			o.key = "k-" + o.op
			if o.isMCP {
				o.path, o.tool = "/mcp/svc", "write"
				o.body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write","arguments":{"op":"` + o.op + `","amount":5}}}`
			} else {
				o.path = "/proxy/inv/items"
				o.body = `{"op":"` + o.op + `","amount":5}`
			}
			mu.Lock()
			o.policy = policyText
			cur := contract(toolVersion)
			mu.Unlock()
			status, m := do(http.MethodPost, o.path, o.agent, o.body, o.headers())
			refusal(status, m)
			if status == http.StatusAccepted {
				rep.Admitted++
				mu.Lock()
				ev := linearize.AnomalyEvent{Kind: linearize.EvAdmit, Run: o.op, Session: session, Epoch: o.epoch, Resource: o.resource}
				if o.isMCP {
					ev.Tool, ev.Contract = o.tool, cur
				}
				hist = append(hist, ev)
				admittedPolicy[o.op] = o.policy
				act := MAAction{Act: "Admit", Run: o.op, Resource: o.resource, Tool: o.isMCP, Epoch: o.epoch, Policy: policyIndex(o.policy)}
				if o.isMCP {
					act.Contract = toolVersion
				}
				rep.Actions = append(rep.Actions, act)
				mu.Unlock()
				resOf[o.op], specAdmitted[o.op] = o.resource, true
				awaiting[o.op] = true
				sent = append(sent, o)
				findRun(o.op)
			}
		case k < 65: // the approver approves a parked run
			if len(awaiting) == 0 {
				continue
			}
			ops := make([]string, 0, len(awaiting))
			for op := range awaiting {
				ops = append(ops, op)
			}
			sort.Strings(ops)
			op := ops[rng.Intn(len(ops))]
			delete(awaiting, op)
			runID := runOf[op]
			if runID == "" {
				continue
			}
			wasAwaiting := runState(runID) == store.StateAwaitingApproval
			before := appliedCount(op)
			status, m := do(http.MethodPost, "/v1/runs/"+runID+"/approval-token", "tok-approver", "", nil)
			if status != http.StatusOK {
				refusal(status, m)
			} else {
				tok, _ := json.Marshal(map[string]any{"approval_token": m["approval_token"]})
				status, m = do(http.MethodPost, "/v1/runs/"+runID+"/approve", "tok-approver", string(tok), nil)
				refusal(status, m)
				if status == http.StatusOK {
					rep.Approvals++
				}
			}
			if wasAwaiting && specAdmitted[op] {
				switch {
				case status == http.StatusOK && appliedCount(op) > before:
					runAct("Dispatch", op)
					runAct("Apply", op)
				case status == http.StatusOK:
					runAct("Dispatch", op)
					runAct("TargetFail", op)
				case runState(runID) == store.StateFailed:
					runAct("Refuse", op)
				case runState(runID) == store.StateAwaitingApproval:
					if os.Getenv("SEIGO_MA_DEBUG") != "" {
						fmt.Fprintf(os.Stderr, "retain %s status=%d %v %v\n", op, status, m["type"], m["error"])
					}
					mu.Lock()
					rep.Actions = append(rep.Actions, MAAction{Act: "RefuseRetain", Run: op, Resource: resOf[op]})
					mu.Unlock()
				}
			}
		case k < 72: // advance
			if st, _ := do(http.MethodPost, "/v1/epochs/advance", "tok-op", `{"session_id":"`+session+`"}`, nil); st == http.StatusOK {
				maxEpoch++
				epochNow = maxEpoch
				rep.Advances++
				mu.Lock()
				rep.Actions = append(rep.Actions, MAAction{Act: "Advance"})
				mu.Unlock()
			}
		case k < 79: // rollback
			to := uint64(1 + rng.Intn(int(maxEpoch)))
			forks++
			nb := fmt.Sprintf("fork-%d", forks)
			body := fmt.Sprintf(`{"session_id":%q,"to_epoch":%d,"new_branch":%q}`, session, to, nb)
			if st, _ := do(http.MethodPost, "/v1/epochs/rollback", "tok-op", body, nil); st == http.StatusOK {
				mu.Lock()
				from := to + 1
				if from > maxEpoch {
					from = maxEpoch
				}
				for e := from; e <= maxEpoch; e++ {
					hist = append(hist, linearize.AnomalyEvent{Kind: linearize.EvAbandon, Session: session, Epoch: e})
				}
				rep.Actions = append(rep.Actions, MAAction{Act: "Rollback", From: from})
				mu.Unlock()
				maxEpoch++
				epochNow, branch = maxEpoch, nb
				rep.Rollbacks++
				pending := make([]string, 0, len(specAdmitted))
				for op := range specAdmitted {
					pending = append(pending, op)
				}
				sort.Strings(pending)
				for _, op := range pending {
					if id := runOf[op]; id != "" && runState(id) == store.StateFailed {
						runAct("FailCancelled", op)
					}
				}
			}
		case k < 86: // the tool is redefined or removed, and re-listed
			mu.Lock()
			switch {
			case toolVersion == 0:
				toolVersion = 1 + rng.Intn(3)
			case rng.Intn(4) == 0:
				toolVersion = 0
			default:
				toolVersion = 1 + (toolVersion+rng.Intn(2))%3
			}
			hist = append(hist, linearize.AnomalyEvent{Kind: linearize.EvContract, Tool: "write", Contract: contract(toolVersion)})
			rep.Actions = append(rep.Actions, MAAction{Act: "Redefine", Contract: toolVersion})
			mu.Unlock()
			listTools()
			rep.Redefines++
		case k < 92: // target policy is tightened or relaxed
			mu.Lock()
			policyVer++
			p := policyVer
			mu.Unlock()
			tc := cfg.Targets["inv"]
			if p%2 == 1 {
				rule := "amount > " + strconv.Itoa(1000+p)
				tc.Policy = &config.PolicyConfig{DenyIf: config.StringList{rule}}
				mu.Lock()
				policyText = rule
				mu.Unlock()
			} else {
				tc.Policy = nil
				mu.Lock()
				policyText = ""
				mu.Unlock()
			}
			mu.Lock()
			rep.Actions = append(rep.Actions, MAAction{Act: "Repolicy", Policy: policyIndex(policyText)})
			mu.Unlock()
			rep.PolicyFlips++
			if opts.Mutant == mutantHidesPolicy {
				continue
			}
			cfg.Targets["inv"] = tc
			tc = cfg.Targets["svc"]
			tc.Policy = cfg.Targets["inv"].Policy
			cfg.Targets["svc"] = tc
		default: // an agent replays an earlier request (same key)
			if len(sent) == 0 {
				continue
			}
			o := sent[rng.Intn(len(sent))]
			status, m := do(http.MethodPost, o.path, o.agent, o.body, o.headers())
			refusal(status, m)
			rep.Replays++
		}
	}

	mu.Lock()
	defer mu.Unlock()
	for _, e := range hist {
		if e.Kind == linearize.EvApply {
			rep.Applied++
		}
	}
	as := linearize.CheckAnomalies(hist)
	rep.Anomalies = linearize.CountAnomalies(as)
	for _, a := range as {
		rep.Details = append(rep.Details, a.String())
	}
	rep.TraceHash = hex.EncodeToString(trace.Sum(nil))
	return rep, nil
}

var runIDPattern = regexp.MustCompile(`run_[0-9a-f]+`)

func (o maOp) headers() map[string]string {
	return map[string]string{
		"Idempotency-Key":      o.key,
		"X-Seigo-Session-Id":   "swarm",
		"X-Seigo-Epoch":        strconv.FormatUint(o.epoch, 10),
		"X-Seigo-Branch-Id":    o.branch,
		"X-Seigo-Resource-Key": o.resource,
	}
}
