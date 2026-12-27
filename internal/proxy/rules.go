package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
)

// newRuleEngine returns nil for a store that cannot hold rules. Rules hold until
// a steward retires them, whatever the configuration of this process says.
func newRuleEngine(opts Options) *rules.Engine {
	rs, ok := opts.Store.(store.ShadowStore)
	if !ok {
		return nil
	}
	return &rules.Engine{Store: rs}
}

// ruleGate asks the rules of stewards about a tool call. The scope of this
// proxy stands for the target.
func (p *Proxy) ruleGate(ctx context.Context, subject, principal, tool string, arguments json.RawMessage) *admission.Refusal {
	if p.rules == nil {
		return nil
	}
	if len(arguments) == 0 {
		arguments = nil // encoded as null
	}
	unavailable := &admission.Refusal{Code: feedback.CodeRulesUnavailable, Detail: "the rules in force cannot be read"}
	body, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": arguments}})
	if err != nil {
		return unavailable
	}
	v, err := p.rules.Judge(ctx, tenancy.Default, rules.Call{Target: p.scope, Method: http.MethodPost, Path: "/", ContentType: "application/json", Body: string(body)})
	if err != nil {
		return unavailable
	}
	for _, c := range rules.Catches(v.Matched, subject, rules.SurfaceStdio, principal, p.now().Format("2006-01-02T15:04:05.000000Z")) {
		p.catches.Add(0, func(ctx context.Context) error { return p.rules.Store.RecordRuleCatch(ctx, c, rules.KeepCatches) })
	}
	if v.Denied == nil {
		return nil
	}
	return &admission.Refusal{Code: feedback.CodeRuleDenied, Detail: "a steward's rule forbids this call"}
}

// catchDrain bounds how long the end of a session waits for the counters.
const catchDrain = 2 * time.Second

// flushCatches counts what is still queued before the store can be closed, and
// says how much was lost.
func (p *Proxy) flushCatches() {
	ctx, cancel := context.WithTimeout(context.Background(), catchDrain)
	defer cancel()
	p.catches.Flush(ctx)
	n := p.catches.Lost()
	if n == 0 || p.warnings == nil {
		return
	}
	said := make(chan struct{})
	go func() {
		defer close(said)
		fmt.Fprintf(p.warnings, "seigo: %d matches of rules were not counted\n", n)
	}()
	select {
	case <-said:
	case <-time.After(catchDrain / 10): // a terminal that does not read
	}
}
