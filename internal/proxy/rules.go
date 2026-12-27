package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
)

// newRuleEngine returns nil if this transport's tenant has no shadow app, and
// so no rules.
func newRuleEngine(opts Options) *rules.Engine {
	rs, ok := opts.Store.(store.ShadowStore)
	if !ok || opts.Config == nil || !opts.Config.Shadow.HasTenant(tenancy.Default) {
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
	v, err := p.rules.Judge(ctx, tenancy.Default, "", rules.Call{Target: p.scope, Method: http.MethodPost, Path: "/", ContentType: "application/json", Body: string(body)})
	if err != nil {
		return unavailable
	}
	for _, c := range rules.Catches(v.Matched, subject, rules.SurfaceStdio, principal, p.now().Format("2006-01-02T15:04:05.000000Z")) {
		// This process may end right after the call, so nothing is queued. A
		// counter that fails changes nothing.
		countCtx, cancel := context.WithTimeout(ctx, time.Second)
		_ = p.rules.Store.RecordRuleCatch(countCtx, c, rules.KeepCatches)
		cancel()
	}
	if v.Denied == nil {
		return nil
	}
	return &admission.Refusal{Code: feedback.CodeRuleDenied, Detail: "a steward's rule forbids this call"}
}
