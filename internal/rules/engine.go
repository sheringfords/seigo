package rules

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/sheringfords/seigo/internal/store"
)

// Store is what the engine reads and writes.
type Store interface {
	ListActiveShadowRules(ctx context.Context, tenant string) ([]store.ShadowRecord, error)
	RecordRuleCatch(ctx context.Context, c store.RuleCatch, keep int) error
}

// ErrUnavailable means that the rules cannot be read. The caller must refuse
// the call: a rule that is not known to be absent may forbid it.
var ErrUnavailable = errors.New("the rules of stewards cannot be read")

// Engine judges live calls by the active rules of a tenant. It reads them for
// every call, so a rule holds at once on every server that shares the store.
type Engine struct {
	Store Store

	mu sync.Mutex
	// parsed holds the rules by tenant and ID, with the text they were read from.
	parsed map[[2]string]parsedRule
}

type parsedRule struct {
	text string
	rule Rule
}

// Verdict is what the rules say about one call.
type Verdict struct {
	// Denied is the first enforced rule that matched, or nil.
	Denied *Rule
	// Matched are all rules that matched, observed ones too.
	Matched []Rule
}

// Judge evaluates the active rules of tenant for a call, whichever app they were
// made for and whoever sends it. Rules of another tenant are never read.
func (e *Engine) Judge(ctx context.Context, tenant string, c Call) (Verdict, error) {
	var v Verdict
	rows, err := e.Store.ListActiveShadowRules(ctx, tenant)
	if err != nil {
		return v, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	for _, row := range rows {
		r, err := e.read(row)
		if err != nil {
			return v, err
		}
		if r.Tenant != tenant || !r.Matches(c) {
			continue
		}
		v.Matched = append(v.Matched, r)
		if v.Denied == nil && r.Enforced() {
			v.Denied = &r
		}
	}
	return v, nil
}

func (e *Engine) read(row store.ShadowRecord) (Rule, error) {
	key := [2]string{row.Tenant, row.ID}
	e.mu.Lock()
	p, ok := e.parsed[key]
	e.mu.Unlock()
	if !ok || p.text != row.JSON {
		p = parsedRule{text: row.JSON}
		if err := json.Unmarshal([]byte(row.JSON), &p.rule); err != nil {
			return Rule{}, fmt.Errorf("%w: rule %s is unreadable", ErrUnavailable, row.ID)
		}
		if err := p.rule.known(); err != nil {
			return Rule{}, fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		e.mu.Lock()
		if e.parsed == nil {
			e.parsed = map[[2]string]parsedRule{}
		}
		e.parsed[key] = p
		e.mu.Unlock()
	}
	p.rule.SetRow(row)
	return p.rule, nil
}

// known refuses a rule that this version cannot evaluate, for example after a
// downgrade.
func (r Rule) known() error {
	ok := false
	switch r.Kind {
	case KindSQL, KindReplay:
		ok = true
	case KindAPI:
		ok = r.API != nil
	case KindMCPTool:
		ok = r.MCP != nil
	}
	if !ok {
		return fmt.Errorf("rule %s has the unknown kind %q or no content", r.ID, r.Kind)
	}
	return nil
}

// SetRow takes over what the row says and the stored rule does not: its mode
// and whether it is retired.
func (r *Rule) SetRow(row store.ShadowRecord) {
	r.Mode, r.ModeBy, r.ModeAt = row.Mode, row.ModeBy, row.ModeAt
	r.RetiredBy, r.RetiredAt = row.RetiredBy, row.RetiredAt
}

// The places where a rule can catch something.
const (
	SurfaceProxy  = "proxy"
	SurfaceMCP    = "mcp"
	SurfaceStdio  = "stdio_mcp"
	SurfaceShadow = "shadow"
)

// KeepCatches is how many catches of a rule stay. The counters also count those
// that are gone. A subject counts once, and can be marked as a false reject
// once, only while its catch is among them: a retry that comes after so many
// others counts again. That bounds the table, and never changes what a rule
// refuses.
const KeepCatches = 1000

// Catches describes what matched, for the counters. One subject (a run, a
// session or a read) counts once for each rule, however often it is judged,
// while its catch is kept. See KeepCatches.
func Catches(matched []Rule, subject, surface, principal, at string) []store.RuleCatch {
	var out []store.RuleCatch
	for _, r := range matched {
		mode := ModeEnforce
		if !r.Enforced() {
			mode = ModeObserve
		}
		out = append(out, store.RuleCatch{Tenant: r.Tenant, App: r.App, RuleID: r.ID, ID: subject, Mode: mode, Surface: surface, Principal: principal, CaughtAt: at})
	}
	return slices.Clip(out)
}
