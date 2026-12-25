package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// A disengagement records that a steward had to step in: what the agent tried
// and why it was wrong. A steward can turn it into a rule. Every later
// verification of the app checks all active rules, without asking anyone.

const (
	KindSQL    = "sql"
	KindAPI    = "api"
	KindReplay = "replay"

	maxActiveRules = 500
	maxNote        = 4000
)

var (
	errNoGuardStore = errors.New("shadow: this store cannot hold traffic and rules")
	errNoReplay     = fmt.Errorf("%w: the app has no replay configured, or this session changes neither code nor database", ErrInvalid)
	reasonCode      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	sqlOperations   = []string{"INSERT", "UPDATE", "DELETE", "CREATE", "ALTER", "DROP"}
)

// Repro is what the agent tried. Sensitive fields are redacted.
type Repro struct {
	Changes []Change  `json:"changes,omitempty"`
	Intents []Intent  `json:"api_intents,omitempty"`
	Request *Exchange `json:"request,omitempty"`
}

// Disengagement is one steward intervention. Author, Steward and Tenant come
// from the server, except the author of a record that names no session or run.
type Disengagement struct {
	ID            string `json:"id"`
	Tenant        string `json:"tenant"`
	App           string `json:"app"`
	SessionID     string `json:"session_id,omitempty"`
	RunID         string `json:"run_id,omitempty"`
	WitnessDigest string `json:"witness_digest,omitempty"` // of the rejected verification
	Author        string `json:"author,omitempty"`
	Steward       string `json:"steward"`
	ReasonCode    string `json:"reason_code"`
	Note          string `json:"note,omitempty"`
	Repro         Repro  `json:"repro_payload"`
	CreatedAt     string `json:"created_at"`
}

// DisengageRequest files a disengagement. A session or a run supplies the
// parts of the repro payload that the request leaves out.
type DisengageRequest struct {
	App        string `json:"app,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	RunID      string `json:"run_id,omitempty"`
	Author     string `json:"author,omitempty"`
	ReasonCode string `json:"reason_code"`
	Note       string `json:"note,omitempty"`
	Repro      Repro  `json:"repro_payload,omitzero"`
}

// RunRef is a run of the kernel that the caller may see.
type RunRef struct {
	Author string
	Intent Intent
	// Deny refuses the run if it still waits for an approval.
	Deny func(context.Context) error
}

// SQLRule forbids a statement that does one of Operations (any, if empty) on
// Table, and contains Pattern. At least one of Table and Pattern is set.
type SQLRule struct {
	Table      string   `json:"table,omitempty"`
	Operations []string `json:"operations,omitempty"`
	// Pattern is a run of SQL tokens. Case, spacing and comments do not count,
	// and a lone ? stands for any one token.
	Pattern string `json:"pattern,omitempty"`
}

// APIRule forbids calls. Where lists predicates, such as "amount > 1000", that
// must all hold. Each looks at the JSON body and at the query parameters, and
// holds if it does in either. A predicate that cannot be decided, because the
// field is in neither for example, counts as true.
type APIRule struct {
	Target string   `json:"target"`
	Method string   `json:"method"`
	Path   string   `json:"path"` // a trailing /* covers everything below
	Where  []string `json:"where,omitempty"`
}

// Rule is a permanent guard made from a disengagement. Exactly one of SQL, API
// and Fixture is set.
type Rule struct {
	ID              string    `json:"id"`
	Tenant          string    `json:"tenant"`
	App             string    `json:"app"`
	Kind            string    `json:"kind"`
	DisengagementID string    `json:"disengagement_id"`
	ReasonCode      string    `json:"reason_code"`
	Steward         string    `json:"steward"`
	CreatedAt       string    `json:"created_at"`
	SQL             *SQLRule  `json:"sql,omitempty"`
	API             *APIRule  `json:"api,omitempty"`
	Fixture         *Exchange `json:"replay,omitempty"`
	RetiredBy       string    `json:"retired_by,omitempty"`
	RetiredAt       string    `json:"retired_at,omitempty"`
}

// RuleRequest says what to forbid. Fields left out are taken from the
// disengagement's repro payload.
type RuleRequest struct {
	Kind   string    `json:"kind"`
	SQL    *SQLRule  `json:"sql,omitempty"`
	API    *APIRule  `json:"api,omitempty"`
	Replay *Exchange `json:"replay,omitempty"`
}

func (r Rule) name() string {
	return fmt.Sprintf("disengagement rule %s (%s)", r.ID, r.ReasonCode)
}

// stewardApp returns an app of the caller's tenant if the caller is one of its
// stewards, by authentication and configuration alone.
func (m *Manager) stewardApp(c Caller, name string) (config.ShadowApp, error) {
	app, err := m.app(name, c.Tenant)
	if err != nil {
		return app, err
	}
	if !c.Enforced || !c.Operator || c.Principal == "" || !slices.Contains(app.Stewards, c.Principal) {
		return app, ErrStewardRole
	}
	if err := m.Admit(c.Principal); err != nil {
		return app, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	return app, nil
}

// --- Records ---

// Disengage stores a disengagement. A session that waits for promotion loses
// its witness, and a run that waits for approval is denied.
func (m *Manager) Disengage(ctx context.Context, c Caller, req DisengageRequest, run *RunRef) (*Disengagement, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	if req.SessionID != "" && req.RunID != "" || (run != nil) != (req.RunID != "") {
		return nil, fmt.Errorf("%w: name a session or a run, not both", ErrInvalid)
	}
	var s *Session
	if req.SessionID != "" {
		var err error
		if s, err = m.load(ctx, c, req.SessionID); err != nil {
			return nil, err
		}
		if s.Tenant != c.Tenant || req.App != "" && req.App != s.App {
			return nil, ErrNotFound
		}
		req.App = s.App
	}
	app, err := m.stewardApp(c, req.App)
	if err != nil {
		return nil, err
	}
	if !reasonCode.MatchString(req.ReasonCode) || len(req.Note) > maxNote {
		return nil, fmt.Errorf("%w: reason_code must be a short lower_case word", ErrInvalid)
	}
	d := &Disengagement{ID: randomHex(8), Tenant: c.Tenant, App: req.App, SessionID: req.SessionID, RunID: req.RunID, Author: req.Author,
		Steward: c.Principal, ReasonCode: req.ReasonCode, Note: proof.RedactTextSecrets(req.Note), Repro: req.Repro, CreatedAt: m.Now().UTC().Format(fixedWidthMicros)}
	if (s != nil || run != nil) && req.Author != "" {
		return nil, fmt.Errorf("%w: the author is known from the session or run", ErrInvalid)
	}
	if run != nil {
		if !slices.ContainsFunc(app.API, func(a config.ShadowAPI) bool { return a.Target == run.Intent.Target }) {
			return nil, fmt.Errorf("%w: the run's target does not belong to this app", ErrInvalid)
		}
		d.Author = run.Author
		if len(d.Repro.Intents) == 0 {
			d.Repro.Intents = []Intent{run.Intent}
		}
	}
	if s != nil {
		d.Author = s.CreatedBy
		if len(d.Repro.Changes) == 0 {
			d.Repro.Changes = s.Changes
		}
		if len(d.Repro.Intents) == 0 {
			d.Repro.Intents = s.Intents
		}
		if s.Witness != nil {
			if d.WitnessDigest, err = s.Witness.Digest(); err != nil {
				return nil, err
			}
		}
	}
	secret := sensitive(app.Replay)
	d.Repro.Intents = slices.Clone(d.Repro.Intents)
	for i := range d.Repro.Intents {
		in := &d.Repro.Intents[i]
		in.Body, in.Query = redactBody(in.Body, secret), strings.TrimPrefix(proof.RedactTextSecrets("?"+in.Query), "?")
	}
	if x := d.Repro.Request; x != nil {
		y := *x
		if err := y.prepareFixture(app.Replay); err != nil {
			return nil, err
		}
		d.Repro.Request = &y
	}

	// Stop the rejected work first: a record without that would mislead.
	if s != nil {
		if err := m.reject(ctx, c, s, d); err != nil {
			return nil, err
		}
	}
	if run != nil {
		if err := run.Deny(ctx); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	return d, m.Guards.AddShadowDisengagement(ctx, store.ShadowRecord{Tenant: d.Tenant, App: d.App, ID: d.ID, CreatedAt: d.CreatedAt, JSON: string(raw)})
}

// reject voids the witness of a session that was not promoted yet. The agent
// can still correct its work and verify again.
func (m *Manager) reject(ctx context.Context, c Caller, s *Session, d *Disengagement) error {
	_, err := m.update(ctx, s.ID, "", func(cur *Session) error {
		if m.busy(cur) {
			return ErrBusy
		}
		if cur.State == StateVerified {
			cur.State, cur.Witness = StateOpen, nil
		}
		return m.event(cur, "disengaged", c.Principal, "A steward stepped in", map[string]any{"disengagement_id": d.ID, "reason_code": d.ReasonCode})
	})
	return err
}

func readDisengagement(row store.ShadowRecord) (*Disengagement, error) {
	d := &Disengagement{}
	if err := json.Unmarshal([]byte(row.JSON), d); err != nil {
		return nil, fmt.Errorf("shadow: disengagement %s is unreadable", row.ID)
	}
	return d, nil
}

// Disengagements lists the records of an app, newest first.
func (m *Manager) Disengagements(ctx context.Context, c Caller, app string) ([]*Disengagement, error) {
	if _, err := m.app(app, c.Tenant); err != nil {
		return nil, err
	}
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	rows, err := m.Guards.ListShadowDisengagements(ctx, c.Tenant, app)
	if err != nil {
		return nil, err
	}
	out := []*Disengagement{}
	for _, row := range rows {
		d, err := readDisengagement(row)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, nil
}

// --- Rules ---

// AddRule compiles a disengagement into an active rule. Repeating the request
// returns the same rule.
func (m *Manager) AddRule(ctx context.Context, c Caller, id string, req RuleRequest) (*Rule, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	row, err := m.Guards.GetShadowDisengagement(ctx, c.Tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	app, err := m.stewardApp(c, row.App)
	if err != nil {
		return nil, err
	}
	d, err := readDisengagement(row)
	if err != nil {
		return nil, err
	}
	r := &Rule{Tenant: row.Tenant, App: row.App, Kind: req.Kind, DisengagementID: d.ID, ReasonCode: d.ReasonCode, Steward: c.Principal,
		CreatedAt: m.Now().UTC().Format(fixedWidthMicros)}
	if req.SQL != nil && req.Kind != KindSQL || req.API != nil && req.Kind != KindAPI || req.Replay != nil && req.Kind != KindReplay {
		return nil, fmt.Errorf("%w: the request describes another kind of rule", ErrInvalid)
	}
	switch req.Kind {
	case KindSQL:
		r.SQL, err = compileSQL(req.SQL, app, d.Repro.Changes)
	case KindAPI:
		r.API, err = compileAPI(req.API, app, d.Repro.Intents)
	case KindReplay:
		r.Fixture, err = compileFixture(req.Replay, app, d.Repro.Request)
	default:
		err = fmt.Errorf("%w: kind must be sql, api or replay", ErrInvalid)
	}
	if err != nil {
		return nil, err
	}
	var fixture *Exchange
	if r.Fixture != nil {
		x := r.Fixture.bound()
		fixture = &x
	}
	ruleID, err := digest("seigo.shadow-rule.v1", []any{r.Tenant, r.App, r.DisengagementID, r.Kind, r.SQL, r.API, fixture})
	if err != nil {
		return nil, err
	}
	r.ID = ruleID[:16]
	active, err := m.rules(ctx, r.Tenant, r.App)
	if err != nil {
		return nil, err
	}
	if i := slices.IndexFunc(active, func(old Rule) bool { return old.ID == r.ID }); i >= 0 {
		return &active[i], nil
	}
	if len(active) >= maxActiveRules {
		return nil, fmt.Errorf("%w: the app already has %d active rules", ErrInvalid, len(active))
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	added, err := m.Guards.AddShadowRule(ctx, store.ShadowRecord{Tenant: r.Tenant, App: r.App, ID: r.ID, CreatedAt: r.CreatedAt, JSON: string(raw)})
	if err != nil {
		return nil, err
	}
	if !added { // retired, or added by someone else just now
		row, err := m.Guards.GetShadowRule(ctx, r.Tenant, r.ID)
		if err != nil {
			return nil, err
		}
		if row.RetiredAt != "" {
			return nil, fmt.Errorf("%w: this rule was retired; file a new disengagement to restore it", ErrInvalid)
		}
		return readRule(row)
	}
	return r, nil
}

func readRule(row store.ShadowRecord) (*Rule, error) {
	r := &Rule{}
	if err := json.Unmarshal([]byte(row.JSON), r); err != nil {
		return nil, fmt.Errorf("shadow: rule %s is unreadable", row.ID)
	}
	r.RetiredBy, r.RetiredAt = row.RetiredBy, row.RetiredAt
	return r, nil
}

func (m *Manager) allRules(ctx context.Context, tenant, app string) ([]Rule, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	rows, err := m.Guards.ListShadowRules(ctx, tenant, app)
	if err != nil {
		return nil, err
	}
	out := []Rule{}
	for _, row := range rows {
		r, err := readRule(row)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, nil
}

// rules returns the active rules in ID order.
func (m *Manager) rules(ctx context.Context, tenant, app string) ([]Rule, error) {
	all, err := m.allRules(ctx, tenant, app)
	return slices.DeleteFunc(all, func(r Rule) bool { return r.RetiredAt != "" }), err
}

// rulesInForce also returns the digest that a witness carries. It covers the
// active rules and the fixtures that stewards registered, not the captured
// samples, which change all the time.
func (m *Manager) rulesInForce(ctx context.Context, tenant, app string) ([]Rule, string, error) {
	rules, err := m.rules(ctx, tenant, app)
	if err != nil {
		return nil, "", err
	}
	items, err := m.traffic(ctx, tenant, app)
	if err != nil {
		return nil, "", err
	}
	pinned := map[string]Exchange{}
	for _, it := range items {
		if it.Pinned {
			pinned[it.ID] = it.Exchange.bound()
		}
	}
	bound := slices.Clone(rules)
	for i, r := range bound {
		if r.Fixture != nil {
			x := r.Fixture.bound()
			bound[i].Fixture = &x
		}
	}
	d, err := digest("seigo.shadow-rules.v1", map[string]any{"rules": bound, "fixtures": pinned})
	return rules, d, err
}

// Rules lists the active and retired rules of an app.
func (m *Manager) Rules(ctx context.Context, c Caller, app string) ([]Rule, error) {
	if _, err := m.app(app, c.Tenant); err != nil {
		return nil, err
	}
	return m.allRules(ctx, c.Tenant, app)
}

// RetireRule ends a rule that turned out to be wrong. The record stays.
func (m *Manager) RetireRule(ctx context.Context, c Caller, id string) (*Rule, error) {
	if m.Guards == nil {
		return nil, errNoGuardStore
	}
	row, err := m.Guards.GetShadowRule(ctx, c.Tenant, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if _, err := m.stewardApp(c, row.App); err != nil {
		return nil, err
	}
	if _, err := m.Guards.RetireShadowRule(ctx, c.Tenant, id, c.Principal, m.timestamp()); err != nil {
		return nil, err
	}
	if row, err = m.Guards.GetShadowRule(ctx, c.Tenant, id); err != nil {
		return nil, err
	}
	return readRule(row)
}

// checkRules evaluates the SQL and API rules. replay runs the fixtures.
func checkRules(rules []Rule, app config.ShadowApp, changes []Change, intents []Intent, r *Report) error {
	for _, rule := range rules {
		switch {
		case rule.SQL != nil:
			if len(changes) == 0 {
				continue
			}
			if app.Database == nil {
				r.fail(rule.name() + " cannot be checked: the app has no database any more")
				continue
			}
			hits, err := rule.SQL.match(app.Database.Driver, changes, r.Database)
			if err != nil {
				r.fail(rule.name() + " cannot be checked: " + err.Error())
			}
			for _, hit := range hits {
				r.fail(rule.name() + " forbids " + hit)
			}
		case rule.API != nil:
			for _, in := range intents {
				if rule.API.match(in) {
					r.fail(fmt.Sprintf("%s forbids API call %d: %s %s %s", rule.name(), in.Seq, in.Target, in.Method, in.Path))
				}
			}
		case rule.Fixture == nil:
			return fmt.Errorf("shadow: %s has no content", rule.name())
		}
	}
	return nil
}

// checkIntentRules asks again right before a call is sent. A call that the
// kernel already holds is left alone: stopping there would undo nothing.
func (m *Manager) checkIntentRules(ctx context.Context, s *Session, in Intent) error {
	if _, sent, err := m.Started(ctx, s.CreatedBy, s.Tenant, in); err != nil || sent {
		return err
	}
	rules, err := m.rules(ctx, s.Tenant, s.App)
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if rule.API != nil && rule.API.match(in) {
			return errors.New(rule.name() + " forbids it")
		}
	}
	return nil
}

func compileFixture(x *Exchange, app config.ShadowApp, repro *Exchange) (*Exchange, error) {
	if app.Replay == nil {
		return nil, errNoReplay
	}
	if x == nil {
		x = repro
	}
	if x == nil {
		return nil, fmt.Errorf("%w: give the request and the expected answer", ErrInvalid)
	}
	out := *x
	return &out, out.prepareFixture(app.Replay)
}

// --- API rules ---

func compileAPI(spec *APIRule, app config.ShadowApp, tried []Intent) (*APIRule, error) {
	r := &APIRule{}
	if spec != nil {
		*r = *spec
	}
	if len(tried) == 0 {
		return nil, fmt.Errorf("%w: the disengagement holds no API call to check the rule against", ErrInvalid)
	}
	if r.Target == "" && r.Method == "" && r.Path == "" {
		if len(tried) > 1 {
			return nil, fmt.Errorf("%w: the disengagement holds several API calls; name target, method and path", ErrInvalid)
		}
		r.Target, r.Method, r.Path = tried[0].Target, tried[0].Method, tried[0].Path
	}
	r.Method = strings.ToUpper(r.Method)
	if !slices.ContainsFunc(app.API, func(a config.ShadowAPI) bool { return a.Target == r.Target }) || r.Method == "" || !strings.HasPrefix(r.Path, "/") {
		return nil, fmt.Errorf("%w: an API rule needs a target of the app, a method and a path", ErrInvalid)
	}
	for _, in := range tried {
		if ok, err := r.decide(in, false); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		} else if ok {
			return r, nil
		}
	}
	return nil, fmt.Errorf("%w: the rule would not have stopped the recorded API call", ErrInvalid)
}

func (r APIRule) match(in Intent) bool {
	ok, err := r.decide(in, true)
	return ok || err != nil
}

// decide evaluates the rule. undecided is the result of a predicate that
// cannot be evaluated.
func (r APIRule) decide(in Intent, undecided bool) (bool, error) {
	path, want := plainPath(in.Path), plainPath(r.Path)
	below, wild := strings.CutSuffix(want, "/*")
	if in.Target != r.Target || !strings.EqualFold(in.Method, r.Method) ||
		wild && !strings.HasPrefix(path, below+"/") || !wild && path != want {
		return false, nil
	}
	if len(r.Where) == 0 {
		return true, nil
	}
	body, err := policy.ParamsFromJSONStrict([]byte(in.Body))
	if err != nil {
		return false, err
	}
	query, err := url.ParseQuery(in.Query)
	if err != nil {
		return false, err
	}
	for _, rule := range r.Where {
		pred, err := policy.ParseRule(rule)
		if err != nil {
			return false, err
		}
		// Everything the call says about the field, wherever it says it.
		given := []map[string]any{}
		first, _, _ := strings.Cut(pred.Field, ".")
		for name := range body { // also as Amount, which leaves it undecided
			if strings.EqualFold(name, first) || strings.EqualFold(name, pred.Field) {
				given = append(given, body)
				break
			}
		}
		for name, values := range query { // a[b]=1 and a[]=1 are common spellings
			name = strings.NewReplacer("[]", "", "[", ".", "]", "").Replace(name)
			if strings.EqualFold(name, pred.Field) {
				for _, v := range values {
					given = append(given, queryParam(pred.Field, v))
				}
			}
		}
		holds := len(given) == 0 && undecided
		for _, params := range given {
			matched, unknown, err := policy.EvalRuleDetailed(rule, params)
			if err != nil {
				return false, err
			}
			holds = holds || matched || unknown && undecided
		}
		if !holds {
			return false, nil
		}
	}
	return true, nil
}

// queryParam makes a value look like a body that holds it under field.
func queryParam(field, value string) map[string]any {
	var v any = value
	names := strings.Split(field, ".")
	for _, n := range slices.Backward(names) {
		v = map[string]any{n: v}
	}
	return v.(map[string]any)
}

// plainPath makes paths equal that many servers treat alike: /a%62/, /ab,
// /AB and /ab;v=1 are the same call.
func plainPath(p string) string {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		parts[i], _, _ = strings.Cut(part, ";")
	}
	p = strings.Map(func(c rune) rune {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		return c
	}, strings.Join(parts, "/"))
	return strings.TrimRight(p, "/")
}

// --- SQL rules ---

// scanAll splits every change without judging it.
func scanAll(dialect string, changes []Change) (names []string, stmts []statement, err error) {
	for _, ch := range changes {
		got, err := scanSQL(dialect, ch.SQL, func(string, []string) error { return nil })
		if err != nil {
			return nil, nil, err
		}
		for range got {
			names = append(names, ch.Name)
		}
		stmts = append(stmts, got...)
	}
	return names, stmts, nil
}

func compileSQL(spec *SQLRule, app config.ShadowApp, tried []Change) (*SQLRule, error) {
	if app.Database == nil {
		return nil, fmt.Errorf("%w: the app has no database", ErrInvalid)
	}
	dialect := app.Database.Driver
	_, stmts, err := scanAll(dialect, tried)
	if err != nil {
		return nil, fmt.Errorf("%w: the recorded SQL cannot be read: %v", ErrInvalid, err)
	}
	if len(stmts) == 0 {
		return nil, fmt.Errorf("%w: the disengagement holds no SQL to check the rule against", ErrInvalid)
	}
	r := &SQLRule{}
	if spec != nil {
		*r = *spec
	}
	if r.Table == "" && r.Pattern == "" {
		if len(stmts) > 1 || len(r.Operations) > 0 {
			return nil, fmt.Errorf("%w: name the table or a pattern; the disengagement holds %d statements", ErrInvalid, len(stmts))
		}
		r.Table, r.Operations = statementTable(stmts[0].words), []string{stmts[0].words[0]}
		if r.Table == "" {
			return nil, fmt.Errorf("%w: name the table or a pattern", ErrInvalid)
		}
	}
	ops := []string{}
	for _, op := range r.Operations {
		if op = strings.ToUpper(strings.TrimSpace(op)); !slices.Contains(sqlOperations, op) {
			return nil, fmt.Errorf("%w: operation %q must be one of %s", ErrInvalid, op, strings.Join(sqlOperations, ", "))
		}
		ops = append(ops, op)
	}
	slices.Sort(ops)
	r.Operations = slices.Compact(ops)
	if r.Pattern != "" {
		if p, err := r.pattern(dialect); err != nil || len(p) == 0 {
			return nil, fmt.Errorf("%w: pattern must be a part of one SQL statement", ErrInvalid)
		}
	}
	if hits, err := r.match(dialect, tried, nil); err != nil || len(hits) == 0 {
		return nil, fmt.Errorf("%w: the rule would not have stopped the recorded SQL", ErrInvalid)
	}
	return r, nil
}

func (r SQLRule) pattern(dialect string) ([]string, error) {
	_, stmts, err := scanAll(dialect, []Change{{SQL: r.Pattern}})
	if err != nil || r.Pattern == "" {
		return nil, err
	}
	if len(stmts) != 1 {
		return nil, errors.New("the pattern is not part of one statement")
	}
	return stmts[0].words, nil
}

// match describes the statements that the rule forbids. It errs on the side of
// matching: a table counts when the statement names it anywhere, also under a
// name that these changes gave it. diff, when known, adds rows that vanished
// without a DELETE that names the table.
func (r SQLRule) match(dialect string, changes []Change, diff *DatabaseDiff) ([]string, error) {
	names, stmts, err := scanAll(dialect, changes)
	if err != nil {
		return nil, err
	}
	pattern, err := r.pattern(dialect)
	if err != nil {
		return nil, err
	}
	tables := []string{}
	if r.Table != "" {
		tables = append(tables, r.Table)
		for _, st := range stmts { // in order, so this follows chains
			if as := newName(st.words); as != "" && namesTable(dialect, st.words, tables) {
				tables = append(tables, as)
			}
			if len(tables) > 1000 {
				return nil, errors.New("the changes rename a table too often")
			}
		}
	}
	var hits []string
	for i, st := range stmts {
		op := doesOperation(st.words, r.Operations)
		if op != "" && (r.Table == "" || namesTable(dialect, st.words, tables)) && containsTokens(st.words, pattern) {
			hits = append(hits, fmt.Sprintf("%s of %s in %s", op, r.what(), names[i]))
		}
	}
	if diff != nil && r.Table != "" && len(pattern) == 0 && len(hits) == 0 && (len(r.Operations) == 0 || slices.Contains(r.Operations, "DELETE")) {
		for name, t := range diff.Tables {
			if t.RowsAfter < t.RowsBefore && sameTable(baseName(name), baseName(r.Table)) {
				hits = append(hits, "removing rows of "+name)
			}
		}
	}
	return hits, nil
}

func (r SQLRule) what() string {
	switch {
	case r.Table == "":
		return "the forbidden pattern"
	case r.Pattern == "":
		return r.Table
	}
	return r.Table + " with the forbidden pattern"
}

// doesOperation returns the first of ops that the statement does, or its verb
// when ops is empty.
func doesOperation(words, ops []string) string {
	if len(ops) == 0 {
		return strings.ToUpper(words[0])
	}
	for i, w := range words {
		if i > 0 && strings.EqualFold(words[i-1], "ON") { // ON DELETE, ON UPDATE of a foreign key
			continue
		}
		if up := strings.ToUpper(w); slices.Contains(ops, up) {
			return up
		}
	}
	return ""
}

func baseName(table string) string {
	table = strings.ReplaceAll(table, `"`, "")
	return table[strings.LastIndex(table, ".")+1:]
}

// tablePlaces are the words after which SQLite takes a string for a name.
var tablePlaces = wordSet("INTO UPDATE FROM TABLE ON JOIN EXISTS TO REFERENCES")

// namesTable reports whether a token names one of the tables. A schema counts
// only when both sides give one.
func namesTable(dialect string, words, tables []string) bool {
	for i, w := range words {
		name := strings.TrimPrefix(w, `"`)
		if w[0] == '\'' {
			if dialect != "sqlite" || i == 0 || !tablePlaces[strings.ToUpper(words[i-1])] && words[i-1] != "." {
				continue
			}
			name = w[1:]
		}
		for _, t := range tables {
			if !strings.EqualFold(name, baseName(t)) {
				continue
			}
			schema, _, qualified := strings.Cut(strings.ReplaceAll(t, `"`, ""), ".")
			if qualified && i > 1 && words[i-1] == "." && !strings.EqualFold(strings.TrimLeft(words[i-2], `"'`), schema) {
				continue
			}
			return true
		}
	}
	return false
}

// newName returns the second name that a statement gives to a table:
// ALTER TABLE a RENAME TO b, or CREATE VIEW b AS ... a.
func newName(words []string) string {
	verb := strings.ToUpper(words[0])
	if verb == "ALTER" {
		for i, w := range words[:len(words)-1] {
			if strings.EqualFold(w, "TO") && i > 0 && strings.EqualFold(words[i-1], "RENAME") {
				return strings.TrimLeft(words[i+1], `"'`)
			}
		}
	}
	if verb == "CREATE" && len(words) > 1 && strings.EqualFold(words[1], "VIEW") {
		return baseName(statementTable(words))
	}
	return ""
}

// statementTable returns the [schema.]name that the statement is about.
func statementTable(words []string) string {
	i := 1
	skip := wordSet("INTO FROM ONLY TABLE INDEX VIEW SEQUENCE TYPE UNIQUE IF NOT EXISTS OR IGNORE ABORT FAIL ROLLBACK")
	if at := indexTable(words); at >= 0 {
		i = at
	}
	for i < len(words) && skip[strings.ToUpper(words[i])] {
		i++
	}
	if i >= len(words) {
		return ""
	}
	name := strings.TrimLeft(words[i], `"'`)
	if i+2 < len(words) && words[i+1] == "." {
		name += "." + strings.TrimLeft(words[i+2], `"'`)
	}
	return name
}

// containsTokens reports whether pattern occurs in words as a run of tokens.
func containsTokens(words, pattern []string) bool {
	same := func(w, p string) bool {
		if p == "?" {
			return true
		}
		if p[0] == '\'' || w[0] == '\'' {
			return w == p
		}
		return strings.EqualFold(strings.TrimPrefix(w, `"`), strings.TrimPrefix(p, `"`))
	}
	for i := 0; i+len(pattern) <= len(words); i++ {
		if slices.EqualFunc(words[i:i+len(pattern)], pattern, same) {
			return true
		}
	}
	return false
}
