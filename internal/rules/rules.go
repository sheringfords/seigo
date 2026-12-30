// Package rules evaluates the rules that stewards make from their
// interventions. Shadow verification, promotion, /proxy, /mcp and the stdio MCP
// proxy all ask this package, so a call is judged the same way everywhere.
//
// A rule can only add: a refusal, or a record of what it would have refused. It
// never allows a call that something else refuses, and it never satisfies an
// approval.
package rules

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/policy"
)

// The kinds of rules. SQL and replay rules are about the changes of a shadow
// session, so internal/shadow evaluates them; the others are about calls.
const (
	KindSQL     = "sql"
	KindAPI     = "api"
	KindReplay  = "replay"
	KindMCPTool = "mcp_tool"
)

// The modes of a rule.
const (
	// ModeEnforce refuses what matches.
	ModeEnforce = "enforce"
	// ModeObserve records what matches and changes nothing.
	ModeObserve = "observe"
)

// ValidMode reports whether mode is one of the two.
func ValidMode(mode string) bool { return mode == ModeEnforce || mode == ModeObserve }

// Call is one call to a target, as it would be sent.
type Call struct {
	Target, Method, Path, Query, ContentType, Body string
}

// APIRule forbids calls. Where lists predicates, such as "amount > 1000", that
// must all hold. Each looks at the body and at the query parameters, and holds
// if it does in either. A predicate that cannot be decided, because the field is
// in neither for example, counts as true.
type APIRule struct {
	Target string   `json:"target"`
	Method string   `json:"method"`
	Path   string   `json:"path"` // a trailing /* covers everything below
	Where  []string `json:"where,omitempty"`
}

// MCPRule forbids calls of an MCP tool. All of Args must hold. An argument that
// is missing, or that has another type than the predicate compares, leaves the
// predicate undecided, and that counts as true.
type MCPRule struct {
	Target string         `json:"target"`
	Tool   string         `json:"tool"`
	Args   []ArgPredicate `json:"args,omitempty"`
}

// ArgPredicate compares one argument. Arg is a name, or a path such as
// "card.type" into nested objects.
type ArgPredicate struct {
	Arg string `json:"arg"`
	// Op is eq, ne, prefix, regex, gt, gte, lt or lte.
	Op string `json:"op"`
	// Value is a string, a number or a boolean. The order comparisons need a
	// number, and prefix and regex a string.
	Value ArgValue `json:"value"`
}

// ArgValue is a value of a predicate. It reads itself from JSON, because whoever
// decodes a rule into an any gets a float64, and with it another threshold than the
// steward wrote. A number is a json.Number here.
type ArgValue struct{ Any any }

// MarshalJSON writes the value alone.
func (v ArgValue) MarshalJSON() ([]byte, error) { return json.Marshal(v.Any) }

// UnmarshalJSON keeps the digits of a number, in the one form that model.Decimal has
// for it.
func (v *ArgValue) UnmarshalJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var got any
	if err := dec.Decode(&got); err != nil {
		return err
	}
	if n, ok := got.(json.Number); ok {
		d, err := model.ParseDecimal(n.String())
		if err != nil {
			return err
		}
		got = json.Number(d.String())
	}
	v.Any = got
	return nil
}

// Identity is what the ID of a rule is made of. Canonical JSON has numbers as float64
// only, so a number that a float64 does not name is a text there, under a name that no
// other value has. All other rules keep the ID that they always had.
func (r MCPRule) Identity() any {
	args := slices.Clone(r.Args)
	for i, p := range args {
		if d, ok := number(p.Value.Any); ok {
			if _, exact := d.Float64(); !exact {
				args[i].Value.Any = map[string]string{"exact_number": d.String()}
			}
		}
	}
	r.Args = args
	return r
}

// Rule is what all kinds of rules have in common, and the content of the kinds
// that are about calls.
type Rule struct {
	ID              string `json:"id"`
	Tenant          string `json:"tenant"`
	App             string `json:"app"`
	Kind            string `json:"kind"`
	DisengagementID string `json:"disengagement_id"`
	// SourceSessionID and SourceRunID name what the steward stepped in on.
	SourceSessionID string `json:"source_session_id,omitempty"`
	SourceRunID     string `json:"source_run_id,omitempty"`
	ReasonCode      string `json:"reason_code"`
	Steward         string `json:"steward"`
	CreatedAt       string `json:"created_at"`
	// Mode, ModeBy and ModeAt come from the row and not from the stored rule,
	// because a steward can change the mode.
	Mode      string   `json:"mode,omitempty"`
	ModeBy    string   `json:"mode_by,omitempty"`
	ModeAt    string   `json:"mode_at,omitempty"`
	API       *APIRule `json:"api,omitempty"`
	MCP       *MCPRule `json:"mcp_tool,omitempty"`
	RetiredBy string   `json:"retired_by,omitempty"`
	RetiredAt string   `json:"retired_at,omitempty"`
}

// Name is how a rule is called in reports.
func (r Rule) Name() string {
	return fmt.Sprintf("disengagement rule %s (%s)", r.ID, r.ReasonCode)
}

// Enforced reports whether a match refuses. Only the exact word observe takes
// that away.
func (r Rule) Enforced() bool { return r.Mode != ModeObserve }

// Matches reports whether the rule is about calls and forbids this one.
func (r Rule) Matches(c Call) bool {
	return r.API != nil && r.API.Match(c) || r.MCP != nil && r.MCP.Match(c)
}

// --- API rules ---

// Match reports whether the rule forbids the call. What cannot be decided is
// forbidden.
func (r APIRule) Match(c Call) bool {
	ok, err := r.Decide(c, true)
	return ok || err != nil
}

// Decide evaluates the rule. undecided is the result of a predicate that cannot
// be evaluated.
func (r APIRule) Decide(c Call, undecided bool) (bool, error) {
	path, want := plainPath(c.Path), plainPath(r.Path)
	below, wild := strings.CutSuffix(want, "/*")
	if c.Target != r.Target || !strings.EqualFold(c.Method, r.Method) ||
		wild && !strings.HasPrefix(path, below+"/") || !wild && path != want {
		return false, nil
	}
	if len(r.Where) == 0 {
		return true, nil
	}
	if !readable(c.Body) {
		return false, errUnreadable
	}
	request, err := policy.ReadRequest(c.ContentType, "", []byte(c.Body)) // JSON or a form
	if err != nil {
		return false, err
	}
	body := request.Params
	query, err := url.ParseQuery(c.Query)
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

// --- MCP rules ---

const (
	maxArgPredicates = 50
	maxPattern       = 1000
)

var argName = regexp.MustCompile(`^[^.\s]+(\.[^.\s]+)*$`)

// Check reports what is wrong with the rule itself.
func (r MCPRule) Check() error {
	if r.Target == "" || strings.TrimSpace(r.Tool) == "" {
		return errors.New("an mcp_tool rule needs a target and a tool")
	}
	if len(r.Args) > maxArgPredicates {
		return fmt.Errorf("an mcp_tool rule has at most %d predicates", maxArgPredicates)
	}
	for _, p := range r.Args {
		if err := p.check(); err != nil {
			return err
		}
	}
	return nil
}

func (p ArgPredicate) check() error {
	if !argName.MatchString(p.Arg) {
		return fmt.Errorf("argument %q is not a name or a path such as card.type", p.Arg)
	}
	text, isText := p.Value.Any.(string)
	_, isNumber := number(p.Value.Any)
	_, isBool := p.Value.Any.(bool)
	switch p.Op {
	case "eq", "ne":
		if !isText && !isNumber && !isBool {
			return fmt.Errorf("argument %s: %s compares with a string, a number or a boolean", p.Arg, p.Op)
		}
	case "prefix":
		if !isText || text == "" {
			return fmt.Errorf("argument %s: prefix needs a string", p.Arg)
		}
	case "regex":
		if !isText || text == "" || len(text) > maxPattern {
			return fmt.Errorf("argument %s: regex needs a pattern of at most %d characters", p.Arg, maxPattern)
		}
		if _, err := regexp.Compile(text); err != nil {
			return fmt.Errorf("argument %s: the pattern is not valid (RE2 syntax)", p.Arg)
		}
	case "gt", "gte", "lt", "lte":
		if !isNumber {
			return fmt.Errorf("argument %s: %s compares with a number", p.Arg, p.Op)
		}
	default:
		return fmt.Errorf("argument %s: op %q must be eq, ne, prefix, regex, gt, gte, lt or lte", p.Arg, p.Op)
	}
	return nil
}

// Match reports whether the rule forbids the call. A body that cannot be read
// is forbidden: what the target would make of it is unknown.
func (r MCPRule) Match(c Call) bool {
	ok, err := r.Decide(c, true)
	return ok || err != nil
}

// Decide evaluates the rule. The body decides which tool a call is for, however
// it reaches the target, so the same rule holds on /mcp, on /proxy and for the
// calls of a shadow session. undecided is the result of a predicate that cannot
// be evaluated.
func (r MCPRule) Decide(c Call, undecided bool) (bool, error) {
	if c.Target != r.Target {
		return false, nil
	}
	tools, err := ToolCalls(c.Body)
	if err != nil {
		return false, err
	}
	for _, t := range tools {
		if ok, err := r.forbids(t, undecided); ok || err != nil {
			return ok, err
		}
	}
	return false, nil
}

func (r MCPRule) forbids(t ToolCall, undecided bool) (bool, error) {
	// Names that differ only in case count as the same, for servers that do too.
	if !strings.EqualFold(strings.TrimSpace(t.Tool), strings.TrimSpace(r.Tool)) {
		return false, nil
	}
	for _, p := range r.Args {
		holds, known, err := p.holds(t.Args)
		if err != nil {
			return false, err
		}
		if !known {
			holds = undecided
		}
		if !holds {
			return false, nil
		}
	}
	return true, nil
}

// holds evaluates the predicate. known is false if args leave it undecided.
func (p ArgPredicate) holds(args map[string]any) (holds, known bool, err error) {
	got, given, err := policy.LookupFieldStrict(args, p.Arg)
	if err != nil || !given || got == nil {
		return false, false, nil
	}
	if want, ok := number(p.Value.Any); ok {
		if _, isBool := got.(bool); isBool {
			return false, false, nil
		}
		have, ok := policy.StrictDecimal(got) // also "5000": many servers convert it
		if !ok {
			return false, false, nil
		}
		switch p.Op {
		case "eq":
			return have == want, true, nil
		case "ne":
			return have != want, true, nil
		case "gt":
			return have.Cmp(want) > 0, true, nil
		case "gte":
			return have.Cmp(want) >= 0, true, nil
		case "lt":
			return have.Cmp(want) < 0, true, nil
		case "lte":
			return have.Cmp(want) <= 0, true, nil
		}
		return false, false, p.unknownOp()
	}
	if want, ok := p.Value.Any.(bool); ok {
		have, ok := got.(bool)
		switch {
		case !ok:
			return false, false, nil
		case p.Op == "eq":
			return have == want, true, nil
		case p.Op == "ne":
			return have != want, true, nil
		}
		return false, false, p.unknownOp()
	}
	want, ok := p.Value.Any.(string)
	if !ok {
		return false, false, p.unknownOp()
	}
	have, ok := got.(string)
	if !ok {
		return false, false, nil
	}
	switch p.Op {
	case "eq":
		return have == want, true, nil
	case "ne":
		return have != want, true, nil
	case "prefix":
		return strings.HasPrefix(have, want), true, nil
	case "regex":
		re, err := pattern(want)
		if err != nil {
			return false, false, p.unknownOp()
		}
		return re.MatchString(have), true, nil
	}
	return false, false, p.unknownOp()
}

// unknownOp is an error, and an error forbids the call: the rule may come from a
// newer version of Seigo.
func (p ArgPredicate) unknownOp() error {
	return fmt.Errorf("the predicate on %s cannot be evaluated", p.Arg)
}

func number(v any) (model.Decimal, bool) {
	switch v.(type) {
	case json.Number, float64, int, int64:
		return policy.StrictDecimal(v)
	}
	return model.Decimal{}, false
}

// ToolCall is one tools/call of a body.
type ToolCall struct {
	Tool string
	Args map[string]any
}

const toolsCall = "tools/call"

var errUnreadable = errors.New("the body cannot be read")

// readable is false for broken JSON, and for JSON that is nested too deeply to
// be parsed safely.
func readable(body string) bool {
	body = strings.TrimSpace(body)
	return body == "" || body[0] != '{' && body[0] != '[' || json.Valid([]byte(body))
}

var patterns sync.Map // the compiled patterns of rules

func pattern(expr string) (*regexp.Regexp, error) {
	if re, ok := patterns.Load(expr); ok {
		return re.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(expr)
	if err == nil {
		patterns.Store(expr, re)
	}
	return re, err
}

// ToolCalls returns the MCP tool calls in a body, more than one for a batch. It
// returns an error for a body that cannot be read without doubt: malformed, with
// repeated names, or with names that differ only in case. A body of anything
// else than JSON-RPC holds none.
func ToolCalls(body string) ([]ToolCall, error) {
	trimmed := strings.TrimSpace(body)
	switch {
	case trimmed == "":
		return nil, nil
	case !readable(trimmed):
		return nil, errUnreadable
	case trimmed[0] != '{' && trimmed[0] != '[':
		if trimmed[0] <= ' ' || trimmed[0] >= 0x7f { // compressed, another encoding or a byte order mark
			return nil, errUnreadable
		}
		return nil, nil // a form or a text
	}
	messages := []json.RawMessage{json.RawMessage(trimmed)}
	if trimmed[0] == '[' {
		if err := json.Unmarshal([]byte(trimmed), &messages); err != nil {
			return nil, errUnreadable
		}
	}
	var out []ToolCall
	for _, raw := range messages {
		msg, err := policy.ParamsFromJSONStrict(raw)
		if err != nil {
			return nil, err
		}
		method, ok := fold(msg, "method").(string)
		if !ok || !strings.EqualFold(strings.TrimSpace(method), toolsCall) {
			continue
		}
		params, ok := fold(msg, "params").(map[string]any)
		if !ok {
			return nil, errors.New("a tools/call has no parameters")
		}
		tool, ok := fold(params, "name").(string)
		if !ok || strings.TrimSpace(tool) == "" {
			return nil, errors.New("a tools/call names no tool")
		}
		call := ToolCall{Tool: tool, Args: map[string]any{}}
		if given := fold(params, "arguments"); given != nil {
			if call.Args, ok = given.(map[string]any); !ok {
				return nil, errors.New("the arguments of a tools/call are not an object")
			}
		}
		out = append(out, call)
	}
	return out, nil
}

// fold reads a member as servers do that ignore the case of names. The strict
// parser has refused objects in which that is ambiguous.
func fold(m map[string]any, name string) any {
	if v, ok := m[name]; ok {
		return v
	}
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}
