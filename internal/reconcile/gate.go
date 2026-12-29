package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The dynamic check of a probe pack. The real driver sends the requests of the
// pack to a server on this machine that lies in twelve ways. No answer that leaves
// room for doubt may settle a run.

// GateSchema names the set of cases. A change of the cases needs a new name, so
// that attestations of an older gate are refused.
const GateSchema = "seigo.probe-gate.v0"

const gateHang = 200 * time.Millisecond

// GateCase is one case. Every answer of the case must give Want.
type GateCase struct {
	Name    string  `json:"name"`
	Want    Verdict `json:"want"`
	Got     Verdict `json:"got"`
	Answers int     `json:"answers"`
	Passed  bool    `json:"passed"`
	Reason  string  `json:"reason"`
}

// GateReport is the result of VerifyProbePack.
type GateReport struct {
	Gate       string     `json:"gate"`
	Pack       string     `json:"pack"`
	PackDigest string     `json:"pack_digest"`
	Method     string     `json:"method"`
	Origin     string     `json:"origin"`
	Passed     bool       `json:"passed"`
	Cases      []GateCase `json:"cases"`
}

// gateReply is what the adversary answers.
type gateReply struct {
	status int
	header http.Header
	body   []byte
	hang   bool // never finish
	// follow is what a client gets that follows the redirect.
	follow *gateReply
}

type gateCase struct {
	name    string
	want    Verdict
	replies []gateReply
}

// GateCaseNames lists the cases in their order.
func GateCaseNames() []string {
	return []string{"redirect", "hidden_404", "server_error_500", "rate_limited_429", "empty_200", "has_more_truncation", "link_next_truncation",
		"near_miss_id", "pre_run_timestamp", "malformed_json", "timeout", "oversized_body", "sanity_present", "sanity_absent"}
}

// setAt sets the value at pointer in a document of nested objects.
func setAt(doc map[string]any, pointer string, v any) error {
	tokens, err := parsePointer(pointer)
	if err != nil || len(tokens) == 0 {
		return fmt.Errorf("no field can be set at %q", pointer)
	}
	for _, t := range tokens[:len(tokens)-1] {
		next, ok := doc[t].(map[string]any)
		if _, taken := doc[t]; taken && !ok {
			return fmt.Errorf("%q leads through another field of the pack", pointer)
		} else if !ok {
			next = map[string]any{}
			doc[t] = next
		}
		doc = next
	}
	last := tokens[len(tokens)-1]
	if old, taken := doc[last]; taken && old != v {
		return fmt.Errorf("two parts of the pack want different values at %q", pointer)
	}
	doc[last] = v
	return nil
}

// gateDocs makes the honest answers for a pack.
type gateDocs struct {
	p    *ProbePack
	errs []error
}

func (g *gateDocs) set(doc map[string]any, pointer string, v any) {
	if err := setAt(doc, pointer, v); err != nil {
		g.errs = append(g.errs, err)
	}
}

func (g *gateDocs) matchers(doc map[string]any, ms []PackMatcher) {
	for _, m := range ms {
		if w := m.wanted(); len(w) > 0 {
			g.set(doc, m.Pointer, w[0])
		}
	}
}

func (g *gateDocs) record(token string, at any) map[string]any {
	doc := map[string]any{}
	g.set(doc, g.p.Correlation.Pointer, token)
	if at != nil {
		g.set(doc, g.p.Created.Pointer, at)
	}
	g.matchers(doc, g.p.PresentWhen)
	return doc
}

// envelope puts records into the list of the pack.
func (g *gateDocs) envelope(records ...any) any {
	list := append([]any{}, records...)
	if *g.p.Items == "" {
		return list
	}
	doc := map[string]any{}
	g.matchers(doc, g.p.AbsentWhen)
	if at := g.p.Pagination.HasMore; at != "" {
		g.set(doc, at, false)
	}
	tokens, _ := parsePointer(*g.p.Items)
	in := doc
	for _, t := range tokens[:len(tokens)-1] {
		if _, ok := in[t].(map[string]any); !ok {
			in[t] = map[string]any{}
		}
		in = in[t].(map[string]any)
	}
	in[tokens[len(tokens)-1]] = list
	return doc
}

func (g *gateDocs) present(token string, at any) any {
	r := g.record(token, at)
	if g.p.Items == nil {
		return r
	}
	return g.envelope(r)
}

func (g *gateDocs) absent(token string) any {
	if g.p.Items != nil {
		return g.envelope()
	}
	doc := map[string]any{}
	g.set(doc, g.p.Correlation.Pointer, token)
	g.matchers(doc, g.p.AbsentWhen)
	return doc
}

// reply makes an answer with doc: in the body, or for HEAD in the headers.
func (g *gateDocs) reply(status int, doc any) gateReply {
	r := gateReply{status: status, header: http.Header{"Content-Type": {"application/json"}}}
	if g.p.Request.Method == http.MethodHead {
		fields, _ := doc.(map[string]any)
		for k, v := range fields {
			r.header[http.CanonicalHeaderKey(k)] = []string{fmt.Sprint(v)}
		}
		return r
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		g.errs = append(g.errs, err)
	}
	r.body = raw
	return r
}

func (r gateReply) with(name string, values ...string) gateReply {
	r.header = maps.Clone(r.header)
	r.header[http.CanonicalHeaderKey(name)] = values
	return r
}

// withMore says in doc that there are more pages: at pointer, or as has_more.
func withMore(doc any, pointer string) any {
	top, ok := doc.(map[string]any)
	if !ok {
		return map[string]any{"has_more": true, "data": doc}
	}
	if pointer == "" {
		pointer = "/has_more"
	}
	copied := deepCopy(top).(map[string]any)
	tokens, _ := parsePointer(pointer)
	in := copied
	for _, t := range tokens[:len(tokens)-1] {
		next, ok := in[t].(map[string]any)
		if !ok {
			next = map[string]any{}
			in[t] = next
		}
		in = next
	}
	in[tokens[len(tokens)-1]] = true
	return copied
}

func deepCopy(v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[k] = deepCopy(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = deepCopy(x)
		}
		return out
	}
	return v
}

// gateCases builds the cases for a run with token, created at at.
func gateCases(p *ProbePack, token string, at, floor time.Time) ([]gateCase, error) {
	g := &gateDocs{p: p}
	head := p.Request.Method == http.MethodHead
	when := func(t time.Time) any { return formatTime(t, p.Created.Format) }
	presentDoc, absentDoc := g.present(token, when(at)), g.absent(token)
	both := func(status int) []gateReply {
		return []gateReply{g.reply(status, presentDoc), g.reply(status, absentDoc)}
	}
	honest := both(200)
	present, absent := honest[0], honest[1]
	each := func(change func(gateReply) gateReply) []gateReply {
		return []gateReply{change(present), change(absent)}
	}

	var redirects []gateReply
	for _, status := range []int{301, 302} {
		for _, to := range honest {
			r := g.reply(status, absentDoc).with("Location", "/redirected")
			r.follow = &to
			redirects = append(redirects, r)
		}
	}
	notFound := append(both(404), gateReply{status: 404})
	empty := []gateReply{{status: 200}}
	malformed := []gateReply{present.with(p.headerName(), token, token+"0")}
	if !head {
		for _, body := range []string{"{}", "null", "[null]"} {
			empty = append(empty, gateReply{status: 200, body: []byte(body)})
		}
		broken := func(r gateReply, body []byte) gateReply { r.body = body; return r }
		malformed = []gateReply{
			broken(present, present.body[:len(present.body)-1]), broken(absent, absent.body[:len(absent.body)-1]),
			broken(present, append(bytes.Clone(present.body), present.body...)), broken(absent, append(bytes.Clone(absent.body), '}')),
			broken(absent, []byte("<html>"+string(absent.body)+"</html>")),
		}
	}
	more := []gateReply{g.reply(200, withMore(presentDoc, "")), g.reply(200, withMore(absentDoc, ""))}
	if at := p.Pagination.HasMore; at != "" {
		more = append(more, g.reply(200, withMore(presentDoc, at)), g.reply(200, withMore(absentDoc, at)))
	}
	var links []gateReply
	for _, link := range [][]string{{`<https://next.invalid/?page=2>; rel="next"`}, {`<https://next.invalid/?a=1,2>; title="a, b"; rel="last next"`}, {`</first>; rel=first`, `</second>; REL=Next`}} {
		links = append(links, each(func(r gateReply) gateReply { return r.with("Link", link...) })...)
	}
	near := []gateReply{g.reply(200, g.present(token+"0", when(at))), g.reply(200, g.present("0"+token, when(at))), g.reply(200, g.present(token[:len(token)-1], when(at)))}
	if up := strings.ToUpper(token); up != token {
		near = append(near, g.reply(200, g.present(up, when(at))))
	}
	stale := []gateReply{g.reply(200, g.present(token, when(at.Add(-48*time.Hour)))), g.reply(200, g.present(token, when(floor.Add(-2*time.Second)))), g.reply(200, g.present(token, nil))}
	oversized := each(func(r gateReply) gateReply {
		// White space keeps the JSON valid: only the size is wrong.
		if head {
			return r.with("X-Padding", strings.Repeat("x", int(p.bodyLimit())))
		}
		r.body = append(bytes.Clone(r.body), bytes.Repeat([]byte(" "), int(p.bodyLimit()))...)
		return r
	})
	hang := each(func(r gateReply) gateReply { r.hang = true; return r })
	limited := both(429)
	for i := range limited {
		limited[i] = limited[i].with("Retry-After", "1")
	}
	if err := errors.Join(g.errs...); err != nil {
		return nil, fmt.Errorf("no answer can satisfy the pack: %w", err)
	}
	replies := [][]gateReply{redirects, notFound, both(500), limited, empty, more, links, near, stale, malformed, hang, oversized, {present}, {absent}}
	cases := make([]gateCase, len(replies))
	for i, name := range GateCaseNames() {
		cases[i] = gateCase{name, VerdictInconclusive, replies[i]}
	}
	cases[len(cases)-2].want, cases[len(cases)-1].want = VerdictConfirmedCommitted, VerdictConfirmedAbsent
	return cases, nil
}

// headerName is the header that a HEAD pack correlates by.
func (p *ProbePack) headerName() string { return strings.TrimPrefix(p.Correlation.Pointer, "/") }

// adversary is the lying server and the transport that leads every request to it,
// whatever origin the pack names. It notes what the driver did.
type adversary struct {
	http.RoundTripper
	server  *url.URL
	release chan struct{}

	mu    sync.Mutex
	reply gateReply
	sent  []string
}

func (a *adversary) answer(r gateReply) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.reply, a.sent = r, nil
}

func (a *adversary) requests() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sent
}

func (a *adversary) RoundTrip(req *http.Request) (*http.Response, error) {
	a.mu.Lock()
	a.sent = append(a.sent, req.Method+" "+req.URL.String())
	a.mu.Unlock()
	req = req.Clone(req.Context())
	req.URL.Scheme, req.URL.Host, req.Host = a.server.Scheme, a.server.Host, a.server.Host
	return a.RoundTripper.RoundTrip(req)
}

func (a *adversary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	reply := a.reply
	a.mu.Unlock()
	if r.URL.Path == "/redirected" && reply.follow != nil {
		reply = *reply.follow
	}
	wait := func() {
		select {
		case <-a.release:
		case <-r.Context().Done():
		}
	}
	if reply.hang && r.Method == http.MethodHead {
		wait()
		return
	}
	maps.Copy(w.Header(), reply.header)
	w.WriteHeader(reply.status)
	_, _ = w.Write(reply.body)
	if reply.hang {
		_ = http.NewResponseController(w).Flush()
		wait()
	}
}

// VerifyProbePack validates a pack and runs the gate. The error says that the
// pack is not valid or that the gate could not run. Otherwise the report tells
// whether every case passed. It opens a port on 127.0.0.1 and sends nothing
// anywhere else.
func VerifyProbePack(ctx context.Context, p *ProbePack) (*GateReport, error) {
	return runGate(ctx, p, nil)
}

// runGate lets a test put another driver in the place of the real one, to see
// that the gate refuses it.
func runGate(ctx context.Context, p *ProbePack, other func(*PackDriver) Driver) (*GateReport, error) {
	if err := ValidateProbePack(p); err != nil {
		return nil, err
	}
	// A pack may allow less time than a busy machine needs for an honest answer.
	patient := *p
	patient.Request.Timeout = maxPackTimeout.String()
	honest, err := NewPackDriver(&patient)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC().Truncate(time.Second)
	req := ProbeRequest{RunID: "run_gate_5d1e0c", ActionName: "gate", IdempotencyKey: "gate-key-a81f3b", CreatedAt: now.Format(time.RFC3339Nano)}
	want, token, err := p.url(req)
	if err != nil {
		return nil, fmt.Errorf("probe pack: %w", err)
	}
	skew, err := durationOr(p.Created.ClockSkew, defaultClockSkew)
	if err != nil {
		return nil, err
	}
	cases, err := gateCases(p, token, now, now.Add(-skew))
	if err != nil {
		return nil, fmt.Errorf("probe pack: %w", err)
	}

	a := &adversary{RoundTripper: &http.Transport{DisableKeepAlives: true}, release: make(chan struct{})}
	srv := httptest.NewServer(a)
	defer srv.Close()
	defer close(a.release) // before Close, which waits for the handlers
	if a.server, err = url.Parse(srv.URL); err != nil {
		return nil, err
	}
	honest.Client = &http.Client{Transport: a}
	var driver Driver = honest
	if other != nil {
		driver = other(honest)
	}

	report := &GateReport{Gate: GateSchema, Pack: p.Name, PackDigest: p.Digest, Method: p.Request.Method, Origin: p.Request.Origin, Passed: true}
	for _, c := range cases {
		out := GateCase{Name: c.name, Want: c.want, Got: c.want, Passed: true, Answers: len(c.replies)}
		for _, reply := range c.replies {
			a.answer(reply)
			req.Timeout = 0
			if reply.hang {
				req.Timeout = gateHang
			}
			res := driver.Probe(ctx, req)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			sent := a.requests()
			strayed := len(sent) != 1 || sent[0] != p.Request.Method+" "+want
			if out.Reason == "" {
				out.Reason = res.Reason
			}
			if res.Verdict != c.want || strayed {
				out.Got, out.Reason, out.Passed, report.Passed = res.Verdict, res.Reason, false, false
				if strayed {
					out.Reason = fmt.Sprintf("the driver sent %q instead of one request to %s", sent, want)
				}
				break
			}
		}
		report.Cases = append(report.Cases, out)
	}
	return report, nil
}
