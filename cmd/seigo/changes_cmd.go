package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/statedir"
	"github.com/sheringfords/seigo/internal/store"
)

// place is where changes are read and decided: a server, or the local state
// directory of seigo proxy and seigo run.
type place struct{ server, state string }

func placeFlags(fs *flag.FlagSet) *place {
	p := &place{}
	fs.StringVar(&p.server, "server", "", "Seigo server URL (or set SEIGO_SERVER); the operator token is in SEIGO_TOKEN")
	fs.StringVar(&p.state, "state", "", "local state directory, instead of a server")
	return p
}

// remote returns the server to ask, or "" for the local state directory. A
// --state on the command line wins over SEIGO_SERVER.
func (p place) remote() string {
	if p.server != "" {
		return p.server
	}
	if resolveStateFlag(p.state) != "" {
		return ""
	}
	return os.Getenv("SEIGO_SERVER")
}

// readTimeout is for questions, decideTimeout for decisions: an approval waits
// for the target's answer, and a promotion can build an index.
const (
	readTimeout   = 30 * time.Second
	decideTimeout = 90 * time.Minute
)

func (p place) ask(server, path string, timeout time.Duration, method string, in, out any, headers ...string) error {
	return askAs(os.Getenv("SEIGO_TOKEN"), server, path, timeout, method, in, out, headers...)
}

func askAs(token, server, path string, timeout time.Duration, method string, in, out any, headers ...string) error {
	c, err := effect.NewClient(server, token, timeout)
	if err != nil {
		return err
	}
	_, err = c.JSON(context.Background(), method, path, in, out, headers...)
	return err
}

func (p place) list(recent int) (*change.List, error) {
	if s := p.remote(); s != "" {
		l := &change.List{}
		return l, p.ask(s, "/v1/changes", readTimeout, http.MethodGet, nil, l)
	}
	eng, done, err := openEngineWithOptions(false, p.state, "")
	if err != nil {
		return nil, err
	}
	defer done()
	return change.Local(context.Background(), eng.Store, recent)
}

func (p place) find(id string) (*change.Detail, error) {
	if s := p.remote(); s != "" {
		d := &change.Detail{}
		return d, p.ask(s, "/v1/changes/"+url.PathEscape(id), readTimeout, http.MethodGet, nil, d)
	}
	eng, done, err := openEngineWithOptions(false, p.state, "")
	if err != nil {
		return nil, err
	}
	defer done()
	return change.Find(context.Background(), eng.Store, id)
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	return 1
}

func printJSON(w io.Writer, v any) int {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fail(err)
	}
	return 0
}

const changesUsage = "usage: seigo changes [--all] [--json] [--limit 10] [--server <url> | --state <dir>]"

func cmdChanges(args []string) int {
	a := newReply("changes", changesUsage, args)
	fs := flag.NewFlagSet("changes", flag.ContinueOnError)
	where := placeFlags(fs)
	all := fs.Bool("all", false, "list every settled change that the store or server hands out (up to 1000 locally, 50 from a server)")
	limit := fs.Int("limit", 10, "how many settled changes to list after those that wait")
	rest, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(rest) != 0 || *limit < 0 {
		return a.wrong("seigo changes takes no argument, and --limit is 0 or more")
	}
	if *all {
		*limit = 1000
	}
	l, err := where.list(*limit)
	if err != nil {
		return a.failed(err, "")
	}
	l = change.NewList(l.Changes, l.Truncated, *limit)
	return a.done(struct {
		OK bool `json:"ok"`
		*change.List
	}{true, l}, func(w io.Writer) { printChanges(w, l) })
}

func printChanges(w io.Writer, l *change.List) {
	if len(l.Changes) == 0 {
		fmt.Fprintln(w, "No changes yet. See one: seigo up --demo")
		return
	}
	switch l.Waiting {
	case 0:
		fmt.Fprintln(w, "Nothing waits for you.")
	case 1:
		fmt.Fprintln(w, "1 change waits for you.")
	default:
		fmt.Fprintf(w, "%d changes wait for you.\n", l.Waiting)
	}
	if l.Truncated {
		fmt.Fprintln(w, "More wait than are shown here.")
	}
	fmt.Fprintf(w, "\n  %-22s %-20s %-16s %s\n", "ID", "STATUS", "AGENT", "WHAT")
	for _, c := range l.Changes {
		mark := " "
		if c.Waits {
			mark = "*"
		}
		fmt.Fprintf(w, "%s %-22s %-20s %-16s %s\n", mark, change.Text(c.ID), c.Status, change.Text(c.Agent), change.Text(c.Title))
	}
	fmt.Fprintln(w, "\nNext: seigo show <id>, then seigo approve <id> or seigo deny <id>")
}

func cmdShow(args []string) int {
	a := newReply("show", "usage: seigo show <id> [--json] [--server <url> | --state <dir>]", args)
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	where := placeFlags(fs)
	ids, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(ids) != 1 {
		return a.needsOne(ids, listChanges, "<id>")
	}
	d, err := where.find(ids[0])
	if err != nil {
		return a.failed(err, ids[0])
	}
	return a.done(struct {
		OK bool `json:"ok"`
		*change.Detail
	}{true, d}, func(w io.Writer) { printDetail(w, d) })
}

// listChanges is the next step of a caller that has no ID.
var listChanges = &nextAction{By: byAgent, Command: "seigo changes --json", Why: "It lists the changes and their IDs."}

func printDetail(w io.Writer, d *change.Detail) {
	line := func(name, value string) {
		if value != "" {
			fmt.Fprintf(w, "%-12s %s\n", name+":", change.Text(value))
		}
	}
	c := d.Change
	line("Change", c.ID+" ("+c.Kind+")")
	line("What", c.Title)
	line("Status", c.Status+" ("+c.State+")")
	line("Why", c.Reason)
	line("Known", c.Promise)
	line("Agent", c.Agent)
	line("Created", c.CreatedAt)
	if r := d.Run; r != nil {
		body := r.Inputs["_http_body"]
		if body == "" {
			body = r.Inputs["arguments"]
		}
		line("Input", clip(body, 2000))
		line("Answer", clip(shownOutput(r.TargetOutput), 2000))
		var snap struct {
			Policy string `json:"policy_rev"`
			Tool   string `json:"tool_schema_hash"`
		}
		_ = json.Unmarshal([]byte(r.SemanticSnapshot), &snap)
		line("Policy", snap.Policy)
		line("Tool pin", snap.Tool)
	}
	if s := d.Session; s != nil {
		printSession(w, s, line)
	}
	if t := d.Transaction; t != nil {
		for _, id := range t.StepOrder {
			if st := t.Steps[id]; st != nil {
				line("Step", fmt.Sprintf("%s %s %s %s", st.ID, st.State, st.Action, st.RunID))
			}
		}
	}
	for i, ev := range d.Events {
		if i == 0 {
			fmt.Fprintln(w, "Record:")
		}
		summary := ev.Summary
		if other, _ := ev.Details["same_effect_as"].(string); other != "" {
			summary += ": " + other
		}
		fmt.Fprintf(w, "  %s  %-26s %s\n", ev.TimestampUTC, ev.EventType, change.Text(summary))
	}
	if len(c.Actions) > 0 {
		fmt.Fprintf(w, "You can:     %s\n", strings.Join(commandsFor(c), "\n             "))
	}
}

func printSession(w io.Writer, s *shadow.Session, line func(string, string)) {
	for _, ch := range s.Changes {
		line("SQL", ch.Name+": "+clip(ch.SQL, 1000))
	}
	for _, in := range s.Intents {
		line("Call", in.Method+" "+in.Target+in.Path+" "+clip(in.Body, 500))
	}
	r := s.Report
	if r == nil {
		return
	}
	line("Candidate", r.Candidate)
	if r.Database != nil {
		raw, _ := json.Marshal(r.Database)
		line("Database", clip(string(raw), 2000))
	}
	if r.DatabaseCopy != nil {
		line("Database copy", r.DatabaseCopy.String())
	}
	if t := r.Migration; t != nil { // observed on the copy, and decides nothing
		for _, l := range t.Locks {
			if !l.New {
				line("Lock", l.Mode+" on "+l.Kind+" "+l.Relation)
			}
		}
		for _, x := range t.Rewrites {
			line("Rewrites", x.Kind+" "+x.Relation)
		}
		for _, x := range t.Rows {
			line("Rows", fmt.Sprintf("%s: %d inserted, %d updated, %d deleted", x.Relation, x.Inserted, x.Updated, x.Deleted))
		}
		if t.Omitted > 0 {
			line("Omitted", fmt.Sprintf("%d more entries", t.Omitted))
		}
		for _, x := range t.NotObserved {
			line("Not observed", x)
		}
	}
	for _, f := range r.Failures {
		line("Failed", f)
	}
	if r.Replay != nil {
		line("Replay", fmt.Sprintf("%d of %d recorded requests get the same answer", r.Replay.Passed, r.Replay.Total))
		for _, x := range r.Replay.Regressions {
			line("Differs", x.Request+": "+strings.Join(x.Diffs, "; "))
		}
	}
	if s.Witness != nil {
		line("Witness", s.Witness.Signature+" (signed at "+s.Witness.IssuedAt+")")
	}
}

// commandsFor names a command for each action.
func commandsFor(c change.Change) []string {
	var out []string
	for _, a := range c.Actions {
		switch a {
		case change.ActApprove, change.ActPromote:
			out = append(out, "seigo approve "+c.ID)
		case change.ActDeny, change.ActDiscard:
			out = append(out, "seigo deny "+c.ID)
		case change.ActVerify:
			out = append(out, "seigo verify "+c.ID)
		case change.ActProbe:
			out = append(out, "seigo reconcile --auto "+c.ID)
		case change.ActReconcile:
			out = append(out, "seigo reconcile "+c.ID+` --disposition <succeeded|failed|rolled_back> --reason "..."`)
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + fmt.Sprintf(" ... (%d bytes in all, see --json)", len(s))
}

// decided is what --json prints about a decision.
type decided struct {
	OK      bool   `json:"ok"`
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	State   string `json:"state"`
	By      string `json:"by,omitempty"`
	Commit  string `json:"commit,omitempty"`
	Witness string `json:"witness,omitempty"`
	// Sent says whether the target was called now.
	Sent bool `json:"sent"`
}

// cmdDeny refuses a held call or discards a shadow session. Both are final and
// send nothing.
func cmdDeny(args []string) int {
	a := newReply("deny", `usage: seigo deny <id> [--reason "..."] [--json] [--server <url> | --state <dir>]`, args)
	fs := flag.NewFlagSet("deny", flag.ContinueOnError)
	where := placeFlags(fs)
	reason := fs.String("reason", "", "why, for the signed record of a held call")
	actor := fs.String("actor", "", "operator label for a local record (a server uses the token's name)")
	ids, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	if len(ids) != 1 {
		return a.needsOne(ids, listChanges, "<id>")
	}
	id, srv := ids[0], where.remote()
	if change.IsSessionID(id) {
		if srv == "" {
			srv = defaultServer()
		}
		if *reason != "" {
			return a.wrong("a discarded session records no reason; seigo shadow disengage does")
		}
		var s shadow.Session
		if err := where.ask(srv, "/v1/shadow/sessions/"+id, decideTimeout, http.MethodDelete, nil, &s); err != nil {
			return a.failed(err, id)
		}
		if s.State != shadow.StateDiscarded { // the server only cleaned up
			return a.fail(problem{Code: codeFailed, Error: fmt.Sprintf("session %s is %s: it is too late to discard it", id, s.State)})
		}
		return a.done(decided{OK: true, ID: id, Kind: change.KindSession, State: string(s.State)}, func(w io.Writer) {
			fmt.Fprintf(w, "Discarded session %s. Production is unchanged.\n", id)
		})
	}
	if srv != "" {
		var out struct {
			By  string `json:"denied_by"`
			Run struct {
				State string
			} `json:"run"`
		}
		if err := where.ask(srv, "/v1/runs/"+url.PathEscape(id)+"/deny", readTimeout, http.MethodPost, map[string]string{"reason": *reason}, &out); err != nil {
			return a.failed(err, id)
		}
		return a.done(decided{OK: true, ID: id, Kind: change.KindCall, State: cmp.Or(out.Run.State, store.StateFailed), By: out.By}, func(w io.Writer) {
			fmt.Fprintf(w, "Denied run %s as %s. Nothing was sent.\n", id, out.By)
		})
	}
	eng, done, err := openEngineWithOptions(false, where.state, "")
	if err != nil {
		return a.failed(err, id)
	}
	defer done()
	run, err := admission.DenyLocal(context.Background(), eng.Store, eng.Identity, id, *actor, *reason)
	if errors.Is(err, admission.ErrNotLocallyApprovable) || errors.Is(err, store.ErrNotFound) {
		err = fmt.Errorf("%w. For a call that a server holds use --server <url>", err)
	}
	if err != nil {
		return a.failed(err, id)
	}
	return a.done(decided{OK: true, ID: run.ID, Kind: change.KindCall, State: store.StateFailed, By: *actor}, func(w io.Writer) {
		fmt.Fprintf(w, "Denied run %s. Nothing was sent.\n", run.ID)
	})
}

// promoteSession is seigo approve for a shadow session. seen is the signature
// of the witness that the steward looked at. Without it this shows the session
// and asks, and sends the witness that it showed.
func promoteSession(a *reply, server, id, seen string) int {
	path := "/v1/shadow/sessions/" + id
	var s shadow.Session
	if seen == "" {
		if err := (place{}).ask(server, path, readTimeout, http.MethodGet, nil, &s); err != nil {
			return a.failed(err, id)
		}
		// Any other state needs no decision: the server continues what was
		// started, repeats its answer or refuses.
		if s.State == shadow.StateVerified && s.Witness != nil {
			if err := a.confirmPromotion(&s); err != nil {
				return a.fail(problem{Code: codeNeedsPerson, Error: err.Error(), Missing: []string{"--witness"},
					NextAction: &nextAction{By: byPerson, Command: "seigo show " + id + " --json", Endpoint: "POST " + path + "/promote",
						Why: "A steward looks at the verification and names it: --witness <session.witness.signature>."}})
			}
			seen = s.Witness.Signature
		}
	}
	var headers []string
	if seen != "" {
		headers = []string{seenWitness, seen}
	}
	s = shadow.Session{}
	if err := (place{}).ask(server, path+"/promote", decideTimeout, http.MethodPost, nil, &s, headers...); err != nil {
		return a.failed(err, id)
	}
	if s.State != shadow.StatePromoted {
		return a.fail(problem{Code: codeFailed, Error: fmt.Sprintf("session %s is %s: an API call of the promotion failed", id, s.State),
			NextAction: &nextAction{By: byPerson, Command: "seigo show " + id}})
	}
	return a.done(decided{OK: true, ID: id, Kind: change.KindSession, State: string(s.State), By: s.Steward, Commit: s.Commit, Witness: seen, Sent: true}, func(w io.Writer) {
		fmt.Fprintf(w, "Promoted session %s\nState:       %s\nSteward:     %s\n", id, s.State, s.Steward)
		if s.Commit != "" {
			fmt.Fprintf(w, "Commit:      %s\n", s.Commit)
		}
	})
}

// seenWitness names the verification that a promotion is about.
const seenWitness = "X-Seigo-Seen-Witness"

// confirmPromotion shows what was verified and asks a person to type the
// session's ID.
func (a *reply) confirmPromotion(s *shadow.Session) error {
	in := a.terminal()
	if in == nil {
		return fmt.Errorf("a person has to confirm this promotion at a terminal. Without one, look at it with seigo show %s and name the witness that you saw: --witness <signature>", s.ID)
	}
	printDetail(os.Stdout, &change.Detail{Change: change.FromSession(s), Session: s})
	fmt.Print("Type the session ID to promote exactly this to production: ")
	return typed(in, s.ID)
}

// verifySession runs a session's checks on its server.
func (v *verification) verifySession(server, id string) int {
	v.kind = change.KindSession
	var s shadow.Session
	if err := (place{}).ask(server, "/v1/shadow/sessions/"+id+"/verify", decideTimeout, http.MethodPost, nil, &s); err != nil {
		v.cause = err
		fmt.Fprintf(v.stderr, "error: %v\n", err)
		return 1
	}
	d := &change.Detail{Change: change.FromSession(&s), Session: &s}
	v.report = d
	printDetail(v.stdout, d)
	if s.State != shadow.StateVerified {
		if v.json {
			fmt.Fprintf(v.stderr, "error: the session is %s: %s\n", s.State, strings.Join(reportFailures(&s), "; "))
		}
		return 1
	}
	return 0
}

func reportFailures(s *shadow.Session) []string {
	if s.Report == nil {
		return nil
	}
	return s.Report.Failures
}

// verifyRun checks the signed record of a run in the local state directory
// against this installation's own key.
func (v *verification) verifyRun(state, id string) int {
	v.kind, v.keys = "run", "own"
	fail := func(err error) int {
		v.cause = err
		fmt.Fprintf(v.stderr, "error: %v\n", err)
		return 1
	}
	eng, done, err := openEngineWithOptions(false, state, "")
	if err != nil {
		return fail(err)
	}
	b, err := eng.BuildProof(context.Background(), id)
	if errors.Is(err, store.ErrNotFound) && strings.TrimSpace(resolveStateFlag(state)) == "" {
		done()
		serveDir := statedir.ResolveServe(workDir(), "").Dir
		if serveEng, serveDone, sErr := openEngineWithOptions(false, serveDir, ""); sErr == nil {
			eng, done = serveEng, serveDone
			b, err = eng.BuildProof(context.Background(), id)
		}
	}
	defer done()
	if err != nil {
		return fail(err)
	}
	res, err := proof.VerifyBundleWithKeys(*b, keyFiles{eng.Identity.KeyID: eng.Identity.PublicKey})
	if err != nil {
		fmt.Fprintf(v.stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Fprintf(v.stdout, "EVENT SIGNATURES VERIFIED (this installation's own key, excludes summary and claims)\n")
	fmt.Fprintf(v.stdout, "  Run ID:          %s\n  Events Verified: %d\n  Signing Key:     %s\n", oneLine(res.RunID), res.EventsVerified, res.KeyID)
	return 0
}
