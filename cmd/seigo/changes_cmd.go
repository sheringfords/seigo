package main

import (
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

func cmdChanges(args []string) int {
	fs := flag.NewFlagSet("changes", flag.ContinueOnError)
	where := placeFlags(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	all := fs.Bool("all", false, "list every settled change that the store or server hands out (up to 1000 locally, 50 from a server)")
	limit := fs.Int("limit", 10, "how many settled changes to list after those that wait")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || *limit < 0 {
		fmt.Fprintln(os.Stderr, "usage: seigo changes [--all] [--json] [--limit 10] [--server <url> | --state <dir>]")
		return 2
	}
	if *all {
		*limit = 1000
	}
	l, err := where.list(*limit)
	if err != nil {
		return fail(err)
	}
	l = change.NewList(l.Changes, l.Truncated, *limit)
	if *asJSON {
		return printJSON(os.Stdout, l)
	}
	printChanges(os.Stdout, l)
	return 0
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
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	where := placeFlags(fs)
	asJSON := fs.Bool("json", false, "print JSON")
	ids, err := parseAround(fs, args)
	if err != nil {
		return 2
	}
	if len(ids) != 1 {
		fmt.Fprintln(os.Stderr, "usage: seigo show <id> [--json] [--server <url> | --state <dir>]")
		return 2
	}
	d, err := where.find(ids[0])
	if err != nil {
		return fail(err)
	}
	if *asJSON {
		return printJSON(os.Stdout, d)
	}
	printDetail(os.Stdout, d)
	return 0
}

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

// cmdDeny refuses a held call or discards a shadow session. Both are final and
// send nothing.
func cmdDeny(args []string) int {
	fs := flag.NewFlagSet("deny", flag.ContinueOnError)
	where := placeFlags(fs)
	reason := fs.String("reason", "", "why, for the signed record of a held call")
	actor := fs.String("actor", "", "operator label for a local record (a server uses the token's name)")
	ids, err := parseAround(fs, args)
	if err != nil {
		return 2
	}
	if len(ids) != 1 {
		fmt.Fprintln(os.Stderr, `usage: seigo deny <id> [--reason "..."] [--server <url> | --state <dir>]`)
		return 2
	}
	id, srv := ids[0], where.remote()
	if change.IsSessionID(id) {
		if srv == "" {
			srv = defaultServer()
		}
		if *reason != "" {
			fmt.Fprintln(os.Stderr, "error: a discarded session records no reason; seigo shadow disengage does")
			return 2
		}
		var s shadow.Session
		if err := where.ask(srv, "/v1/shadow/sessions/"+id, decideTimeout, http.MethodDelete, nil, &s); err != nil {
			return fail(err)
		}
		if s.State != shadow.StateDiscarded { // the server only cleaned up
			fmt.Fprintf(os.Stderr, "error: session %s is %s: it is too late to discard it\n", id, s.State)
			return 1
		}
		fmt.Printf("Discarded session %s. Production is unchanged.\n", id)
		return 0
	}
	if srv != "" {
		var out struct {
			By string `json:"denied_by"`
		}
		if err := where.ask(srv, "/v1/runs/"+url.PathEscape(id)+"/deny", readTimeout, http.MethodPost, map[string]string{"reason": *reason}, &out); err != nil {
			return fail(err)
		}
		fmt.Printf("Denied run %s as %s. Nothing was sent.\n", id, out.By)
		return 0
	}
	eng, done, err := openEngineWithOptions(false, where.state, "")
	if err != nil {
		return fail(err)
	}
	defer done()
	run, err := admission.DenyLocal(context.Background(), eng.Store, eng.Identity, id, *actor, *reason)
	if errors.Is(err, admission.ErrNotLocallyApprovable) || errors.Is(err, store.ErrNotFound) {
		err = fmt.Errorf("%w. For a call that a server holds use --server <url>", err)
	}
	if err != nil {
		return fail(err)
	}
	fmt.Printf("Denied run %s. Nothing was sent.\n", run.ID)
	return 0
}

// promoteSession is seigo approve for a shadow session. seen is the signature
// of the witness that the steward looked at. Without it this shows the session
// and asks, and sends the witness that it showed.
func promoteSession(server, id, seen string) int {
	path := "/v1/shadow/sessions/" + id
	var s shadow.Session
	if seen == "" {
		if err := (place{}).ask(server, path, readTimeout, http.MethodGet, nil, &s); err != nil {
			return fail(err)
		}
		// Any other state needs no decision: the server continues what was
		// started, repeats its answer or refuses.
		if s.State == shadow.StateVerified && s.Witness != nil {
			if err := confirmPromotion(&s); err != nil {
				return fail(err)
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
		return fail(err)
	}
	fmt.Printf("Promoted session %s\nState:       %s\nSteward:     %s\n", id, s.State, s.Steward)
	if s.Commit != "" {
		fmt.Printf("Commit:      %s\n", s.Commit)
	}
	if s.State != shadow.StatePromoted {
		fmt.Println("An API call of the promotion failed. See: seigo show " + id)
		return 1
	}
	return 0
}

// seenWitness names the verification that a promotion is about.
const seenWitness = "X-Seigo-Seen-Witness"

// confirmPromotion shows what was verified and asks a person to type the
// session's ID.
func confirmPromotion(s *shadow.Session) error {
	in := approveTerminal()
	if in == nil {
		return fmt.Errorf("a person has to confirm this promotion at a terminal. Without one, look at it with seigo show %s and name the witness that you saw: --witness <signature>", s.ID)
	}
	printDetail(os.Stdout, &change.Detail{Change: change.FromSession(s), Session: s})
	fmt.Print("Type the session ID to promote exactly this to production: ")
	return typed(in, s.ID)
}

// verifySession runs a session's checks on its server.
func verifySession(server, id string) int {
	var s shadow.Session
	if err := (place{}).ask(server, "/v1/shadow/sessions/"+id+"/verify", decideTimeout, http.MethodPost, nil, &s); err != nil {
		return fail(err)
	}
	d := &change.Detail{Change: change.FromSession(&s), Session: &s}
	printDetail(os.Stdout, d)
	if s.State != shadow.StateVerified {
		return 1
	}
	return 0
}

// verifyRun checks the signed record of a run in the local state directory
// against this installation's own key.
func verifyRun(state, id string) int {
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
		fmt.Fprintf(os.Stderr, "VERIFY FAILED: %v\n", err)
		return 1
	}
	fmt.Printf("EVENT SIGNATURES VERIFIED (this installation's own key, excludes summary and claims)\n")
	fmt.Printf("  Run ID:          %s\n  Events Verified: %d\n  Signing Key:     %s\n", res.RunID, res.EventsVerified, res.KeyID)
	return 0
}
