package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/change"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/store"
)

// Codes of a problem. Programs act on them, so none changes its meaning.
const (
	codeUsage             = "usage"              // the command line is wrong
	codeMissing           = "missing_argument"   // missing says what to add
	codeNeedsPerson       = "needs_person"       // only a person at a terminal can decide this
	codeNotFound          = "not_found"          // nothing has this ID
	codeNoConfig          = "no_config"          // there is no seigo.yaml here
	codeBadConfig         = "bad_config"         // seigo.yaml is not valid
	codeUnauthorized      = "unauthorized"       // SEIGO_TOKEN is missing or has the wrong role
	codeServerRefused     = "server_refused"     // the server answered with a refusal
	codeServerUnreachable = "server_unreachable" // nobody answers at the address
	codeNotUncertain      = "not_uncertain"      // the run is settled, or still runs
	codeNoProbe           = "no_probe"           // the action has no reconcile driver
	codeInconclusive      = "probe_inconclusive" // the probe could not tell
	codeTooEarly          = "too_early"          // the request can still arrive at the target
	codeUncertain         = "uncertain_outcome"  // the effect may have happened
	codeHeld              = "approval_required"  // a person decides first
	codeRunning           = "in_flight"          // the run has not ended
	codeDuplicate         = "duplicate_call"     // an equal call was made before
	codeKeyConflict       = "key_conflict"       // the key belongs to another call
	codeNotVerified       = "not_verified"       // the evidence does not hold
	codeNotTrusted        = "not_trusted"        // the evidence holds, and no given key signed it
	codeNotConfirmed      = "not_confirmed"      // the target did not pass the check
	codeFailed            = "failed"
)

// Who can take the next step.
const (
	byAgent  = "agent"
	byPerson = "person"
)

// nextAction is one step that gets the caller further.
type nextAction struct {
	By       string `json:"by"`
	Command  string `json:"command,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Why      string `json:"why,omitempty"`
}

// problem is what a command with --json prints if it does not end with exit code 0.
type problem struct {
	OK           bool        `json:"ok"`
	Code         string      `json:"code"`
	Error        string      `json:"error"`
	ExitCode     int         `json:"exit_code"`
	Missing      []string    `json:"missing,omitempty"`
	RetryAfterMS int64       `json:"retry_after_ms,omitempty"`
	Run          *shownRun   `json:"run,omitempty"`
	Report       any         `json:"report,omitempty"`
	NextAction   *nextAction `json:"next_action,omitempty"`
}

// reply prints what a command has to say: text for a person, or with --json one JSON
// value on standard output and nothing else there.
type reply struct {
	json   bool
	name   string
	usage  string
	stdout io.Writer
	stderr io.Writer
}

// newReply looks for --json before the flags are parsed, so that a wrong flag gets
// its answer as JSON too.
func newReply(name, usage string, args []string) *reply {
	return &reply{json: wantsJSON(args), name: name, usage: usage, stdout: os.Stdout, stderr: os.Stderr}
}

func wantsJSON(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "--": // the rest is the command of a target
			return false
		case "--json", "-json", "--json=true", "-json=true":
			return true
		}
	}
	return false
}

// parse reads the flags, which can stand before and after the other arguments. ok is
// false if the command ends here with exit code 2.
func (a *reply) parse(fs *flag.FlagSet, args []string) (rest []string, ok bool) {
	asJSON := fs.Bool("json", false, "print one JSON value, also for an error, and never ask")
	fs.SetOutput(a.stderr)
	if a.json {
		fs.SetOutput(io.Discard)
	}
	rest, err := parseAround(fs, args)
	if err != nil {
		if a.json {
			a.fail(problem{Code: codeUsage, Error: err.Error(), ExitCode: 2, NextAction: a.help()})
		}
		return nil, false // the flag package has told a person
	}
	a.json = *asJSON
	return rest, true
}

func (a *reply) help() *nextAction {
	return &nextAction{By: byAgent, Command: "seigo help " + strings.Fields(a.name)[0]}
}

// missing ends a command that needs more arguments.
func (a *reply) missing(next *nextAction, names ...string) int {
	if !a.json {
		fmt.Fprintln(a.stderr, a.usage)
		return 2
	}
	if next == nil {
		next = a.help()
	}
	return a.fail(problem{Code: codeMissing, Error: "seigo " + a.name + " needs " + strings.Join(names, " and "), ExitCode: 2, Missing: names, NextAction: next})
}

// needsOne ends a command that takes one argument and has none, or more.
func (a *reply) needsOne(args []string, next *nextAction, name string) int {
	if len(args) > 1 && a.json {
		return a.wrong(fmt.Sprintf("seigo %s takes one %s, not %d", a.name, name, len(args)))
	}
	return a.missing(next, name)
}

// wrong ends a command whose arguments do not go together.
func (a *reply) wrong(text string) int {
	return a.fail(problem{Code: codeUsage, Error: text, ExitCode: 2, NextAction: a.help()})
}

// fail prints a problem and returns its exit code.
func (a *reply) fail(p problem) int {
	if p.ExitCode == 0 {
		p.ExitCode = 1
	}
	if a.json {
		p.OK = false
		a.print(p)
	} else {
		fmt.Fprintf(a.stderr, "error: %s\n", p.Error)
	}
	return p.ExitCode
}

// failed is fail for an error of the store or of a server.
func (a *reply) failed(err error, id string) int {
	return a.fail(problemOf(err, id))
}

func (a *reply) print(v any) {
	enc := json.NewEncoder(a.stdout)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		fmt.Fprintf(a.stderr, "error: %v\n", err)
	}
}

// done prints a result: v, or what text writes.
func (a *reply) done(v any, text func(io.Writer)) int {
	if a.json {
		a.print(v)
	} else {
		text(a.stdout)
	}
	return 0
}

// problemOf says what kind of problem err is and who can do something about it. id is
// the run or session that the command is about, or "".
func problemOf(err error, id string) problem {
	p := problem{Code: codeFailed, Error: err.Error(), ExitCode: 1}
	var status *effect.StatusError
	var quiet *engine.NotQuiescentError
	var dial *net.OpError
	switch {
	case errors.Is(err, store.ErrNotFound), errors.Is(err, change.ErrNotFound):
		p.Code = codeNotFound
		p.NextAction = &nextAction{By: byAgent, Command: "seigo changes --json", Why: "It lists what is known here. For another store add --state or --server."}
	case errors.Is(err, os.ErrNotExist) && strings.Contains(err.Error(), "seigo.yaml"):
		p.Code = codeNoConfig
		p.NextAction = &nextAction{By: byAgent, Command: "seigo init"}
	case errors.Is(err, engine.ErrIdempotencyConflict):
		p.Code = codeKeyConflict
		p.NextAction = &nextAction{By: byAgent, Command: "seigo list --json", Why: "The key names another call. Find out which, and give this intent a key of its own."}
	case strings.HasPrefix(err.Error(), "invalid config "), strings.HasPrefix(err.Error(), "parse config "):
		p.Code = codeBadConfig
		p.NextAction = &nextAction{By: byAgent, Command: "seigo config check", Why: "Correct what the error names."}
	case errors.As(err, &quiet):
		p.Code, p.RetryAfterMS = codeTooEarly, quiet.Wait.Milliseconds()+1
		p.NextAction = &nextAction{By: byAgent, Command: "seigo reconcile --auto " + shellQuote(id) + " --json", Why: "Ask again after retry_after_ms. Do not send the call again."}
	case errors.Is(err, engine.ErrNotReconcilable):
		p.Code = codeNotUncertain
		p.NextAction = &nextAction{By: byAgent, Command: "seigo status " + shellQuote(id) + " --json"}
	case errors.Is(err, engine.ErrNoReconcileDriver):
		p.Code = codeNoProbe
		p.NextAction = settleByPerson(id)
	case errors.As(err, &status):
		p.Code = codeServerRefused
		switch status.Status {
		case http.StatusUnauthorized, http.StatusForbidden:
			p.Code = codeUnauthorized
			p.NextAction = &nextAction{By: byPerson, Why: "SEIGO_TOKEN has to hold the token of an operator. An agent does not get one."}
		case http.StatusNotFound:
			p.Code = codeNotFound
			p.NextAction = &nextAction{By: byAgent, Command: "seigo changes --json"}
		}
	case errors.As(err, &dial):
		p.Code = codeServerUnreachable
		p.NextAction = &nextAction{By: byPerson, Command: "seigo up", Endpoint: "GET /v1/health", Why: "The server has to run at the address in --server or SEIGO_SERVER."}
	}
	return p
}

// settleByPerson is for a run that no probe can settle.
func settleByPerson(id string) *nextAction {
	return &nextAction{By: byPerson, Command: "seigo reconcile " + shellQuote(id) + ` --disposition <succeeded|failed|rolled_back> --reason "..."`,
		Endpoint: "POST /v1/runs/" + id + "/reconcile", Why: "Somebody has to look at the target. Do not send the call again and do not guess."}
}

// shownRun is a run as --json prints it.
type shownRun struct {
	ID             string           `json:"id"`
	Action         string           `json:"action"`
	IdempotencyKey string           `json:"idempotency_key"`
	State          string           `json:"state"`
	Generation     int64            `json:"generation"`
	CreatedAt      string           `json:"created_at"`
	UpdatedAt      string           `json:"updated_at"`
	ExitCode       *int             `json:"exit_code,omitempty"`
	Output         string           `json:"output,omitempty"`
	OutputEncoding string           `json:"output_encoding,omitempty"`
	VerifyOutput   string           `json:"verify_output,omitempty"`
	ErrorSummary   string           `json:"error_summary,omitempty"`
	Attributes     map[string]any   `json:"attributes,omitempty"`
	Reconciliation *shownSettlement `json:"reconciliation,omitempty"`
}

type shownSettlement struct {
	Disposition string `json:"disposition"`
	Actor       string `json:"actor"`
	At          string `json:"at"`
	Reason      string `json:"reason"`
}

func showRun(r store.RunRecord) *shownRun {
	s := &shownRun{ID: r.ID, Action: r.ActionName, IdempotencyKey: r.IdempotencyKey, State: r.State, Generation: r.DispatchGeneration,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, ExitCode: r.ExitCode, VerifyOutput: r.VerifyOutput, ErrorSummary: r.ErrorSummary}
	s.Output, s.OutputEncoding = store.EncodeOutput(r.TargetOutput)
	if r.ReconciliationDisposition != "" {
		s.Reconciliation = &shownSettlement{r.ReconciliationDisposition, r.ReconciliationActor, r.ReconciledAt, r.ReconciliationReason}
	}
	return s
}

// nextFor is what follows from the state of a run, or nil.
func nextFor(r store.RunRecord) *nextAction {
	switch r.State {
	case store.StateUncertain:
		return &nextAction{By: byAgent, Command: "seigo reconcile --auto " + shellQuote(r.ID) + " --json", Why: "It asks the target with the read-only probe of seigo.yaml. Do not send the call again."}
	case store.StateAwaitingApproval:
		return &nextAction{By: byPerson, Command: "seigo show " + shellQuote(r.ID), Why: "A person decides about it. Nothing was sent."}
	}
	return nil
}
