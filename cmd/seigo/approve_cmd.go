package main

import (
	"bufio"
	"context"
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
	"github.com/sheringfords/seigo/internal/store"
)

const approveUsage = `usage: seigo approve <run-id> [--actor "..."] [--state <dir>]   (a call that seigo proxy or seigo wrap holds; asks at a terminal)
   or: seigo approve <run-id> --server <url>                  (a call that a server holds; operator token in SEIGO_TOKEN)
   or: seigo approve <session> [--witness <signature>] [--server <url>]
       (promote a verified shadow session; its stewards only. Shows what was verified and asks at a
       terminal. --witness names the verification that you looked at, and does not ask)
  --json prints one JSON value and never asks: what needs a person is refused`

// approveTerminal is where a person confirms a local approval, or nil if there
// is none. Tests replace it.
var approveTerminal = func() io.Reader {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return nil
	}
	return os.Stdin
}

// terminal is where a person can be asked. With --json nobody is: the question would
// stand in the middle of the output.
func (a *reply) terminal() io.Reader {
	if a.json {
		return nil
	}
	return approveTerminal()
}

// confirmApproval shows the held call and asks a person to type its run ID. The
// agent that asked for the call usually runs as the same user and may have a
// shell, so there is no flag that skips this.
func (a *reply) confirmApproval(run store.RunRecord) error {
	in := a.terminal()
	if in == nil {
		return errors.New("a person has to confirm this approval at a terminal; there is no flag to skip it. An approval by a program needs a server (--server) and an operator token")
	}
	// The arguments come from the agent: quoted, they cannot write to the screen.
	fmt.Printf("Run:         %s\nTool:        %+q (%+q)\nArguments:   %+q\n", run.ID, run.Inputs["tool"], run.Inputs["scope"], fmt.Sprint(proof.RedactInputs(run.Inputs)["arguments"]))
	fmt.Print("Type the run ID to approve this call: ")
	return typed(in, run.ID)
}

// typed reads one line, which must be the ID.
func typed(in io.Reader, id string) error {
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" || strings.TrimSpace(line) != id {
		return errors.New("not approved")
	}
	return nil
}

// cmdApprove approves one held call. A call that the stdio proxy holds is only
// marked: the agent's next identical call sends it. A server sends it at once.
func cmdApprove(args []string) int {
	a := newReply("approve", approveUsage, args)
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	actor := fs.String("actor", "", "operator label for the record (defaults to local-operator; a server uses the token's name)")
	stateFlag := fs.String("state", "", "shared state directory of the proxy")
	server := fs.String("server", "", "approve on this Seigo server instead of in the local state directory")
	witness := fs.String("witness", "", "for a shadow session: signature of the witness that you looked at (seigo show prints it)")
	rest, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	*witness = strings.TrimSpace(*witness)
	if len(rest) != 1 {
		return a.needsOne(rest, listChanges, "<id>")
	}
	runID := strings.TrimSpace(rest[0])
	if *witness != "" && !change.IsSessionID(runID) {
		return a.wrong("--witness is for a shadow session, and " + runID + " is none")
	}
	if change.IsSessionID(runID) {
		if *server == "" {
			*server = defaultServer()
		}
		return promoteSession(a, *server, runID, *witness)
	}
	if *server != "" {
		return approveOnServer(a, *server, runID, *actor)
	}
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		return a.failed(err, runID)
	}
	defer cleanup()
	held, err := admission.HeldLocally(context.Background(), eng.Store, runID)
	if srv := (place{state: *stateFlag}).remote(); srv != "" && (errors.Is(err, admission.ErrNotLocallyApprovable) || errors.Is(err, store.ErrNotFound)) {
		return approveOnServer(a, srv, runID, *actor)
	}
	if errors.Is(err, admission.ErrNotLocallyApprovable) {
		return a.failed(fmt.Errorf("%w. For a call that a server holds use --server <url>, and for an action `seigo run <action> --approve`", err), runID)
	}
	if err != nil {
		return a.failed(err, runID)
	}
	if err := a.confirmApproval(held); err != nil {
		return a.fail(problem{Code: codeNeedsPerson, Error: err.Error(), Missing: []string{"terminal"},
			NextAction: &nextAction{By: byPerson, Command: "seigo approve " + shellQuote(runID), Why: "A person types the run ID at a terminal. Tell them, and wait."}})
	}
	run, err := admission.ApproveLocal(context.Background(), eng.Store, eng.Identity, runID, *actor)
	if err != nil {
		return a.failed(err, runID)
	}
	return a.done(decided{OK: true, ID: run.ID, Kind: change.KindCall, State: run.State, By: *actor}, func(w io.Writer) {
		fmt.Fprintf(w, "Approved Run %s\n", run.ID)
		fmt.Fprintln(w, "Nothing was sent yet. The agent's next identical call sends it, once.")
	})
}

func approveOnServer(a *reply, server, runID, actor string) int {
	c, err := effect.NewClient(server, os.Getenv("SEIGO_TOKEN"), 10*time.Minute)
	if err != nil {
		return a.failed(err, runID)
	}
	var out struct {
		By  string `json:"approved_by"`
		Run struct {
			State string
		} `json:"run"`
	}
	if _, err := c.JSON(context.Background(), http.MethodPost, "/v1/runs/"+url.PathEscape(runID)+"/approve", map[string]any{"actor": actor}, &out); err != nil {
		return a.failed(err, runID)
	}
	return a.done(decided{OK: true, ID: runID, Kind: change.KindCall, State: out.Run.State, By: out.By, Sent: true}, func(w io.Writer) {
		fmt.Fprintf(w, "Approved Run %s\nState:       %s\nActor:       %s\n", runID, out.Run.State, out.By)
	})
}
