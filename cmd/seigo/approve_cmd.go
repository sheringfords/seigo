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
       terminal. --witness names the verification that you looked at, and does not ask)`

// approveTerminal is where a person confirms a local approval, or nil if there
// is none. Tests replace it.
var approveTerminal = func() io.Reader {
	if !isTerminal(os.Stdin) || !isTerminal(os.Stdout) {
		return nil
	}
	return os.Stdin
}

// confirmApproval shows the held call and asks a person to type its run ID. The
// agent that asked for the call usually runs as the same user and may have a
// shell, so there is no flag that skips this.
func confirmApproval(run store.RunRecord) error {
	in := approveTerminal()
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
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	actor := fs.String("actor", "", "operator label for the record (defaults to local-operator; a server uses the token's name)")
	stateFlag := fs.String("state", "", "shared state directory of the proxy")
	server := fs.String("server", "", "approve on this Seigo server instead of in the local state directory")
	witness := fs.String("witness", "", "for a shadow session: signature of the witness that you looked at (seigo show prints it)")
	rest, err := parseAround(fs, args)
	if err != nil {
		return 2
	}
	*witness = strings.TrimSpace(*witness)
	if len(rest) != 1 || *witness != "" && !change.IsSessionID(strings.TrimSpace(rest[0])) {
		fmt.Fprintln(os.Stderr, approveUsage)
		return 2
	}
	runID := strings.TrimSpace(rest[0])
	if change.IsSessionID(runID) {
		if *server == "" {
			*server = defaultServer()
		}
		return promoteSession(*server, runID, *witness)
	}
	if *server != "" {
		return approveOnServer(*server, runID, *actor)
	}
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()
	held, err := admission.HeldLocally(context.Background(), eng.Store, runID)
	if srv := (place{state: *stateFlag}).remote(); srv != "" && (errors.Is(err, admission.ErrNotLocallyApprovable) || errors.Is(err, store.ErrNotFound)) {
		return approveOnServer(srv, runID, *actor)
	}
	if err == nil {
		err = confirmApproval(held)
	}
	if err != nil && !errors.Is(err, admission.ErrNotLocallyApprovable) {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v. For a call that a server holds use --server <url>, and for an action `seigo run <action> --approve`.\n", err)
		return 1
	}
	run, err := admission.ApproveLocal(context.Background(), eng.Store, eng.Identity, runID, *actor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("Approved Run %s\n", run.ID)
	fmt.Println("Nothing was sent yet. The agent's next identical call sends it, once.")
	return 0
}

func approveOnServer(server, runID, actor string) int {
	c, err := effect.NewClient(server, os.Getenv("SEIGO_TOKEN"), 10*time.Minute)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	var out struct {
		By  string `json:"approved_by"`
		Run struct {
			State string
		} `json:"run"`
	}
	if _, err := c.JSON(context.Background(), http.MethodPost, "/v1/runs/"+url.PathEscape(runID)+"/approve", map[string]any{"actor": actor}, &out); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("Approved Run %s\nState:       %s\nActor:       %s\n", runID, out.Run.State, out.By)
	return 0
}
