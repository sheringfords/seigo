package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/proof"
)

const approveUsage = `usage: seigo approve <run-id> [--actor "..."] [--state <dir>]   (a call that seigo proxy or seigo wrap holds)
   or: seigo approve <run-id> --server <url>                  (a call that a server holds; operator token in SEIGO_TOKEN)`

// cmdApprove approves one held call. A call that the stdio proxy holds is only
// marked: the agent's next identical call sends it. A server sends it at once.
func cmdApprove(args []string) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	actor := fs.String("actor", "", "operator label for the record (defaults to local-operator; a server uses the token's name)")
	stateFlag := fs.String("state", "", "shared state directory of the proxy")
	server := fs.String("server", "", "approve on this Seigo server instead of in the local state directory")
	rest, err := parseAround(fs, args)
	if err != nil {
		return 2
	}
	if len(rest) != 1 {
		fmt.Fprintln(os.Stderr, approveUsage)
		return 2
	}
	runID := strings.TrimSpace(rest[0])
	if *server != "" {
		return approveOnServer(*server, runID, *actor)
	}
	eng, cleanup, err := openEngineWithOptions(false, *stateFlag, "")
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer cleanup()
	run, err := admission.ApproveLocal(context.Background(), eng.Store, eng.Identity, runID, *actor)
	if errors.Is(err, admission.ErrNotLocallyApprovable) {
		fmt.Fprintf(os.Stderr, "error: %v. For a call that a server holds use --server <url>, and for an action `seigo run <action> --approve`.\n", err)
		return 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("Approved Run %s\n", run.ID)
	fmt.Printf("Tool:        %s (%s)\n", run.Inputs["tool"], run.Inputs["scope"])
	fmt.Printf("Arguments:   %v\n", proof.RedactInputs(run.Inputs)["arguments"])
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
