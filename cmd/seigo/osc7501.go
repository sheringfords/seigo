package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/config"
)

// The OSC 7501 emitter shows the state of Seigo's runs in terminals that
// implement the Program Status Protocol (revision 0.4). It reads the server's
// event stream and writes escape sequences. It sends nothing to the server but
// GET requests, and nothing reads a decision from what it prints.

const (
	oscApp   = "seigo"
	oscRoot  = "seigo"
	oscRetry = 2 * time.Second
	oscText  = 2048 // decoded bytes that msg may have
)

// oscReport formats one report. msg is made of one printable line.
func oscReport(state, kind, id, msg string) string {
	var b strings.Builder
	b.WriteString("\x1b]7501;state=" + state)
	if kind != "" {
		b.WriteString(":kind=" + kind)
	}
	b.WriteString(":id=" + id)
	if state != "clear" {
		b.WriteString(":app=" + oscApp)
	}
	msg = strings.Map(func(c rune) rune {
		if c < ' ' || c >= 0x7f && c < 0xa0 || c == utf8.RuneError {
			return ' '
		}
		return c
	}, msg)
	for len(msg) > oscText {
		_, size := utf8.DecodeLastRuneInString(msg)
		msg = msg[:len(msg)-size]
	}
	if msg != "" {
		b.WriteString(":msg=" + base64.StdEncoding.EncodeToString([]byte(msg)))
	}
	b.WriteString("\x1b\\")
	return b.String()
}

// oscState maps a run's state in the ledger to a status and a word for people.
func oscState(runState string) (state, kind, what string) {
	switch runState {
	case "PENDING", "DISPATCHED":
		return "working", "", "running"
	case "RETRYABLE_CONFLICT":
		return "working", "", "waiting for a lock"
	case "AWAITING_APPROVAL":
		return "blocked", "permission", "waiting for approval"
	case "REPORTED_SUCCESS", "VERIFIED":
		return "done", "", "done"
	case "RECONCILED":
		return "done", "", "reconciled by an operator"
	case "FAILED":
		return "error", "", "failed or refused"
	case "UNCERTAIN":
		return "error", "", "outcome unknown: reconcile it"
	}
	return "", "", ""
}

// oscRun reports one run. Its ID is its record, below the emitter's own.
func oscRun(id, action, runState string) string {
	state, kind, what := oscState(runState)
	segment := strings.Map(func(c rune) rune {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("_.-", c) {
			return c
		}
		return '-'
	}, id)
	if state == "" || segment == "" {
		return ""
	}
	return oscReport(state, kind, oscRoot+"/"+segment[:min(32, len(segment))], action+": "+what)
}

// directClient sends a token to the server it was given for and to nobody
// else: not to a proxy from the environment, nor where a redirect leads.
func directClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// warnPlaintext says so when a token would cross a network unencrypted.
func warnPlaintext(base string, out io.Writer) {
	u, err := url.Parse(base)
	if err == nil && strings.EqualFold(u.Scheme, "http") && !config.LoopbackHost(u.Hostname()) && !strings.EqualFold(u.Hostname(), "localhost") {
		fmt.Fprintf(out, "seigo: warning: http://%s is not encrypted: others on the network can read SEIGO_TOKEN and the events; use https\n", u.Host)
	}
}

func watchOSC(base string) int {
	warnPlaintext(base, os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		err := streamOSC(ctx, base, os.Getenv("SEIGO_TOKEN"), os.Stdout)
		if ctx.Err() != nil {
			return 0
		}
		fmt.Fprintf(os.Stderr, "seigo watch: %v\n", err)
		if errors.Is(err, errOSCRefused) {
			return 1
		}
		select {
		case <-ctx.Done():
			return 0
		case <-time.After(oscRetry):
		}
	}
}

var errOSCRefused = errors.New("the server refuses the event stream: SEIGO_TOKEN must hold an operator's token")

// streamOSC reports runs until the stream ends, and then removes its reports:
// what it can no longer see, it does not claim.
func streamOSC(ctx context.Context, base, token string, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	client := directClient(0) // the stream has no end
	get := func(path string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+path, nil)
		if err != nil {
			return nil, errors.New("invalid server URL")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, errOSCRefused
		}
		return nil, fmt.Errorf("GET %s: status %d", path, resp.StatusCode)
	}
	events, err := get("/v1/events")
	if err != nil {
		return err
	}
	defer events.Body.Close()
	defer func() { _, _ = io.WriteString(out, oscReport("clear", "", oscRoot, "")) }()
	lines := bufio.NewReader(events.Body)
	// The first line says that the stream has a position. Runs that were open
	// before that come from the list.
	if _, err := lines.ReadString('\n'); err != nil {
		return errors.New("the event stream ended")
	}
	list, err := get("/v1/runs")
	if err != nil {
		return err
	}
	var open struct {
		Runs []struct{ ID, ActionName, State string } `json:"runs"`
	}
	err = json.NewDecoder(list.Body).Decode(&open)
	_ = list.Body.Close()
	if err != nil {
		return errors.New("the list of runs is unreadable")
	}
	for _, r := range open.Runs {
		if state, _, _ := oscState(r.State); state == "working" || state == "blocked" {
			if _, err := io.WriteString(out, oscRun(r.ID, r.ActionName, r.State)); err != nil {
				return err
			}
		}
	}
	for {
		line, err := lines.ReadString('\n')
		if err != nil {
			return errors.New("the event stream ended")
		}
		data, ok := strings.CutPrefix(strings.TrimSpace(line), "data: ")
		if !ok {
			continue
		}
		var e struct {
			RunState string `json:"run_state"`
			Event    struct {
				RunID  string `json:"run_id"`
				Action string `json:"action_name"`
			} `json:"event"`
		}
		if json.Unmarshal([]byte(data), &e) != nil || e.Event.RunID == "" {
			continue
		}
		if _, err := io.WriteString(out, oscRun(e.Event.RunID, e.Event.Action, e.RunState)); err != nil {
			return err
		}
	}
}
