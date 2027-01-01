package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
)

const targetUsage = `usage:
  seigo target verify-idempotency <target> --tool <name> --allow-effects [flags] [-- <server command>]
  seigo target verify-idempotency <target> --path </path> --allow-effects [flags]

Sends one write to the target of seigo.yaml twice with the same key, and once with
another key. The write is REAL: with a target that keeps its word it happens twice,
with any other up to three times. Use a test account. The calls go straight to the
target, not through a running server, and leave no run.

  --tool <name>             MCP: the tool to call
  --arguments <json>        MCP: its arguments (default {})
  --key-place <place>       MCP: arguments.<name> or _meta.<name>, if seigo.yaml has
                            no mcp_idempotency yet
  --path, --method, --body  REST: the request (default method POST)
  --read-tool, --read-arguments, --read-path
                            a read that shows whether the write happened again
  --wait <duration>         time for a write to show in the read (default 1s)
  --timeout <duration>      limit for one call (default 30s)
  -- <server command>       MCP on stdio: start this server

With a read, the check looks at the state of the target. Without one it can only
compare the answers, which is weaker, and it says so. It cannot show how long the
target remembers a key, or what it does with two calls at the same time.

  --json                    print one JSON value in place of this text

Exit codes: 0 confirmed, 1 not confirmed, 2 wrong usage.`

func cmdTarget(args []string) int {
	if err := loadDefaultEnv(); err != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runTargetCmd(ctx, args, os.Stdout, os.Stderr)
}

func runTargetCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	a := newReply("target verify-idempotency", targetUsage, args)
	a.stdout, a.stderr = stdout, stderr
	fail := func(err error) int {
		p := problemOf(err, "")
		if p.Code == codeFailed {
			p.Code, p.NextAction = codeUsage, a.help()
		}
		p.ExitCode = 2
		return a.fail(p)
	}
	if len(args) == 0 || args[0] != "verify-idempotency" {
		return a.missing(nil, "verify-idempotency")
	}
	args = args[1:]
	var command []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, command = args[:i], args[i+1:]
	}
	fs := flag.NewFlagSet("target verify-idempotency", flag.ContinueOnError)
	tool := fs.String("tool", "", "the MCP tool to call")
	arguments := fs.String("arguments", "{}", "its arguments")
	place := fs.String("key-place", "", "arguments.<name> or _meta.<name>")
	method := fs.String("method", http.MethodPost, "REST method")
	path := fs.String("path", "", "REST path")
	body := fs.String("body", "", "REST body")
	readTool := fs.String("read-tool", "", "MCP tool that shows the effect")
	readArguments := fs.String("read-arguments", "{}", "its arguments")
	readPath := fs.String("read-path", "", "REST path that shows the effect")
	wait := fs.Duration("wait", time.Second, "time for a write to show in the read")
	timeout := fs.Duration("timeout", 30*time.Second, "limit for one call")
	allowed := fs.Bool("allow-effects", false, "the write may really happen, more than once")
	names, ok := a.parse(fs, args)
	if !ok {
		return 2
	}
	switch {
	case len(names) == 0:
		return a.missing(&nextAction{By: byAgent, Command: "seigo config explain --json", Why: "It lists the targets of seigo.yaml."}, "<target>")
	case *tool == "" && *path == "":
		return a.missing(nil, "--tool or --path")
	case len(names) != 1 || *tool != "" && *path != "" || *timeout <= 0 || *wait < 0 ||
		*path != "" && (*readTool != "" || *place != "" || command != nil) ||
		*readPath != "" && *tool != "" || command != nil && len(command) == 0:
		if !a.json {
			fmt.Fprintln(stderr, targetUsage)
			return 2
		}
		return a.wrong("these arguments do not go together")
	case !*allowed:
		return a.fail(problem{Code: codeMissing, Error: "this check makes real writes to the target, up to three. Say --allow-effects, and use a test account", ExitCode: 2,
			Missing: []string{"--allow-effects"}, NextAction: &nextAction{By: byPerson, Why: "Somebody has to say that the target is a test account. Then add --allow-effects."}})
	}
	cfg, err := config.Load(filepath.Join(workDir(), config.DefaultConfigFile))
	if err != nil {
		return fail(errors.New(config.RedactText(err.Error())))
	}
	target, ok := cfg.Targets[names[0]]
	if !ok {
		return fail(fmt.Errorf("seigo.yaml has no target %q", names[0]))
	}
	if target.Worker {
		return fail(fmt.Errorf("the target %q is served by workers, which get the key with their claim", names[0]))
	}

	direct := &directTarget{target: target, timeout: *timeout, client: &http.Client{
		Transport:     &http.Transport{DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, broker: broker.New()}
	check := idempotencyCheck{wait: *wait}
	out := checked{Target: names[0], Verdict: "not_confirmed", Steps: []string{}}
	refused := func(err error, more string) int {
		out.Error, out.Code, out.ExitCode, out.Steps = err.Error(), codeNotConfirmed, 1, append(out.Steps, check.accepted...)
		if a.json {
			a.print(out)
		} else {
			fmt.Fprintf(stdout, "NOT CONFIRMED: %v\n%s", err, more)
		}
		return 1
	}
	yaml, keyAt := "", ""
	if *path != "" {
		check.write = func(ctx context.Context, key string) ([]byte, error) {
			return direct.rest(ctx, *method, *path, *body, key)
		}
		if *readPath != "" {
			check.read = func(ctx context.Context) ([]byte, error) {
				return direct.rest(ctx, http.MethodGet, *readPath, "", "")
			}
		}
	} else {
		at, ok := target.KeyPlaceFor(*tool)
		if *place != "" {
			at, err = config.ParseKeyPlace(*place)
			ok = err == nil
		}
		if err != nil {
			return fail(err)
		}
		if !ok {
			return fail(fmt.Errorf("seigo.yaml does not say where the tool %q gets its key. Give --key-place arguments.<name> or _meta.<name>", *tool))
		}
		for _, raw := range []string{*arguments, *readArguments} {
			if json.Unmarshal([]byte(raw), &map[string]json.RawMessage{}) != nil {
				return fail(errors.New("the arguments of a tool are a JSON object"))
			}
		}
		if command != nil {
			stop, err := direct.start(ctx, command, stderr)
			if err != nil {
				return fail(err)
			}
			defer stop()
		}
		if err := direct.hello(ctx); err != nil {
			return refused(fmt.Errorf("the server could not be asked: %w", err), "")
		}
		if at.Member == "arguments" {
			if err := direct.takes(ctx, *tool, at.Name); err != nil {
				return refused(err, "Nothing was written.\n")
			}
		}
		check.write = func(ctx context.Context, key string) ([]byte, error) {
			return direct.call(ctx, *tool, *arguments, &at, key)
		}
		if *readTool != "" {
			check.read = func(ctx context.Context) ([]byte, error) {
				return direct.call(ctx, *readTool, *readArguments, nil, "")
			}
		}
		keyAt = at.Member + "." + at.Name
		yaml = fmt.Sprintf("\nIn seigo.yaml, under the target %s:\n  mcp_idempotency:\n    tools: { %s: %s.%s }\n    supported: true\nWith it the tool may be effect: idempotent, which also needs dedupe_retention.\n", names[0], *tool, at.Member, at.Name)
	}

	progress := stdout
	if a.json {
		progress = io.Discard
	}
	if err := check.run(ctx, progress); err != nil {
		return refused(err, "Do not declare effect: idempotent for it. Look at the target: up to three writes may have happened.\n")
	}
	out.OK, out.Verdict, out.Steps, out.NotChecked = true, "confirmed", check.accepted, []string{"how long the target remembers a key", "two calls at the same time"}
	if check.read == nil {
		out.Verdict = "confirmed_by_answers"
	}
	if yaml != "" {
		out.Config = "mcp_idempotency: {tools: {" + *tool + ": " + keyAt + "}, supported: true}"
	}
	return a.done(out, func(w io.Writer) {
		if check.read == nil {
			fmt.Fprint(w, "CONFIRMED BY THE ANSWERS ONLY: the same key gave the same answer, and another key gave another one.\nGive a read (--read-tool or --read-path) to see it in the state of the target.\n")
		} else {
			fmt.Fprint(w, "CONFIRMED: the second call with the same key changed nothing, and a call with another key did.\n")
		}
		fmt.Fprint(w, "Not checked: how long the target remembers a key (dedupe_retention), and two calls at the same time.\n", yaml)
	})
}

// checked is what --json prints about a target.
type checked struct {
	OK     bool   `json:"ok"`
	Target string `json:"target"`
	// Verdict is confirmed, confirmed_by_answers or not_confirmed.
	Verdict    string   `json:"verdict"`
	Steps      []string `json:"accepted"` // the writes that the target took
	NotChecked []string `json:"not_checked,omitempty"`
	Config     string   `json:"config,omitempty"` // for the target in seigo.yaml
	Code       string   `json:"code,omitempty"`
	Error      string   `json:"error,omitempty"`
	ExitCode   int      `json:"exit_code,omitempty"`
}

// idempotencyCheck finds out whether a target applies a key only once. Anything that it
// does not understand counts against the target.
type idempotencyCheck struct {
	write func(ctx context.Context, key string) ([]byte, error)
	read  func(context.Context) ([]byte, error) // or nil
	wait  time.Duration
	// accepted are the writes that the target took.
	accepted []string
}

func (c *idempotencyCheck) run(ctx context.Context, out io.Writer) error {
	state := func() ([]byte, error) {
		if c.read == nil {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(c.wait):
		}
		raw, err := c.read(ctx)
		if err != nil {
			return nil, fmt.Errorf("the read failed: %w", err)
		}
		return raw, nil
	}
	before, err := state()
	if err != nil {
		return err
	}
	if again, err := state(); err != nil {
		return err
	} else if !bytes.Equal(before, again) {
		return errors.New("the read gives another answer each time, so it cannot show a write. Nothing was written")
	}
	key, other := checkKey(), checkKey()
	write := func(what, key string) (answer, after []byte, err error) {
		if answer, err = c.write(ctx, key); err != nil {
			return nil, nil, fmt.Errorf("%s failed: %w", what, err)
		}
		c.accepted = append(c.accepted, what)
		fmt.Fprintf(out, "ok    %s was accepted\n", what)
		after, err = state()
		return answer, after, err
	}
	first, one, err := write("the first call", key)
	if err != nil {
		return err
	}
	if c.read != nil && bytes.Equal(before, one) {
		return errors.New("the read does not show the first write, so it could not show a second one either")
	}
	second, two, err := write("the second call with the same key", key)
	if err != nil {
		return err
	}
	if c.read != nil && !bytes.Equal(one, two) {
		return errors.New("the second call with the same key had an effect again")
	}
	if c.read == nil && !bytes.Equal(first, second) {
		return errors.New("the second call with the same key got another answer, so it may have had an effect again")
	}
	third, three, err := write("the call with another key", other)
	if err != nil {
		return err
	}
	if c.read != nil && bytes.Equal(two, three) {
		return errors.New("the call with another key had no effect: the target goes by something else than the key, such as the content")
	}
	if c.read == nil && bytes.Equal(first, third) {
		return errors.New("every call got the same answer, which says nothing. Give a read: --read-tool or --read-path")
	}
	return nil
}

func checkKey() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "seigo-check-" + hex.EncodeToString(b[:])
}

const maxCheckAnswer = 4 << 20

// directTarget asks a target of seigo.yaml without Seigo in between.
type directTarget struct {
	target  config.TargetConfig
	client  *http.Client
	broker  *broker.Broker
	timeout time.Duration
	session string
	version string
	id      int
	// in and lines are those of a server on stdio.
	in    io.Writer
	lines <-chan []byte
}

// send makes one HTTP request with the headers and secrets of the target.
func (d *directTarget) send(ctx context.Context, method, url string, body []byte, h http.Header) (*http.Response, []byte, error) {
	said := &broker.Injected{}
	hide := func(err error) error { return errors.New(said.ScrubString(config.RedactText(err.Error()))) }
	var clearance broker.Clearance
	if len(d.target.SecretRefs) > 0 {
		origin, prefix, err := broker.ClearanceOriginFromBaseURL(d.target.BaseURL)
		if err != nil {
			return nil, nil, hide(err)
		}
		clearance = broker.Clearance{RunID: "verify-idempotency", Owner: "operator", Generation: 1, PolicyPassed: true, GuardsPassed: true,
			Approved: true, ExpectedOrigin: origin, ExpectedPathPrefix: prefix}
		expanded, injected, err := d.broker.ExpandURL(ctx, url, d.target.SecretRefs, clearance)
		if err != nil {
			return nil, nil, hide(err)
		}
		url, said = expanded, said.Merge(injected)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, nil, hide(err)
	}
	req.Header = h
	for k, v := range d.target.Headers {
		req.Header.Set(k, v)
	}
	if len(d.target.SecretRefs) > 0 {
		injected, err := d.broker.Inject(ctx, req, d.target.SecretRefs, clearance)
		if err != nil {
			return nil, nil, hide(err)
		}
		said = said.Merge(injected)
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, nil, hide(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxCheckAnswer+1))
	if err == nil && len(raw) > maxCheckAnswer {
		err = errors.New("the answer is too large")
	}
	if err != nil {
		return nil, nil, hide(err)
	}
	return resp, raw, nil
}

func (d *directTarget) rest(ctx context.Context, method, path, body, key string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	h := http.Header{}
	if key != "" {
		h.Set(protocol.HeaderIdempotencyKey, key)
	}
	if json.Valid([]byte(body)) {
		h.Set("Content-Type", "application/json")
	} else if body != "" {
		h.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, raw, err := d.send(ctx, method, strings.TrimRight(d.target.BaseURL, "/")+"/"+strings.TrimLeft(path, "/"), []byte(body), h)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fmt.Errorf("the target answered %d", resp.StatusCode)
	}
	return canonical(raw), nil
}

// canonical is raw in one spelling, if it is JSON.
func canonical(raw []byte) []byte {
	if c, err := canonjson.JCS(raw); err == nil {
		return c
	}
	return raw
}

type rpcAnswer struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// ask sends one JSON-RPC message. A notification, which has no id, gets no answer.
func (d *directTarget) ask(ctx context.Context, method string, params json.RawMessage, place *config.KeyPlace, key string, notify bool) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	msg := map[string]any{"jsonrpc": "2.0", "method": method, "params": params}
	d.id++
	id := fmt.Sprint(d.id)
	if !notify {
		msg["id"] = d.id
	}
	body, err := json.Marshal(msg)
	if err == nil && place != nil {
		body, err = canonjson.CarryKey(body, place, key)
	}
	if err != nil {
		return nil, err
	}
	var raw []byte
	if d.lines != nil {
		if _, err := d.in.Write(append(body, '\n')); err != nil {
			return nil, err
		}
		for raw == nil && !notify {
			select {
			case <-ctx.Done():
				return nil, errors.New("the server did not answer in time")
			case line, open := <-d.lines:
				if !open {
					return nil, errors.New("the server ended")
				}
				var a rpcAnswer
				if json.Unmarshal(line, &a) == nil && a.Method == "" && string(a.ID) == id {
					raw = line
				}
			}
		}
	} else {
		h := http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"}}
		if d.session != "" {
			h.Set(protocol.HeaderMCPSessionID, d.session)
		}
		if d.version != "" {
			h.Set(protocol.HeaderMCPProtocolVersion, d.version)
		}
		resp, got, err := d.send(ctx, http.MethodPost, d.target.BaseURL, body, h)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, fmt.Errorf("the server answered %d", resp.StatusCode)
		}
		if s := resp.Header.Get(protocol.HeaderMCPSessionID); s != "" {
			d.session = s
		}
		if raw = got; strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
			raw = effect.LastEvent(got)
		}
	}
	if notify {
		return nil, nil
	}
	var a rpcAnswer
	if err := json.Unmarshal(raw, &a); err != nil || string(a.ID) != id || a.Error == nil && len(a.Result) == 0 {
		return nil, errors.New("the answer is not one to this request")
	}
	if a.Error != nil {
		return nil, fmt.Errorf("the server answered with the error %d", a.Error.Code)
	}
	return a.Result, nil
}

// hello opens the MCP session. A server without sessions may refuse it.
func (d *directTarget) hello(ctx context.Context) error {
	raw, err := d.ask(ctx, "initialize", json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"seigo","version":"1"}}`), nil, "", false)
	if err != nil {
		return fmt.Errorf("initialize: %w", err)
	}
	var said struct {
		Version string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(raw, &said)
	d.version = said.Version
	_, err = d.ask(ctx, "notifications/initialized", json.RawMessage(`{}`), nil, "", true)
	return err
}

// takes checks that tool declares the argument that is to have the key.
func (d *directTarget) takes(ctx context.Context, tool, argument string) error {
	cursor := ""
	for range 100 {
		params, _ := json.Marshal(map[string]string{"cursor": cursor})
		if cursor == "" {
			params = []byte(`{}`)
		}
		raw, err := d.ask(ctx, "tools/list", params, nil, "", false)
		if err != nil {
			return fmt.Errorf("tools/list: %w", err)
		}
		var page struct {
			Tools []struct {
				Name   string `json:"name"`
				Schema struct {
					Properties map[string]json.RawMessage `json:"properties"`
				} `json:"inputSchema"`
			} `json:"tools"`
			Next string `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return fmt.Errorf("tools/list: %w", err)
		}
		for _, t := range page.Tools {
			if t.Name != tool {
				continue
			}
			if _, ok := t.Schema.Properties[argument]; !ok {
				return fmt.Errorf("the tool %q declares no argument %q, so the server does not look at it", tool, argument)
			}
			return nil
		}
		if cursor = page.Next; cursor == "" {
			break
		}
	}
	return fmt.Errorf("the server has no tool %q", tool)
}

func (d *directTarget) call(ctx context.Context, tool, arguments string, place *config.KeyPlace, key string) ([]byte, error) {
	params, err := json.Marshal(map[string]any{"name": tool, "arguments": json.RawMessage(arguments)})
	if err != nil {
		return nil, err
	}
	raw, err := d.ask(ctx, protocol.MCPToolsCall, params, place, key, false)
	if err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("the result cannot be read: %w", err)
	}
	if e := string(result["isError"]); e != "" && e != "false" {
		return nil, errors.New("the tool answered with isError")
	}
	delete(result, "_meta") // about the call, not about what it did
	raw, err = json.Marshal(result)
	return canonical(raw), err
}

// start runs an MCP server on stdio.
func (d *directTarget) start(ctx context.Context, command []string, stderr io.Writer) (stop func(), err error) {
	ctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	cmd.Stderr, cmd.WaitDelay = stderr, 2*time.Second
	in, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(out)
		sc.Buffer(nil, maxCheckAnswer)
		for sc.Scan() {
			select {
			case lines <- slices.Clone(sc.Bytes()):
			case <-ctx.Done():
				return
			}
		}
	}()
	d.in, d.lines = in, lines
	return func() { _ = in.Close(); cancel(); _ = cmd.Wait() }, nil
}
