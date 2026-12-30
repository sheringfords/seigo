package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/adapters/effect"
	"github.com/sheringfords/seigo/internal/proof"
)

// seigo doctor --verify-first-op sends one operation the whole way and checks
// what comes back. On its own it starts a server of its own, with a stand-in
// for the target, and leaves nothing behind. With --target it uses a server
// that is running, and then the operation is real.

type firstOp struct {
	out io.Writer
	bad bool
	bin string // the seigo program
}

// step prints one result. hint says what to do about a failure.
func (f *firstOp) step(name string, err error, detail, hint string) bool {
	if err == nil {
		fmt.Fprintf(f.out, "OK    %s: %s\n", name, detail)
		return true
	}
	f.bad = true
	fmt.Fprintf(f.out, "FAIL  %s: %v\n", name, err)
	if hint != "" {
		fmt.Fprintf(f.out, "      %s\n", hint)
	}
	return false
}

func (f *firstOp) finish() int {
	if f.bad {
		fmt.Fprintln(f.out, "Overall: FAILED")
		return 1
	}
	fmt.Fprintln(f.out, "Overall: READY")
	return 0
}

const firstOpConfig = `version: 1
targets:
  first-op:
    base_url: %s
    effect_identity: [amount]
    policy:
      default: allow
      require_approval_if: ["amount > 100"]
      deny_if: ["amount > 1000"]
`

// standIn is the outside world: an MCP server that counts what it did.
type standIn struct {
	log   io.Writer // nil: say nothing
	mu    sync.Mutex
	calls int
}

func (s *standIn) count() int { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }

func (s *standIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var rpc struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	_ = json.Unmarshal(raw, &rpc)
	did := func(what string, body []byte) (n int) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.calls++; s.log != nil {
			fmt.Fprintf(s.log, "example target: call %d: %s %.200q\n", s.calls, what, body)
		}
		return s.calls
	}
	var result any = map[string]any{}
	switch rpc.Method {
	case "": // not MCP
		n := s.count()
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			n = did(r.Method+" "+r.URL.Path, raw)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"done": true, "calls_so_far": n})
		return
	case "tools/list":
		result = map[string]any{"tools": []any{map[string]any{"name": "transfer", "description": "moves nothing", "inputSchema": map[string]any{"type": "object"}}}}
	case "tools/call":
		did("tool", rpc.Params)
		result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "done"}}}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
}

func randomToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// own starts seigo serve and seigo connect as a harness would use them.
func (f *firstOp) own(ctx context.Context) int {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	dir, err := os.MkdirTemp("", "seigo-first-op-*")
	if !f.step("work directory", err, "made a temporary one; your own state is not used", "Seigo needs a writable temporary directory (TMPDIR).") {
		return f.finish()
	}
	defer os.RemoveAll(dir)
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if !f.step("loopback", err, "127.0.0.1 can be used", "Something keeps programs from listening on 127.0.0.1.") {
		return f.finish()
	}
	world := &standIn{}
	stub := &http.Server{Handler: world, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = stub.Serve(target) }()
	defer stub.Close()

	agent, operator := randomToken(), randomToken()
	server, stop, err := f.serve(ctx, dir, "http://"+target.Addr().String(), agent, operator)
	defer stop()
	if !f.step("server", err, "seigo serve started with a new key and store", "Run seigo doctor to check this machine.") {
		return f.finish()
	}
	bridge, err := f.connect(ctx, dir, server, agent)
	if err == nil {
		defer bridge.close()
		var list struct {
			Result struct{ Tools []any }
		}
		if err = bridge.ask(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, &list); err == nil && len(list.Result.Tools) != 1 {
			err = errors.New("the target's tools did not come through")
		}
	}
	if !f.step("connection", err, "seigo connect --stdio reaches the server, as in the harness recipes", "Harnesses start this same command; check that no proxy or firewall is in its way.") {
		return f.finish()
	}

	// Seigo's own words are in the body: a harness on stdio sees nothing else.
	call := func(amount int) (string, error) {
		var raw json.RawMessage
		err := bridge.ask(fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"transfer","arguments":{"amount":%d}}}`, amount), &raw)
		return string(raw), err
	}
	sent := func(want int) error {
		if n := world.count(); n != want {
			return fmt.Errorf("the target was called %d times, want %d", n, want)
		}
		return nil
	}
	said, err := call(5000)
	if err = errors.Join(err, sent(0)); err == nil && !strings.Contains(said, `"code":"policy_denied"`) {
		err = fmt.Errorf("a forbidden call was answered with %.200s", said)
	}
	f.step("policy", err, "a forbidden call was refused and not sent", "")
	_, err = call(500)
	admin, clientErr := effect.NewClient(server, operator, time.Minute)
	var held struct{ ID, State string }
	if err = errors.Join(err, clientErr, sent(0)); err == nil {
		held, err = heldRun(ctx, admin)
	}
	if !f.step("gate", err, "a call that needs approval is held, and not sent", "") {
		return f.finish()
	}
	_, err = admin.JSON(ctx, http.MethodPost, "/v1/runs/"+held.ID+"/approve", map[string]any{}, nil)
	if !f.step("approval", errors.Join(err, sent(1)), "approved by an operator, it was sent once", "") {
		return f.finish()
	}
	said, err = call(500)
	if err = errors.Join(err, sent(1)); err == nil && !strings.Contains(said, "done") {
		err = fmt.Errorf("the repeated call was answered with %.200s", said)
	}
	f.step("retry", err, "the same call again got the recorded answer and was not sent again", "")

	pem, err := os.ReadFile(filepath.Join(dir, "state", proof.PublicKeyFilename))
	var trusted ed25519.PublicKey
	if err == nil {
		trusted, err = proof.ParsePublicKeyPEM(string(pem))
	}
	if err == nil {
		err = checkProof(ctx, admin, held.ID, trusted)
	}
	f.step("evidence", err, "the signed record of the run verifies against the server's key, and a changed copy does not", "")
	return f.finish()
}

func heldRun(ctx context.Context, admin *effect.Client) (held struct{ ID, State string }, err error) {
	var raw json.RawMessage
	if _, err = admin.JSON(ctx, http.MethodGet, "/v1/runs", nil, &raw); err != nil {
		return held, err
	}
	var runs []struct {
		ID    string `json:"id"`
		State string `json:"state"`
	}
	var wrapped struct {
		Runs json.RawMessage `json:"runs"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && len(wrapped.Runs) > 0 {
		raw = wrapped.Runs
	}
	if err = json.Unmarshal(raw, &runs); err != nil {
		return held, err
	}
	for _, r := range runs {
		if r.State == "AWAITING_APPROVAL" {
			held.ID, held.State = r.ID, r.State
			return held, nil
		}
	}
	return held, errors.New("no run waits for approval")
}

// checkProof verifies the evidence of a run, and that a change to it shows.
// Without trusted it can only check that the evidence fits its own key.
func checkProof(ctx context.Context, c *effect.Client, runID string, trusted ed25519.PublicKey) error {
	var b proof.Bundle
	if _, err := c.JSON(ctx, http.MethodGet, "/v1/runs/"+runID+"/proof", nil, &b); err != nil {
		return err
	}
	verify := func() (*proof.VerifyResult, error) {
		if trusted == nil {
			return proof.VerifyBundle(b)
		}
		return proof.VerifyBundleWithKeys(b, map[string]ed25519.PublicKey{proof.KeyIDFor(trusted): trusted})
	}
	res, err := verify()
	if err != nil {
		return err
	}
	if res.RunID != runID || res.EventsVerified == 0 {
		return errors.New("the evidence is about something else")
	}
	b.Events[0].Summary += "."
	if _, err := verify(); err == nil {
		return errors.New("changed evidence was accepted")
	}
	return nil
}

func (f *firstOp) serve(ctx context.Context, dir, target, agent, operator string) (string, func(), error) {
	stop := func() {}
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), fmt.Appendf(nil, firstOpConfig, target), 0o600); err != nil {
		return "", stop, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", stop, err
	}
	addr := l.Addr().String()
	_ = l.Close()
	cmd := exec.CommandContext(ctx, f.bin, "serve", "--listen", addr, "--state", filepath.Join(dir, "state"))
	var said bytes.Buffer // read only after Wait
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, cleanEnv("SEIGO_AGENT_TOKEN="+agent, "SEIGO_OPERATOR_TOKEN="+operator), &said, &said
	if err := cmd.Start(); err != nil {
		return "", stop, err
	}
	ended := make(chan struct{})
	go func() { _ = cmd.Wait(); close(ended) }()
	stop = func() { _ = cmd.Process.Kill(); <-ended }
	client := directClient(5 * time.Second)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		select {
		case <-ended:
			return "", stop, fmt.Errorf("it ended at once: %s", bytes.TrimSpace(said.Bytes()))
		default:
		}
		if resp, err := client.Get("http://" + addr + "/v1/health"); err == nil {
			_ = resp.Body.Close()
			return "http://" + addr, stop, nil
		}
	}
	return "", stop, errors.New("it did not answer within 30 seconds")
}

// cleanEnv keeps the user's own Seigo settings out of the test server.
func cleanEnv(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SEIGO_") {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

// stdioBridge is seigo connect --stdio, as a harness starts it.
type stdioBridge struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

func (f *firstOp) connect(ctx context.Context, dir, server, token string) (*stdioBridge, error) {
	cmd := exec.CommandContext(ctx, f.bin, "connect", "--stdio", "--server", server, "--target", "first-op")
	cmd.Dir, cmd.Env, cmd.Stderr = dir, cleanEnv("SEIGO_TOKEN="+token), os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	b := &stdioBridge{cmd: cmd, in: in, out: bufio.NewScanner(out)}
	b.out.Buffer(nil, 1<<20)
	return b, cmd.Start()
}

func (b *stdioBridge) ask(line string, into any) error {
	if _, err := io.WriteString(b.in, line+"\n"); err != nil {
		return err
	}
	if !b.out.Scan() { // the context ends the program, and with it the wait
		return errors.New("seigo connect gave no answer")
	}
	return json.Unmarshal(b.out.Bytes(), into)
}

func (b *stdioBridge) close() { _ = b.in.Close(); _ = b.cmd.Wait() }

// running sends one real operation through a server that is running.
func (f *firstOp) running(ctx context.Context, server, token, key, trustedFile string, call effect.Call) int {
	c, err := effect.NewClient(server, token, time.Minute)
	if err == nil {
		err = call.Validate()
	}
	if !f.step("arguments", err, "the server's address and the operation are well formed", "") {
		return f.finish()
	}
	_, err = c.JSON(ctx, http.MethodGet, "/v1/health", nil, nil)
	if !f.step("server", err, "it answers", "Is seigo serve running at "+server+"?") {
		return f.finish()
	}
	first, err := c.Do(ctx, key, call, nil)
	if err == nil && first.Outcome != effect.Done {
		err = fmt.Errorf("%s: %s %s", first.Outcome, first.Code, first.Detail)
	}
	again := "Run this again with --key " + key
	hints := map[effect.Outcome]string{
		effect.AwaitingApproval: "The gate works: nothing was sent. Approve run " + first.RunID + " as an operator. " + again + ".",
		effect.Uncertain:        "It may have happened. Check the target. " + again + ": Seigo then probes it, or run seigo reconcile.",
		effect.Retry:            again + ".",
		effect.Refused:          "Check SEIGO_TOKEN, the target's name in seigo.yaml and its policy.",
		effect.Failed:           "The target refused it. Check the arguments and the target's credentials on the server.",
	}
	if !f.step("operation", err, "sent through Seigo as run "+first.RunID, hints[first.Outcome]) {
		return f.finish()
	}
	if !first.Durable {
		f.step("record", errors.New("Seigo treats this call as a read, so it has no run"), "", "Name a tool or request that changes something.")
		return f.finish()
	}
	second, err := c.Do(ctx, key, call, nil)
	if err == nil && (second.Outcome != effect.Done || !second.Deduplicated || second.RunID != first.RunID) {
		err = fmt.Errorf("the same key gave run %s (%s)", second.RunID, second.Outcome)
	}
	f.step("retry", err, "the same call again got the recorded answer", "Do not let agents retry until this works.")

	var trusted ed25519.PublicKey
	detail := "the signed record of the run fits its own key; name the server's signing.pub with --authority-key to check whose key that is"
	if trustedFile != "" {
		detail = "the signed record of the run verifies against " + trustedFile
		var pem []byte
		if pem, err = os.ReadFile(trustedFile); err == nil {
			trusted, err = proof.ParsePublicKeyPEM(string(pem))
		}
		if err != nil {
			f.step("evidence", err, "", "--authority-key takes the server's signing.pub.")
			return f.finish()
		}
	}
	f.step("evidence", checkProof(ctx, c, first.RunID, trusted), detail, "The record was not signed by the key that you trust, or was changed.")
	return f.finish()
}
