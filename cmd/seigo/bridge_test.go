package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/store"
)

type bridgeAnswer struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Result  *struct {
		IsError bool                `json:"isError"`
		Content []map[string]string `json:"content"`
		Data    struct {
			Seigo map[string]any `json:"seigo"`
		} `json:"structuredContent"`
		Meta map[string]string `json:"_meta"`
	} `json:"result"`
	Error *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    struct {
			Seigo map[string]any `json:"seigo"`
		} `json:"data"`
	} `json:"error"`
}

// readAnswers fails on any output line that is not a JSON-RPC 2.0 message.
func readAnswers(t *testing.T, out string) []bridgeAnswer {
	t.Helper()
	var all []bridgeAnswer
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if line == "" {
			continue
		}
		var a bridgeAnswer
		if err := json.Unmarshal([]byte(line), &a); err != nil || a.JSONRPC != "2.0" || len(a.ID) == 0 && a.Method == "" {
			t.Fatalf("not a JSON-RPC message: %q (%v)", line, err)
		}
		all = append(all, a)
	}
	return all
}

const callPay = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pay","arguments":{"amount":5}}}`

// TestBridgeAnswersEveryRequest: whatever comes back from the network, every
// request gets one JSON-RPC response with its own id, and nothing else is
// written.
func TestBridgeAnswersEveryRequest(t *testing.T) {
	reply := func(status int, contentType, body string, headers ...string) func() (*http.Response, error) {
		return func() (*http.Response, error) {
			h := http.Header{"Content-Type": {contentType}}
			for i := 0; i+1 < len(headers); i += 2 {
				h.Set(headers[i], headers[i+1])
			}
			return &http.Response{StatusCode: status, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
		}
	}
	fail := func(err error) func() (*http.Response, error) {
		return func() (*http.Response, error) { return nil, err }
	}
	const list = `{"jsonrpc":"2.0","id":"a","method":"tools/list"}`
	for _, c := range []struct {
		name, line string
		send       func() (*http.Response, error)
		ids        string // of the answers, in order
		directive  string // of the first answer
		code       string
	}{
		{"unreachable", callPay, fail(errors.New("connection refused")), "7", "retry_same", "seigo_unreachable"},
		{"redirect", callPay, fail(fmt.Errorf("x: %w", protocol.ErrRedirectRefused)), "7", "stop_session", "seigo_misconfigured"},
		{"unreachable, not a call", list, fail(errors.New("x")), `"a"`, "retry_same", "seigo_unreachable"},
		{"unreachable, notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, fail(errors.New("x")), "", "", ""},
		{"empty body", callPay, reply(200, "application/json", ""), "7", "retry_same", "seigo_unreachable"},
		{"error page", callPay, reply(502, "text/html", "<html>\n<body>Bad gateway</body>"), "7", "retry_same", "target_unreachable"},
		{"401 of a gateway", callPay, reply(401, "text/plain", "no"), "7", "stop_session", "unauthorized"},
		{"flat body of an older server", callPay, reply(403, "application/json", `{"error":"policy_denied","detail":"matched deny_if rule \"amount > 1000\""}`), "7", "choose_other_approach", "policy_denied"},
		{"flat hold of an older server", callPay, reply(202, "application/json", `{"approval_required":true,"run_id":"run_1"}`, "X-Seigo-State", "AWAITING_APPROVAL"), "7", "wait_for_human", "approval_required"},
		{"answer to another id", callPay, reply(200, "application/json", `{"jsonrpc":"2.0","id":8,"result":{}}`), "7", "retry_same", "seigo_unreachable"},
		{"too large", callPay, reply(200, "application/json", `{"jsonrpc":"2.0","id":7,"result":{"x":"`+strings.Repeat("x", maxBridgeAnswer)+`"}}`), "7", "do_not_retry_outcome_unknown", "answer_too_large"},
		{"half of a batch", "[" + callPay + "," + list + "]", reply(200, "application/json", `[{"jsonrpc":"2.0","id":"a","result":{}}]`), `"a" 7`, "", ""},
		{"fault without an id", callPay, reply(400, "application/json", `{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`), "7", "", ""},
		{"ambiguous message", `{"jsonrpc":"2.0","id":7,"id":8,"method":"tools/call"}`, fail(errors.New("must not be sent")), "8", "", ""},
		{"not JSON", `hello`, fail(errors.New("must not be sent")), "null", "", ""},
		{"event stream", callPay, reply(200, "text/event-stream; charset=utf-8", strings.Join([]string{
			"event: message", "id: evt-1", `data: {"jsonrpc":"2.0","method":"notifications/progress"}`, "",
			`data: {"jsonrpc":"2.0","id":7,`, `data:  "result":{"content":[]}}`, ""}, "\n")), " 7", "", ""},
		{"JSON on several lines", callPay, reply(200, "application/json", "{\n \"jsonrpc\":\"2.0\",\n \"id\":7,\n \"result\":{}\n}"), "7", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var out bytes.Buffer
			b := &bridge{out: &out, log: io.Discard, timeout: time.Minute, session: http.Header{},
				send: func(context.Context, []byte, http.Header) (*http.Response, error) { return c.send() }}
			if err := b.run(strings.NewReader(c.line + "\n\n")); err != nil {
				t.Fatal(err)
			}
			answers := readAnswers(t, out.String())
			ids := make([]string, len(answers))
			for i, a := range answers {
				ids[i] = string(a.ID)
			}
			if got := strings.Join(ids, " "); got != c.ids {
				t.Fatalf("ids %q, want %q: %.300s", got, c.ids, out.String())
			}
			if c.code == "" {
				return
			}
			a := answers[0]
			var e map[string]any
			if a.Result != nil && a.Result.IsError {
				e = a.Result.Data.Seigo
			} else if a.Error != nil {
				e = a.Error.Data.Seigo
			}
			if e["directive"] != c.directive || e["code"] != c.code {
				t.Fatalf("got %v", e)
			}
			if tool := strings.Contains(c.line, "tools/call"); tool != (a.Result != nil) {
				t.Fatalf("a tools/call gets a result and other methods an error: %s", out.String())
			}
			if strings.Contains(a.text(), "1000") || strings.Contains(a.text(), "seigo approve") {
				t.Fatalf("the model is told %q", a.text())
			}
		})
	}
}

func (a bridgeAnswer) text() string {
	if a.Error != nil {
		return a.Error.Message
	}
	var all []string
	for _, c := range a.Result.Content {
		all = append(all, c["text"])
	}
	return strings.Join(all, "\n")
}

// TestConnectStdioAgainstServer runs the bridge against the real server: a
// denial, a hold, a refused token, an unknown target and a server that is gone.
func TestConnectStdioAgainstServer(t *testing.T) {
	calls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"paid"}]}}`)
	}))
	defer target.Close()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "seigo.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	s := server.New(server.Options{Store: st, Identity: id, WorkDir: dir,
		Auth: server.AuthConfig{AgentTokens: map[string]string{"agent-token": "agent"}, OperatorTokens: map[string]string{"op-token": "op"}},
		Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"bank": {BaseURL: target.URL,
			Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 1000"}, RequireApprovalIf: config.StringList{"amount > 100"}}}}}})
	ts := httptest.NewServer(s)
	defer ts.Close()

	ask := func(server, targetName, token string, lines ...string) []bridgeAnswer {
		t.Helper()
		client, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: server, Target: targetName, Token: token}, nil)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := newBridge(client, &out, io.Discard, time.Minute).run(strings.NewReader(strings.Join(lines, "\n"))); err != nil {
			t.Fatal(err)
		}
		answers := readAnswers(t, out.String())
		if len(answers) != len(lines) {
			t.Fatalf("%d answers to %d requests: %s", len(answers), len(lines), out.String())
		}
		return answers
	}
	pay := func(rpcID, amount int) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"pay","arguments":{"amount":%d}}}`, rpcID, amount)
	}
	expect := func(a bridgeAnswer, rpcID int, directive, code string) {
		t.Helper()
		if string(a.ID) != fmt.Sprint(rpcID) || a.Result == nil || !a.Result.IsError || a.Result.Data.Seigo["directive"] != directive || a.Result.Data.Seigo["code"] != code {
			t.Fatalf("got %s %+v, want %s %s", a.ID, a.Result, directive, code)
		}
	}
	answers := ask(ts.URL, "bank", "agent-token", pay(1, 5000), pay(2, 5000), pay(3, 500), pay(4, 500), pay(5, 5), pay(6, 5))
	expect(answers[0], 1, "choose_other_approach", "policy_denied")
	expect(answers[1], 2, "choose_other_approach", "policy_denied") // the same call gets the same answer
	expect(answers[2], 3, "wait_for_human", "approval_required")
	expect(answers[3], 4, "wait_for_human", "approval_required")
	if a := answers[5]; string(a.ID) != "6" || a.Result.IsError || a.text() != "paid" || calls != 1 {
		t.Fatalf("replay: %+v, %d calls", a.Result, calls)
	}
	if hint := answers[2].Result.Meta["io.seigo/operator_hint"]; !strings.HasPrefix(hint, "seigo approve run_") || strings.Contains(answers[2].text(), "seigo approve") {
		t.Fatalf("operator hint %q, text %q", hint, answers[2].text())
	}
	// A person approves on the server, which sends the call at once; the agent's
	// next identical call gets its answer.
	held, onServer := strings.CutSuffix(strings.TrimPrefix(answers[2].Result.Meta["io.seigo/operator_hint"], "seigo approve "), " --server <url>")
	if !onServer {
		t.Fatalf("the hint for a call that a server holds: %v", answers[2].Result.Meta)
	}
	t.Setenv("SEIGO_TOKEN", "agent-token")
	if cmdApprove([]string{held, "--server", ts.URL}) == 0 || calls != 1 {
		t.Fatalf("an agent token approved the call, %d calls", calls)
	}
	t.Setenv("SEIGO_TOKEN", "op-token")
	if code := cmdApprove([]string{held, "--server", ts.URL}); code != 0 || calls != 2 {
		t.Fatalf("approve on the server: exit %d, %d calls", code, calls)
	}
	if a := ask(ts.URL, "bank", "agent-token", pay(8, 500))[0]; string(a.ID) != "8" || a.Result.IsError || a.text() != "paid" || calls != 2 {
		t.Fatalf("after the approval: %+v, %d calls", a.Result, calls)
	}
	expect(ask(ts.URL, "bank", "wrong-token", pay(9, 5))[0], 9, "stop_session", "unauthorized")
	expect(ask(ts.URL, "nobody", "agent-token", pay(10, 5))[0], 10, "choose_other_approach", "unknown_target")
	if a := ask(ts.URL, "bank", "wrong-token", `{"jsonrpc":"2.0","id":11,"method":"initialize"}`)[0]; a.Error == nil || a.Error.Data.Seigo["code"] != "unauthorized" {
		t.Fatalf("initialize: %+v", a)
	}
	target.Close()
	expect(ask(ts.URL, "bank", "agent-token", pay(12, 6))[0], 12, "do_not_retry_outcome_unknown", "uncertain_outcome")
	ts.Close()
	expect(ask(ts.URL, "bank", "agent-token", pay(13, 5))[0], 13, "retry_same", "seigo_unreachable")
}
