package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

// keyedServer is a target whose tool adds a line to a ledger.
type keyedServer struct {
	mu      sync.Mutex
	by      string // what it goes by: argument, meta, header, content or nothing
	answers string // id: a new id for each effect. Otherwise always the same text.
	broken  bool   // the read counts itself
	reads   int
	seen    map[string]string
	ledger  []string
	keys    []string
	auth    []string
}

func (s *keyedServer) add(argument, meta, header, content string) string {
	s.keys = append(s.keys, argument+meta+header)
	key := map[string]string{"argument": argument, "meta": meta, "header": header, "content": content}[s.by]
	if id, ok := s.seen[key]; ok && key != "" {
		return id
	}
	id := "same"
	s.ledger = append(s.ledger, content)
	if s.answers == "id" {
		id = fmt.Sprintf("id-%d", len(s.ledger))
	}
	s.seen[key] = id
	return id
}

func (s *keyedServer) read() string {
	s.reads++
	if s.broken {
		return fmt.Sprint(s.reads)
	}
	return fmt.Sprintf("%d entries", len(s.ledger))
}

func (s *keyedServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auth = append(s.auth, r.Header.Get("Authorization"))
	raw, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/ledger":
		if r.Method == http.MethodGet {
			fmt.Fprintf(w, `{"state":%q}`, s.read())
			return
		}
		fmt.Fprintf(w, `{"id":%q}`, s.add("", "", r.Header.Get("Idempotency-Key"), string(raw)))
		return
	case "/fails":
		w.WriteHeader(http.StatusTeapot)
		return
	}
	if out := s.rpc(raw, r.Header.Get("Idempotency-Key")); out != nil {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", out)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (s *keyedServer) rpc(raw []byte, header string) []byte {
	var m struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			Name string            `json:"name"`
			Args map[string]string `json:"arguments"`
			Meta map[string]string `json:"_meta"`
		} `json:"params"`
	}
	_ = json.Unmarshal(raw, &m)
	var result any
	text := func(t string) any {
		return map[string]any{"content": []any{map[string]string{"type": "text", "text": t}}}
	}
	switch {
	case m.ID == nil:
		return nil
	case m.Method == "initialize":
		result = map[string]any{"protocolVersion": "2025-06-18"}
	case m.Method == "tools/list":
		result = map[string]any{"tools": []any{map[string]any{"name": "add", "inputSchema": map[string]any{"properties": map[string]any{"text": map[string]string{}, "request_id": map[string]string{}}}}}}
	case m.Params.Name == "add":
		result = text(s.add(m.Params.Args["request_id"], m.Params.Meta["key"], header, m.Params.Args["text"]))
	case m.Params.Name == "list":
		result = text(s.read())
	default:
		result = map[string]any{"isError": true, "content": []any{}}
	}
	out, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
	return out
}

func TestVerifyIdempotency(t *testing.T) {
	const (
		byArgument = "--key-place arguments.request_id"
		tool       = "ledger --allow-effects --wait 0s --tool add --arguments {\"text\":\"a\"} "
		withRead   = " --read-tool list"
	)
	for name, c := range map[string]struct {
		by, answers string
		broken      bool
		args        string
		code        int
		says        string
		effects     int
	}{
		"the key as an argument":           {by: "argument", args: tool + byArgument + withRead, says: "CONFIRMED: ", effects: 2},
		"the key in _meta":                 {by: "meta", args: tool + "--key-place _meta.key" + withRead, says: "tools: { add: _meta.key }", effects: 2},
		"by the answers":                   {by: "argument", answers: "id", args: tool + byArgument, says: "BY THE ANSWERS ONLY", effects: 2},
		"no deduplication":                 {args: tool + byArgument + withRead, code: 1, says: "had an effect again", effects: 2},
		"no deduplication, by the answers": {answers: "id", args: tool + byArgument, code: 1, says: "another answer", effects: 2},
		"looks at the header only":         {by: "header", args: tool + byArgument + withRead, code: 1, says: "had an effect again", effects: 2},
		"goes by the content":              {by: "content", args: tool + byArgument + withRead, code: 1, says: "goes by something else", effects: 1},
		"answers that say nothing":         {by: "argument", args: tool + byArgument, code: 1, says: "says nothing", effects: 2},
		"a read that changes by itself":    {by: "argument", broken: true, args: tool + byArgument + withRead, code: 1, says: "Nothing was written"},
		"a read that shows no write":       {by: "argument", args: tool + byArgument + " --read-tool add --read-arguments {\"request_id\":\"x\"}", code: 1, says: "does not show the first write", effects: 2},
		"a read that fails":                {by: "argument", args: tool + byArgument + " --read-tool nothing", code: 1, says: "the read failed"},
		"an argument that is not declared": {by: "argument", args: tool + "--key-place arguments.idempotency_key" + withRead, code: 1, says: "declares no argument"},
		"a tool that is not there":         {args: "ledger --allow-effects --tool other " + byArgument, code: 1, says: "no tool"},
		"REST":                             {by: "header", args: "ledger --allow-effects --wait 0s --path /ledger --body {} --read-path /ledger", says: "CONFIRMED: ", effects: 2},
		"REST that ignores the key":        {args: "ledger --allow-effects --wait 0s --path /ledger --body {} --read-path /ledger", code: 1, says: "had an effect again", effects: 2},
		"REST that refuses":                {args: "ledger --allow-effects --wait 0s --path /fails", code: 1, says: "answered 418"},
		"without leave":                    {args: "ledger --tool add " + byArgument, code: 2, says: "--allow-effects"},
		"no place for the key":             {args: tool, code: 2, says: "--key-place"},
		"a place that is none":             {args: tool + "--key-place headers.key", code: 2, says: "no place for a key"},
		"no such target":                   {args: "other --allow-effects --tool add " + byArgument, code: 2, says: "no target"},
		"arguments that are not an object": {args: "ledger --allow-effects --tool add --arguments [] " + byArgument, code: 2, says: "JSON object"},
		"a tool and a path":                {args: tool + "--path /ledger", code: 2, says: "usage:"},
		"neither":                          {args: "ledger --allow-effects", code: 2, says: "usage:"},
		"a read of the other kind":         {args: tool + byArgument + " --read-path /ledger", code: 2, says: "usage:"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &keyedServer{by: c.by, answers: c.answers, broken: c.broken, seen: map[string]string{}}
			ts := httptest.NewServer(s)
			defer ts.Close()
			t.Setenv("LEDGER_KEY", "ledger-secret-1")
			inDirWithConfig(t, "version: 1\ntargets:\n  ledger:\n    base_url: "+ts.URL+`
    policy_default: allow
    effect_identity: [text]
    secret_refs:
      - { name: LEDGER_KEY, provider: env, ref: LEDGER_KEY, header: Authorization, format: "Bearer {{secret}}" }
`)
			var out bytes.Buffer
			code := runTargetCmd(context.Background(), append([]string{"verify-idempotency"}, strings.Fields(c.args)...), &out, &out)
			if code != c.code || !strings.Contains(out.String(), c.says) || len(s.ledger) != c.effects {
				t.Fatalf("exit %d, %d effects, want %d, %d and %q:\n%s", code, len(s.ledger), c.code, c.effects, c.says, out.String())
			}
			if strings.Contains(out.String(), "ledger-secret-1") {
				t.Fatalf("the secret is printed:\n%s", out.String())
			}
			for _, a := range s.auth {
				if a != "Bearer ledger-secret-1" {
					t.Fatalf("a request had the Authorization %q", a)
				}
			}
			if len(s.keys) == 3 && s.by != "" && (s.keys[0] == "" || s.keys[0] != s.keys[1] || s.keys[1] == s.keys[2]) && c.says != "does not show the first write" {
				t.Fatalf("the keys were %q", s.keys)
			}
			// A label that the check passed is one that the configuration takes.
			if code == 0 && strings.Contains(out.String(), "tools: {") {
				_, lines, _ := strings.Cut(out.String(), "ledger:\n")
				lines, _, _ = strings.Cut(lines, "With it")
				file := filepath.Join(t.TempDir(), "seigo.yaml")
				text := "version: 1\ntargets:\n  ledger:\n    base_url: " + ts.URL + "\n    policy_default: allow\n    allow_tools: [add]\n    effect: idempotent\n    dedupe_retention: 24h\n    effect_identity: [text]\n" +
					strings.ReplaceAll("  "+strings.TrimSuffix(lines, "\n"), "\n", "\n  ") + "\n"
				if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := config.Load(file); err != nil {
					t.Fatalf("%v\n%s", err, text)
				}
			}
		})
	}
}

// inDirWithConfig works in a new directory with this seigo.yaml.
func inDirWithConfig(t *testing.T, yaml string) {
	t.Helper()
	t.Chdir(t.TempDir())
	if err := os.WriteFile(config.DefaultConfigFile, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ledgerOnStdio is keyedServer as a process. What it goes by is its last argument.
const ledgerOnStdio = "ledger-on-stdio"

func serveLedger(by string) {
	s := &keyedServer{by: by, seen: map[string]string{}}
	fmt.Println(`{"jsonrpc":"2.0","method":"notifications/message","params":{}}`)
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		if out := s.rpc(in.Bytes(), ""); out != nil {
			fmt.Println(string(out))
		}
	}
}

// TestVerifyIdempotencyStdio starts the server itself, which gets no headers at all.
func TestVerifyIdempotencyStdio(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for by, want := range map[string]int{"meta": 0, "none": 1} {
		inDirWithConfig(t, "version: 1\ntargets:\n  ledger:\n    base_url: http://stdio.invalid\n    policy_default: allow\n    effect_identity: [text]\n")
		var out, errs bytes.Buffer
		code := runTargetCmd(context.Background(), []string{"verify-idempotency", "ledger", "--allow-effects", "--wait", "0s", "--tool", "add",
			"--key-place", "_meta.key", "--read-tool", "list", "--", bin, ledgerOnStdio, by}, &out, &errs)
		if code != want {
			t.Errorf("%s: exit %d, want %d:\n%s%s", by, code, want, out.String(), errs.String())
		}
	}
}
