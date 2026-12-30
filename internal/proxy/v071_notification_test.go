package proxy_test

// v0.7.1 security regression: a tools/call sent as a JSON-RPC notification
// (no id, or id null) must not reach the downstream server, which would run it
// without admission or a durable record. Uses only the v0.7.0 API.

import (
	"bufio"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// lenientDownstream records every message it receives, including
// notifications, as a lenient server that also acts on them would.
type lenientDownstream struct {
	mu   sync.Mutex
	seen []string // method or method:tool
}

func (d *lenientDownstream) serve(in io.Reader, out io.WriteCloser) {
	defer func() { _ = out.Close() }()
	sc := bufio.NewScanner(in)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		label, _ := m["method"].(string)
		if p, ok := m["params"].(map[string]any); ok {
			if n, ok := p["name"].(string); ok {
				label += ":" + n
			}
		}
		d.mu.Lock()
		d.seen = append(d.seen, label)
		d.mu.Unlock()
		if m["id"] != nil {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": map[string]any{}})
		}
	}
}

func notificationSession(t *testing.T, lines ...string) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	p, err := proxy.New(proxy.Options{Scope: "payments", CallTimeout: 2 * time.Second, WorkDir: dir, Store: st, Identity: id,
		Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"payments": {RequireApproval: true}}}})
	if err != nil {
		t.Fatal(err)
	}
	down := &lenientDownstream{}
	downInR, downInW := io.Pipe()
	downOutR, downOutW := io.Pipe()
	done := make(chan struct{})
	go func() { down.serve(downInR, downOutW); close(done) }()
	// A final request with an id: its response proves every earlier line
	// has been processed before the session ends.
	lines = append(lines, `{"jsonrpc":"2.0","id":99,"method":"ping"}`)
	var out strings.Builder
	if err := p.Serve(t.Context(), testintent.Lines(strings.NewReader(strings.Join(lines, "\n")+"\n")), &out, downOutR, downInW); err != nil {
		t.Fatal(err)
	}
	_ = downInW.Close()
	<-done
	down.mu.Lock()
	defer down.mu.Unlock()
	return append([]string(nil), down.seen...), out.String()
}

func TestV071_StdioNotificationToolsCallNotForwarded(t *testing.T) {
	for name, line := range map[string]string{
		"no id":   `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"refund","arguments":{}}}`,
		"id null": `{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"refund","arguments":{}}}`,
	} {
		seen, out := notificationSession(t, line)
		for _, s := range seen {
			if strings.HasPrefix(s, "tools/call") {
				t.Errorf("%s: tools/call notification forwarded without admission (downstream saw %v)", name, seen)
			}
		}
		if !strings.Contains(out, "-32600") {
			t.Errorf("%s: expected a -32600 invalid-request error, got:\n%s", name, out)
		}
	}
	// Ordinary notifications still pass through.
	seen, _ := notificationSession(t, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if len(seen) == 0 || seen[0] != "notifications/initialized" {
		t.Fatalf("ordinary notification not forwarded: %v", seen)
	}
}

// A JSON-RPC batch array is not understood by the proxy; it must be refused
// rather than forwarded unclassified.
func TestV071_StdioBatchArrayNotForwarded(t *testing.T) {
	seen, out := notificationSession(t, `[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{}}}]`)
	for _, s := range seen {
		if strings.HasPrefix(s, "tools/call") {
			t.Fatalf("batch array forwarded a tools/call (downstream saw %v)", seen)
		}
	}
	if !strings.Contains(out, "-32700") {
		t.Fatalf("expected the batch to be rejected, got:\n%s", out)
	}
}
