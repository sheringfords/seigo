package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/server"
)

// With --log-format json every line that the real program writes is a record, from the
// first warning to the end, and none has a token.
func TestServeLogsJSON(t *testing.T) {
	bin := buildSeigo(t)
	dir, addr := t.TempDir(), freeAddr(t)
	yaml := "version: 1\ntargets:\n  pay:\n    base_url: http://127.0.0.1:1\n"
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	said := &bytes.Buffer{}
	cmd := exec.Command(bin, "serve", "--listen", addr, "--state", filepath.Join(dir, "state"), "--log-format", "json",
		"--allow-shell-actions", "--operator-token", "operator-secret-value", "--drain-timeout", "1s")
	cmd.Dir, cmd.Env = dir, cleanEnv("SEIGO_AGENT_TOKEN=agent-secret-value", "SEIGO_METRICS_TOKEN=metrics-secret-value")
	cmd.Stdout, cmd.Stderr = said, said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	body := ""
	for end := time.Now().Add(20 * time.Second); body == "" && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		req, _ := http.NewRequest("GET", "http://"+addr+"/metrics", nil)
		req.Header.Set("Authorization", "Bearer metrics-secret-value")
		if resp, err := http.DefaultClient.Do(req); err == nil {
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			body = resp.Status + "\n" + string(raw)
		}
	}
	if !strings.HasPrefix(body, "200") || !strings.HasSuffix(body, "# EOF\n") {
		t.Errorf("/metrics says %s", body)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(20 * time.Second):
		_ = cmd.Process.Kill()
		<-ended
		t.Fatal("it does not stop")
	}
	want := []string{"NOT SANDBOXED", "a secret on the command line", "no policy.default", "authority incarnation", "listening on http://" + addr, "stopping", "stopped"}
	for line := range strings.Lines(said.String()) {
		var rec struct{ Time, Level, Msg string }
		if err := json.Unmarshal([]byte(line), &rec); err != nil || rec.Time == "" || rec.Level == "" {
			t.Errorf("not a record: %q", line)
		}
		for i, w := range want {
			if strings.Contains(rec.Msg, w) {
				want = append(want[:i:i], want[i+1:]...)
				break
			}
		}
	}
	if len(want) > 0 || strings.Contains(said.String(), "secret-value") {
		t.Errorf("no record has %q, or one has a token:\n%s", want, said)
	}

	cmd = exec.Command(bin, "serve", "--insecure-local-dev", "--log-format", "xml")
	cmd.Dir, cmd.Env = t.TempDir(), cleanEnv()
	if out, _ := cmd.CombinedOutput(); cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), "log-format") {
		t.Errorf("--log-format xml: exit %d, %s", cmd.ProcessState.ExitCode(), out)
	}
}

// Who reads the metrics is nobody else.
func TestMetricsToken(t *testing.T) {
	cfg := &config.Config{Version: 1}
	for _, name := range []string{"SEIGO_AGENT_TOKEN", "SEIGO_OPERATOR_TOKEN"} {
		t.Setenv(name, "")
	}
	for token, want := range map[string]string{"own-token": "", "agent-token": "the token of agent", "operator-token": "the token of operator",
		"REPLACE_WITH_x": "placeholder", "a b": "has a space"} {
		t.Setenv("SEIGO_METRICS_TOKEN", token)
		auth, err := serveTokens(cfg, "agent-token", "", "operator-token", "")
		if want == "" {
			if err != nil || auth.MetricsToken != token || len(auth.AgentTokens) != 1 || len(auth.OperatorTokens) != 1 {
				t.Errorf("%q: %+v %v", token, auth, err)
			}
		} else if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", token, err, want)
		}
	}
}

// The log hides every token and secret that the server was started with.
func TestServeSecrets(t *testing.T) {
	t.Setenv("SEIGO_NOTIFY_SECRET", "from-env")
	got := serveSecrets(server.AuthConfig{MetricsToken: "metrics", AgentTokens: map[string]string{"agent": "worker"},
		OperatorTokens: map[string]string{"operator": "root"}}, "from-flag")
	for _, want := range []string{"metrics", "agent", "operator", "from-env", "from-flag"} {
		if !slices.Contains(got, want) {
			t.Errorf("%q is not hidden: %q", want, got)
		}
	}
}
