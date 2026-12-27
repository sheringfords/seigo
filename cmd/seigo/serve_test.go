package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/ifc"
)

func TestServeRejectsIncompleteSecureConfiguration(t *testing.T) {
	for _, args := range [][]string{
		{"--tls-cert", "missing.pem"},
		{"--tls-key", "missing.pem"},
		{"--mtls-client-ca", "missing.pem"},
		{"--require-dpop"},
		{"--mtls-operators", "spiffe://test/operator"},
	} {
		t.Run(args[0], func(t *testing.T) {
			if got := cmdServe(args); got != 2 {
				t.Fatalf("exit %d, want 2", got)
			}
		})
	}
}

// The flag wins over seigo.yaml, also when it says 0, and seigo.yaml over the
// default. This runs the real command.
func TestServeAPPABudget(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "seigo")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, c := range []struct {
		yaml string
		args []string
		want float64
	}{
		{"", nil, ifc.DefaultBudgetBits * 1000},
		{"appa_budget_bits: 7\n", nil, 7000},
		{"appa_budget_bits: 7\n", []string{"--appa-default-budget-bits", "9"}, 9000},
		{"appa_budget_bits: 7\n", []string{"--appa-default-budget-bits", "0"}, 0},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte("version: 1\ntargets: {crm: {base_url: \"http://127.0.0.1:1\", policy: {default: deny}}}\n"+c.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		cmd := exec.Command(bin, append([]string{"serve", "--listen", addr, "--state", filepath.Join(dir, "state")}, c.args...)...)
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "SEIGO_AGENT_TOKEN=a-token", "SEIGO_OPERATOR_TOKEN=o-token")
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		var got struct {
			Granted *float64 `json:"granted_millibits"`
		}
		for end := time.Now().Add(20 * time.Second); got.Granted == nil && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			req, _ := http.NewRequest("GET", "http://"+addr+"/v1/ifc/budget", nil)
			req.Header.Set("Authorization", "Bearer a-token")
			if resp, err := http.DefaultClient.Do(req); err == nil {
				_ = json.NewDecoder(resp.Body).Decode(&got)
				_ = resp.Body.Close()
			}
		}
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if got.Granted == nil || *got.Granted != c.want {
			t.Errorf("%q %v: granted %v, want %v", c.yaml, c.args, got.Granted, c.want)
		}
	}
	for _, bad := range []string{"-1", "1048577"} {
		if got := cmdServe([]string{"--appa-default-budget-bits", bad}); got != 2 {
			t.Errorf("%s: exit %d", bad, got)
		}
	}
}
