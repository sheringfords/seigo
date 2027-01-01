package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/server"
	"github.com/sheringfords/seigo/internal/testintent"
)

func TestExposure(t *testing.T) {
	for _, c := range []struct {
		e       exposure
		problem string
	}{
		{exposure{listen: "127.0.0.1:7700"}, ""},
		{exposure{listen: "127.9.8.7:7700"}, ""},
		{exposure{listen: "[::1]:7700"}, ""},
		{exposure{listen: "127.0.0.1:7700", insecureLocalDev: true}, ""},
		{exposure{listen: "0.0.0.0:7700", tls: true}, ""},
		{exposure{listen: "0.0.0.0:7700", tls: true, mtls: true}, ""},
		{exposure{listen: "0.0.0.0:7700", trustUpstreamTLS: true}, ""},
		{exposure{listen: "0.0.0.0:7700"}, "without TLS"},
		{exposure{listen: ":7700"}, "without TLS"},
		{exposure{listen: "[::]:7700"}, "without TLS"},
		{exposure{listen: "10.0.0.4:7700"}, "without TLS"},
		{exposure{listen: "localhost:7700"}, "without TLS"},
		{exposure{listen: "127.0.0.1.evil.example:7700"}, "without TLS"},
		{exposure{listen: "127.0.0.1"}, "without TLS"},
		{exposure{listen: ""}, "without TLS"},
		{exposure{listen: "0.0.0.0:7700", insecureLocalDev: true}, "loopback IP address"},
		{exposure{listen: ":7700", insecureLocalDev: true}, "loopback IP address"},
		{exposure{listen: "[::]:7700", insecureLocalDev: true}, "loopback IP address"},
		{exposure{listen: "localhost:7700", insecureLocalDev: true}, "loopback IP address"},
		{exposure{listen: "10.0.0.4:7700", insecureLocalDev: true, tls: true}, "loopback IP address"},
		{exposure{listen: "10.0.0.4:7700", insecureLocalDev: true, trustUpstreamTLS: true}, "loopback IP address"},
		{exposure{listen: "127.0.0.1:7700", insecureLocalDev: true, trustUpstreamTLS: true}, "--trust-upstream-tls"},
		{exposure{listen: "127.0.0.1:7700", insecureLocalDev: true, tls: true, mtls: true}, "--mtls-client-ca"},
	} {
		err := c.e.check()
		if (err == nil) != (c.problem == "") || err != nil && !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%+v: %v, want %q", c.e, err, c.problem)
		}
	}
	var said bytes.Buffer
	exposure{listen: "127.0.0.1:1"}.warn(&said)
	exposure{listen: "0.0.0.0:1", tls: true, trustUpstreamTLS: true}.warn(&said)
	if said.Len() != 0 {
		t.Errorf("a warning about nothing: %s", &said)
	}
	exposure{listen: "0.0.0.0:1", trustUpstreamTLS: true}.warn(&said)
	exposure{listen: "127.0.0.1:1", insecureLocalDev: true}.warn(&said)
	for _, want := range []string{"plain HTTP", "X-Forwarded-", "There is no authentication", "OPERATOR"} {
		if !strings.Contains(said.String(), want) {
			t.Errorf("no %q in:\n%s", want, &said)
		}
	}
}

// Who may call: every way in which the tokens can be wrong, and that no
// message repeats one.
func TestServeTokenProblems(t *testing.T) {
	t.Setenv("SEIGO_AGENT_TOKEN", "")
	t.Setenv("SEIGO_OPERATOR_TOKEN", "")
	const a, o = "canary-agent-1", "canary-operator-1"
	for _, c := range []struct {
		name, agent, agents, operator, operators string
		file                                     *config.Config
		problem                                  string
	}{
		{name: "one of each", agent: a, operator: o},
		{name: "named", agents: "x:" + a + ",y:canary-2", operators: "z:" + o},
		{name: "none", problem: "no agent token is set"},
		{name: "no operator", agent: a, problem: "no operator token is set"},
		{name: "no agent", operator: o, problem: "no agent token is set"},
		{name: "a blank agent", agent: "  \t", operator: o, problem: "agent agent is blank"},
		{name: "a blank operator", agent: a, operator: " ", problem: "operator operator is blank"},
		{name: "a blank named one", agents: "x: ", operator: o, problem: "agent x is blank"},
		{name: "blank in the file", operator: o, file: &config.Config{AgentTokens: map[string]string{"x": " "}}, problem: "blank"},
		{name: "one token for both roles", agent: a, operator: a, problem: "have the same token"},
		{name: "the same with a space", agent: a, operator: a + " ", problem: "have the same token"},
		{name: "one token for two agents", agents: "x:" + a + ",y:" + a, operator: o, problem: "have the same token"},
		{name: "one token in the file and a flag", operator: a, file: &config.Config{AgentTokens: map[string]string{"x": a}}, problem: "have the same token"},
		{name: "one name in both roles", agents: "x:" + a, operators: "x:" + o, problem: "could approve its own calls"},
		{name: "a placeholder", agent: "REPLACE_WITH_canary", operator: o, problem: "placeholder"},
		{name: "a child token", agent: "sct_canary", operator: o, problem: "reserved"},
		{name: "a line break", agent: "canary\nx", operator: o, problem: "cannot carry"},
		{name: "no name", agents: ":" + a, operator: o, problem: "no principal name"},
		{name: "no colon", agents: a, operator: o, problem: "not name:token"},
	} {
		cfg := c.file
		if cfg == nil {
			cfg = &config.Config{}
		}
		cfg.Version = 1
		auth, err := serveTokens(cfg, c.agent, c.agents, c.operator, c.operators)
		if err == nil {
			err = requireRoles(auth, false)
		}
		if (err == nil) != (c.problem == "") || err != nil && !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%s: %v, want %q", c.name, err, c.problem)
		}
		if err != nil && strings.Contains(err.Error(), "canary") {
			t.Errorf("%s: the message repeats a token: %v", c.name, err)
		}
	}
}

func TestRequireRoles(t *testing.T) {
	agent, operator := map[string]string{"a": "ada"}, map[string]string{"o": "olga"}
	for _, c := range []struct {
		name     string
		auth     server.AuthConfig
		insecure bool
		problem  string
	}{
		{"both", server.AuthConfig{AgentTokens: agent, OperatorTokens: operator}, false, ""},
		{"a certificate is no token", server.AuthConfig{MTLS: true, MTLSOperators: map[string]bool{"x": true}}, false, "no agent token is set"},
		{"both bound", server.AuthConfig{AgentTokens: agent, OperatorTokens: operator, PrincipalTenants: map[string]string{"ada": "t", "olga": "t"}}, false, ""},
		{"the operator is not bound", server.AuthConfig{AgentTokens: agent, OperatorTokens: operator, PrincipalTenants: map[string]string{"ada": "t"}}, false, "binds no operator"},
		{"the agent is not bound", server.AuthConfig{AgentTokens: agent, OperatorTokens: operator, PrincipalTenants: map[string]string{"olga": "t"}}, false, "binds no agent"},
		{"insecure", server.AuthConfig{}, true, ""},
		{"insecure with a token", server.AuthConfig{AgentTokens: agent}, true, "tokens are configured"},
	} {
		if err := requireRoles(c.auth, c.insecure); (err == nil) != (c.problem == "") || err != nil && !strings.Contains(err.Error(), c.problem) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestSecretFlagWarning(t *testing.T) {
	for _, c := range []struct {
		args []string
		dsn  string
		want string
	}{
		{nil, "", ""},
		{[]string{"--listen", "x"}, "postgres://u@h/db", ""},
		{[]string{"--agent-token", ""}, "", ""},
		{[]string{"--agent-token", "canary", "--operator-tokens", "o:canary"}, "", "--agent-token, --operator-tokens"},
		{nil, "postgres://u:canary@h/db", "--dsn"},
		{nil, "host=h password=canary", "--dsn"},
	} {
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		fs.String("listen", "", "")
		for _, f := range tokenFlags {
			fs.String(f, "", "")
		}
		if err := fs.Parse(c.args); err != nil {
			t.Fatal(err)
		}
		var said bytes.Buffer
		warnSecretFlags(fs, c.dsn, &said)
		if out := said.String(); (out == "") != (c.want == "") || !strings.Contains(out, c.want) || strings.Contains(out, "canary") {
			t.Errorf("%v %s: %q", c.args, c.dsn, out)
		}
	}
}

func TestSharedUserWarning(t *testing.T) {
	for _, c := range []struct {
		agent string
		uid   int
		want  string // "": no warning
	}{
		{"", 501, "it is not verified"},
		{"501", 501, "share uid 501"},
		{"502", 501, ""},
		{"0", 501, "run as root"},
		{"root", 0, "share uid 0"},
		{"502", -1, "cannot be compared"},
	} {
		var said bytes.Buffer
		if err := warnSharedUser(c.agent, c.uid, &said); err != nil || (said.Len() == 0) != (c.want == "") || !strings.Contains(said.String(), c.want) {
			t.Errorf("%q %d: %q %v", c.agent, c.uid, &said, err)
		}
	}
	if err := warnSharedUser("no-such-user-here", 501, io.Discard); err == nil {
		t.Error("an unknown user was taken")
	}
}

func selfSigned(t *testing.T, dir string) (cert, key string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "seigo test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	for path, raw := range map[string][]byte{cert: certPEM, key: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})} {
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return cert, key, pool
}

const preflightYAML = "version: 1\ntargets: {crm: {base_url: \"http://127.0.0.1:1\", policy: {default: deny}}}\n"

// The real program refuses before it opens a listener, makes a key or creates
// its database.
func TestServeRefusesToStart(t *testing.T) {
	bin := buildSeigo(t)
	cert, key, _ := selfSigned(t, t.TempDir())
	addr := freeAddr(t)
	_, port, _ := net.SplitHostPort(addr)
	wildcard := "0.0.0.0:" + port
	tokens := []string{"SEIGO_AGENT_TOKEN=canary-a", "SEIGO_OPERATOR_TOKEN=canary-o"}
	for _, c := range []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{"no tokens", []string{"--listen", addr}, nil, "no agent token is set"},
		{"only an agent", []string{"--listen", addr}, tokens[:1], "no operator token is set"},
		{"only an operator", []string{"--listen", addr}, tokens[1:], "no agent token is set"},
		{"one token for both", []string{"--listen", addr}, []string{"SEIGO_AGENT_TOKEN=canary-a", "SEIGO_OPERATOR_TOKEN=canary-a"}, "have the same token"},
		{"a blank token", []string{"--listen", addr}, []string{"SEIGO_AGENT_TOKEN=   ", "SEIGO_OPERATOR_TOKEN=canary-o"}, "is blank"},
		{"no tokens with TLS", []string{"--listen", addr, "--tls-cert", cert, "--tls-key", key}, nil, "no agent token is set"},
		{"no tokens with mTLS", []string{"--listen", addr, "--tls-cert", cert, "--tls-key", key, "--mtls-client-ca", cert}, nil, "no agent token is set"},
		{"plain HTTP for everybody", []string{"--listen", wildcard}, tokens, "without TLS"},
		{"insecure for everybody", []string{"--listen", wildcard, "--insecure-local-dev"}, nil, "loopback IP address"},
		{"insecure with tokens", []string{"--listen", addr, "--insecure-local-dev"}, tokens, "tokens are configured"},
		{"the old flag", []string{"--listen", addr, "--allow-insecure-no-auth"}, tokens, "--allow-insecure-no-auth was removed"},
		{"the old flag, set to false", []string{"--listen", addr, "--allow-insecure-no-auth=false"}, tokens, "--allow-insecure-no-auth was removed"},
		{"half a certificate", []string{"--listen", addr, "--tls-cert", cert}, tokens, "supplied together"},
		{"a client CA alone", []string{"--listen", addr, "--mtls-client-ca", cert}, tokens, "requires --tls-cert"},
		{"DPoP without mTLS", []string{"--listen", addr, "--tls-cert", cert, "--tls-key", key, "--require-dpop"}, tokens, "requires mTLS"},
		{"mTLS operators without mTLS", []string{"--listen", addr, "--tls-cert", cert, "--tls-key", key, "--mtls-operators", "dns:x"}, tokens, "requires mTLS"},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(preflightYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		cmd := exec.CommandContext(ctx, bin, append([]string{"serve", "--state", filepath.Join(dir, "state")}, c.args...)...)
		cmd.Dir, cmd.Env = dir, cleanEnv(c.env...)
		out, _ := cmd.CombinedOutput()
		cancel()
		if code := cmd.ProcessState.ExitCode(); code != 2 || !strings.Contains(string(out), c.want) || strings.Contains(string(out), "canary") || strings.Contains(string(out), "listening") {
			t.Errorf("%s: exit %d\n%s", c.name, code, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
			t.Errorf("%s: it made its state directory first: %v", c.name, err)
		}
	}
}

// startServe runs the real program and waits until it answers. The function it
// returns stops it and gives what it said.
func startServe(t *testing.T, bin string, client *http.Client, base string, env []string, args ...string) func() string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(preflightYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer // read only after Wait
	cmd := exec.Command(bin, append([]string{"serve", "--state", filepath.Join(dir, "state")}, args...)...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, cleanEnv(env...), &said, &said
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() string {
		if !stopped {
			stopped = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		return said.String()
	}
	t.Cleanup(func() { stop() })
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if resp, err := client.Get(base + "/v1/health"); err == nil {
			_ = resp.Body.Close()
			return stop
		}
	}
	t.Fatalf("it does not answer:\n%s", stop())
	return nil
}

func ask(t *testing.T, client *http.Client, method, url, token string, header ...string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := testintent.Do(client, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// TLS alone: no client certificate is needed, and a bearer token still is.
func TestServeTLSWithoutMTLS(t *testing.T) {
	bin := buildSeigo(t)
	cert, key, pool := selfSigned(t, t.TempDir())
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	_, port, _ := net.SplitHostPort(freeAddr(t))
	base := "https://127.0.0.1:" + port
	// A flag for the agent's token, so that its warning is seen too.
	checkpoint := filepath.Join(t.TempDir(), "checkpoint.json")
	stop := startServe(t, bin, client, base, []string{"SEIGO_OPERATOR_TOKEN=canary-o"}, "--listen", "0.0.0.0:"+port, "--tls-cert", cert, "--tls-key", key,
		"--authority-checkpoint", checkpoint, "--unsafe-allow-shared-state-dir",
		"--agent-token", "canary-a", "--agent-uid", strconv.Itoa(os.Getuid()))
	if code, body := ask(t, client, "GET", base+"/v1/runs", "canary-o"); code != 200 {
		t.Errorf("an operator: %d %s", code, body)
	}
	if code, body := ask(t, client, "GET", base+"/v1/runs", ""); code != 401 {
		t.Errorf("nobody: %d %s", code, body)
	}
	if code, body := ask(t, client, "POST", base+"/proxy/crm/x", "canary-a"); code != 403 {
		t.Errorf("a write that no rule allows: %d %s", code, body)
	}
	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12}}}
	if resp, err := old.Get(base + "/v1/health"); err == nil {
		_ = resp.Body.Close()
		t.Error("TLS 1.2 was accepted")
	}
	if resp, err := http.Get("http://127.0.0.1:" + port + "/v1/health"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == 200 {
			t.Error("plain HTTP was answered")
		}
	}
	out := stop()
	if !strings.Contains(out, "warning: --agent-token: a secret on the command line") || !strings.Contains(out, "share uid") || strings.Contains(out, "canary") {
		t.Errorf("%s", out)
	}
}

// With a client CA, a caller without a certificate does not get through the
// handshake, whatever its token is.
func TestServeMTLSNeedsACertificate(t *testing.T) {
	bin := buildSeigo(t)
	cert, key, pool := selfSigned(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	with := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
	addr := freeAddr(t)
	startServe(t, bin, with, "https://"+addr, []string{"SEIGO_AGENT_TOKEN=a", "SEIGO_OPERATOR_TOKEN=o"}, "--listen", addr, "--tls-cert", cert, "--tls-key", key, "--mtls-client-ca", cert)
	without := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	if resp, err := without.Get("https://" + addr + "/v1/health"); err == nil {
		_ = resp.Body.Close()
		t.Errorf("a caller without a certificate got %d", resp.StatusCode)
	}
}

// Behind a proxy that ends TLS, no header of a request makes anybody trusted.
func TestServeTrustUpstreamTLS(t *testing.T) {
	bin := buildSeigo(t)
	_, port, _ := net.SplitHostPort(freeAddr(t))
	base := "http://127.0.0.1:" + port
	checkpoint := filepath.Join(t.TempDir(), "checkpoint.json")
	stop := startServe(t, bin, http.DefaultClient, base, []string{"SEIGO_AGENT_TOKEN=a", "SEIGO_OPERATOR_TOKEN=o"}, "--listen", "0.0.0.0:"+port, "--trust-upstream-tls", "--authority-checkpoint", checkpoint)
	forwarded := []string{"X-Forwarded-For", "127.0.0.1", "X-Forwarded-Proto", "https", "X-Forwarded-User", "operator", "X-Forwarded-Client-Cert", "URI=spiffe://x/operator", "Forwarded", "for=127.0.0.1;proto=https"}
	if code, body := ask(t, http.DefaultClient, "GET", base+"/v1/runs", "", forwarded...); code != 401 {
		t.Errorf("no token: %d %s", code, body)
	}
	if code, body := ask(t, http.DefaultClient, "POST", base+"/v1/runs/run_x/approve", "a", forwarded...); code != 403 {
		t.Errorf("an agent: %d %s", code, body)
	}
	if out := stop(); !strings.Contains(out, "warning: --trust-upstream-tls") {
		t.Errorf("no warning:\n%s", out)
	}
}

// Without tokens there is no authentication, and the policy still decides.
func TestServeInsecureLocalDev(t *testing.T) {
	bin := buildSeigo(t)
	addr := freeAddr(t)
	stop := startServe(t, bin, http.DefaultClient, "http://"+addr, nil, "--listen", addr, "--insecure-local-dev")
	if _, body := ask(t, http.DefaultClient, "GET", "http://"+addr+"/v1/health", ""); !strings.Contains(body, `"insecure_local_dev":true`) {
		t.Errorf("health does not say it: %s", body)
	}
	if code, body := ask(t, http.DefaultClient, "GET", "http://"+addr+"/v1/runs", ""); code != 200 {
		t.Errorf("%d %s", code, body)
	}
	if code, body := ask(t, http.DefaultClient, "POST", "http://"+addr+"/proxy/crm/x", ""); code != 403 {
		t.Errorf("the policy was bypassed: %d %s", code, body)
	}
	if out := stop(); !strings.Contains(out, "WARNING: --insecure-local-dev is ON") {
		t.Errorf("not announced:\n%s", out)
	}
}

// Leading global --dsn before serve also emits the CLI secret warning.
func TestServeGlobalDSNWarnsSecretFlag(t *testing.T) {
	bin := buildSeigo(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "seigo.yaml"), []byte(preflightYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := freeAddr(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--dsn", "postgres://user:canary@127.0.0.1:1/db?sslmode=disable",
		"serve", "--state", filepath.Join(dir, "state"), "--listen", addr, "--insecure-local-dev")
	cmd.Dir, cmd.Env = dir, cleanEnv()
	out, _ := cmd.CombinedOutput()
	got := string(out)
	if !strings.Contains(got, "warning: --dsn: a secret on the command line") {
		t.Errorf("missing --dsn warning:\n%s", got)
	}
	if strings.Contains(got, "canary") {
		t.Errorf("warning leaked password:\n%s", got)
	}
}

// seigo wrap passes the default on, and says what happens without one.
func TestWrapPolicyDefault(t *testing.T) {
	bin := buildSeigo(t)
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 0, "will be refused"},
		{[]string{"--policy-default", "require_approval"}, 0, "--policy-default"},
		{[]string{"--policy-default", "sure"}, 2, "must be deny, require_approval or allow"},
	} {
		args := append(append([]string{"wrap", "generic", "--scope", "db"}, c.args...), "--", "true")
		cmd := exec.Command(bin, args...)
		cmd.Dir, cmd.Env = t.TempDir(), cleanEnv()
		out, _ := cmd.CombinedOutput()
		if cmd.ProcessState.ExitCode() != c.code || !strings.Contains(string(out), c.want) {
			t.Errorf("%v: exit %d\n%s", c.args, cmd.ProcessState.ExitCode(), out)
		}
	}
}
