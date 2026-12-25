package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/evidence"
	"github.com/sheringfords/seigo/internal/shadow"
)

func TestAdaptersRefuseUnsafeSettings(t *testing.T) {
	long := strings.Repeat("x", 32)
	t.Setenv("SEIGO_TOKEN", "t")
	t.Setenv("SEIGO_CODEMODE_CONTROL_TOKEN", long)
	t.Setenv("SEIGO_INFERENCE_TOKEN", long)
	for _, c := range []struct {
		run  func([]string, *bytes.Buffer) int
		args string
		want string
	}{
		{codemodeCmd, "serve --listen 0.0.0.0:0", "--tls-cert"},
		{codemodeCmd, "serve --listen localhost:0", "--tls-cert"},
		{codemodeCmd, "serve --server http://example.com", "https"},
		{codemodeCmd, "", "usage"},
		{inferenceCmd, "serve", "nothing is turned on"},
		{inferenceCmd, "serve --upstream http://127.0.0.1:1", "unknown engine"},
		{inferenceCmd, "serve --observational crm:lookup", "read budget"},
		{inferenceCmd, "serve --observational crm --read-budget 1", "target:tool"},
		{inferenceCmd, "serve --engine vllm --upstream http://127.0.0.1:1 --listen 0.0.0.0:0", "--tls-cert"},
	} {
		var out bytes.Buffer
		if code := c.run(strings.Fields(c.args), &out); code != 2 || !strings.Contains(out.String(), c.want) {
			t.Errorf("%s: exit %d, %s", c.args, code, out.String())
		}
	}
	t.Setenv("SEIGO_CODEMODE_CONTROL_TOKEN", "short")
	var out bytes.Buffer
	if code := codemodeCmd([]string{"serve", "--listen", "127.0.0.1:0"}, &out); code != 2 || !strings.Contains(out.String(), "32 characters") {
		t.Errorf("a short control token: exit %d, %s", code, out.String())
	}
}

func codemodeCmd(args []string, out *bytes.Buffer) int  { return runCodemodeCmd(args, out) }
func inferenceCmd(args []string, out *bytes.Buffer) int { return runInferenceCmd(args, out) }

func TestEvidenceSignCommand(t *testing.T) {
	dir := t.TempDir()
	file := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	key := filepath.Join(dir, "engine.key")
	var pub, stderr bytes.Buffer
	if code := runEvidenceCmd([]string{"keygen", "--key-file", key}, &pub, &stderr); code != 0 {
		t.Fatal(stderr.String())
	}
	w := &shadow.Witness{SessionID: "s1", App: "billing"}
	raw, _ := json.Marshal(shadow.Session{ID: "s1", App: "billing", State: shadow.StateVerified, Witness: w})
	session := file("session.json", string(raw))
	sign := func(session, report string, more ...string) (int, evidence.Bundle) {
		var stdout bytes.Buffer
		code := runEvidenceCmd(append([]string{"sign", "--key-file", key, "--session", session, "--name", "fuzz", "--kind", "property", "--engine", "pytest", "--report", report}, more...), &stdout, &stderr)
		var b evidence.Bundle
		_ = json.Unmarshal(stdout.Bytes(), &b)
		return code, b
	}
	clean := file("ok.xml", `<testsuite><testcase name="a"/><testcase name="b"/></testsuite>`)
	subject, err := w.Digest()
	if err != nil {
		t.Fatal(err)
	}
	code, b := sign(session, clean, "--format", "junit")
	if code != 0 || b.Verdict != evidence.Pass || b.Cases != 2 || b.Subject != subject {
		t.Fatalf("exit %d, %+v\n%s", code, b, stderr.String())
	}
	if code, b = sign(session, file("bad.xml", `<testsuite><testcase name="a"><failure/></testcase></testsuite>`), "--format", "junit"); code != 1 || b.Verdict != evidence.Fail || b.Signature == "" {
		t.Fatalf("a failed run: exit %d, %+v", code, b)
	}
	if code, b = sign(session, clean, "--cases", "0", "--failures", "0"); code != 1 || b.Verdict != evidence.Fail {
		t.Fatalf("an empty run: exit %d, %+v", code, b)
	}
	if code, _ = sign(session, clean, "--format", "junit", "--cases", "5", "--failures", "0"); code != 2 {
		t.Fatalf("two sources of counts: exit %d", code)
	}
	open, _ := json.Marshal(shadow.Session{ID: "s1", App: "billing", State: shadow.StateOpen})
	if code, b = sign(file("open.json", string(open)), clean, "--format", "junit"); code != 1 || b.Signature != "" {
		t.Fatalf("an unverified session: exit %d, %+v", code, b)
	}
}
