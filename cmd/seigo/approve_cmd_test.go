package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// TestApproveLocal: seigo approve releases a call that the stdio proxy holds in
// the same state directory, sends nothing itself and refuses any other run.
func TestApproveLocal(t *testing.T) {
	wd := t.TempDir()
	t.Chdir(wd)
	dir := filepath.Join(wd, config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	session := func() string {
		t.Helper()
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		p, err := proxy.New(proxy.Options{Scope: "bank", Store: st, Identity: id, WorkDir: wd, Config: &config.Config{Version: 1, Targets: map[string]config.TargetConfig{
			"bank": {BaseURL: "http://127.0.0.1:1", Policy: &config.PolicyConfig{Default: config.DefaultAllow, RequireApprovalIf: config.StringList{"amount > 100"}}}}}})
		if err != nil {
			t.Fatal(err)
		}
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		go func() {
			defer outW.Close()
			for sc := bufio.NewScanner(inR); sc.Scan(); {
				sent++
				_, _ = io.WriteString(outW, `{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"paid"}]}}`+"\n")
			}
		}()
		var out bytes.Buffer
		if err := p.Serve(t.Context(), testintent.Lines(strings.NewReader(strings.Replace(callPay, `"amount":5}`, `"amount":500}`, 1)+"\n")), &out, outR, inW); err != nil {
			t.Fatal(err)
		}
		_ = inW.Close()
		return out.String()
	}
	held := readAnswers(t, session())[0]
	runID := strings.TrimPrefix(held.Result.Meta["io.seigo/operator_hint"], "seigo approve ")
	if !strings.HasPrefix(runID, "run_") || sent != 0 {
		t.Fatalf("held: %+v, %d sent", held.Result, sent)
	}
	for _, args := range [][]string{{}, {"a", "b"}} {
		if code := cmdApprove(args); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
	if cmdApprove([]string{"run_nope"}) == 0 {
		t.Error("approved a run that does not exist")
	}
	// Without a terminal, or without the right answer, nothing is approved.
	if cmdApprove([]string{runID}) == 0 {
		t.Fatal("approved without a terminal")
	}
	ask := approveTerminal
	defer func() { approveTerminal = ask }()
	for _, typed := range []string{"", "yes\n", "y\n", runID[:len(runID)-1] + "\n"} {
		approveTerminal = func() io.Reader { return strings.NewReader(typed) }
		if cmdApprove([]string{runID}) == 0 {
			t.Fatalf("approved by %q", typed)
		}
	}
	if a := readAnswers(t, session())[0]; !a.Result.IsError || sent != 0 {
		t.Fatalf("a refused approval released the call: %+v, %d sent", a.Result, sent)
	}
	approveTerminal = func() io.Reader { return strings.NewReader(runID + "\n") }
	if code := cmdApprove([]string{runID, "--actor", "ops"}); code != 0 || sent != 0 {
		t.Fatalf("approve: exit %d, %d sent", code, sent)
	}
	if a := readAnswers(t, session())[0]; a.Result.IsError || a.text() != "paid" || sent != 1 {
		t.Fatalf("after the approval: %+v, %d sent", a.Result, sent)
	}
	if cmdApprove([]string{runID}) == 0 {
		t.Error("approved a call that was already sent")
	}
}

// TestNullDeviceIsNoTerminal: /dev/null is a character device too.
func TestNullDeviceIsNoTerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if isTerminal(null) || isTerminal(r) {
		t.Error("taken for a terminal")
	}
}
