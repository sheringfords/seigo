package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// oldRun stores a run that ended 40 days ago.
func (s *site) oldRun(name, state string) {
	s.t.Helper()
	dir := filepath.Join(s.dir, ".seigo")
	st, err := store.Open(dir)
	if err != nil {
		s.t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		s.t.Fatal(err)
	}
	at := time.Now().Add(-40 * 24 * time.Hour).UTC().Format(time.RFC3339Nano)
	r := store.RunRecord{ID: name, ActionName: "pay", IdempotencyKey: "k-" + name, InputHash: "h", State: state, CreatedAt: at, UpdatedAt: at}
	if _, _, err := st.CreateRunWithEventIfNotExists(s.t.Context(), id, r, store.AdmittedEvent(r, "test")); err != nil {
		s.t.Fatal(err)
	}
}

// refusal runs a command that has to fail with exit code 1, and returns its stderr.
func (s *site) refusal(args ...string) string {
	s.t.Helper()
	cmd := exec.Command(s.bin, args...)
	cmd.Dir, cmd.Env = s.dir, append(cleanEnv(), s.env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	_ = cmd.Run()
	if code := cmd.ProcessState.ExitCode(); code != 1 {
		s.t.Errorf("%v: exit %d, want 1\n%s", args, code, stderr.String())
	}
	return stderr.String()
}

// The runbook of the data life cycle: publish, export, verify offline, prune.
func TestExportVerifyPrune(t *testing.T) {
	s := newSite(t)
	outside := t.TempDir()
	log, out := filepath.Join(outside, "anchor.log"), filepath.Join(outside, "bundles")
	s.oldRun("old", store.StateVerified)
	s.oldRun("stuck", store.StateUncertain)
	s.seigo(1, "anchor", "export", "--file", log, "--out", out) // nothing is anchored yet
	s.seigo(0, "anchor", "publish", "--file", log)

	s.seigo(2, "anchor", "export", "--file", log)
	s.seigo(2, "anchor", "prune", "--file", log)
	s.seigo(2, "anchor", "prune", "x.json")
	if said := s.refusal("anchor", "export", "--file", log, "--out", out, "--older-than", "1h"); !strings.Contains(said, "too short") {
		t.Error(said)
	}
	if said := s.refusal("anchor", "export", "--file", log, "--out", out, "--config", "none.yaml"); !strings.Contains(said, "--config") {
		t.Error(said)
	}
	if said := s.refusal("anchor", "export", "--file", log, "--out", ".seigo/bundles"); !strings.Contains(said, "inside the state directory") {
		t.Error(said)
	}
	if said := s.seigo(0, "anchor", "export", "--file", log, "--out", out); !strings.Contains(said, "exported 1 runs with 1 events") {
		t.Error(said)
	}
	files, _ := filepath.Glob(filepath.Join(out, "epochs-1-1-*.json"))
	if len(files) != 1 {
		t.Fatalf("%d bundles", len(files))
	}
	bundle := files[0]

	key := filepath.Join(".seigo", "signing.pub")
	if said := s.seigo(0, "verify", bundle, "--key", key); !strings.Contains(said, "not compared with an anchor log") {
		t.Error(said)
	}
	if said := s.seigo(0, "verify", bundle, "--key", key, "--anchor", log); !strings.Contains(said, "EPOCH BUNDLE VERIFIED AND ANCHORED") {
		t.Error(said)
	}
	s.seigo(2, "verify", bundle)
	s.seigo(2, "verify", bundle, "--key", key, "--require-terminal")
	s.seigo(1, "verify", bundle, "--key", otherKey(t))
	raw, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	forged := s.write("forged.json", strings.Replace(string(raw), `"state":"VERIFIED"`, `"state":"FAILED"`, 1), 0o600)
	s.seigo(1, "verify", forged, "--key", key)
	s.seigo(1, "anchor", "prune", forged, "--file", log)

	if said := s.seigo(0, "anchor", "prune", bundle, "--file", log, "--dry-run"); !strings.Contains(said, "would delete 1 runs") {
		t.Error(said)
	}
	if said := s.seigo(0, "anchor", "prune", bundle, "--file", log); !strings.Contains(said, "deleted 1 runs with 1 events; 0 were gone already") {
		t.Error(said)
	}
	if said := s.seigo(0, "anchor", "prune", bundle, "--file", log); !strings.Contains(said, "deleted 0 runs with 0 events; 1 were gone already") {
		t.Error(said)
	}
	// The server and the anchor go on.
	s.flags = []string{"--anchor-file", log}
	s.start()
	run, _ := s.pay("k-new", 1)
	if status, _, _ := s.http("GET", "/v1/runs/"+run, "o-token", "", ""); status != 200 {
		t.Errorf("a new run: %d", status)
	}
	if status, _, _ := s.http("GET", "/v1/runs/old", "o-token", "", ""); status != 410 {
		t.Errorf("the pruned run: %d", status)
	}
	if status, _, _ := s.http("GET", "/v1/runs/stuck", "o-token", "", ""); status != 200 {
		t.Errorf("the open run: %d", status)
	}
	s.stop()
	if said := s.seigo(0, "anchor", "check", log, "--key", key); !strings.Contains(said, "Epochs: 2") {
		t.Error(said)
	}
}
