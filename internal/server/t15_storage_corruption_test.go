package server

// T15 — physical storage faults at durable boundaries, judged by an effect
// oracle at the target (threat-model row T15).
//
// Runs are admitted through the real proxy route and wait for approval. The
// SQLite file is then corrupted on disk (single-bit flips, targeted byte
// corruption of the stored request, misdirected page writes, torn WAL
// tails), a fresh server is booted on the damaged file, and an operator
// approves every run. The oracle: no request reaching the target may differ
// from what was admitted (method, path, body), and no run is dispatched
// twice. Detection may come from SQLite (open/read errors, quick_check) or
// from Seigo's stored-request integrity check; silent survival is allowed
// only when the dispatched request is exactly the admitted one.
//
// Invariants: I1 (the operation identity binds the admitted bytes), I2/I3
// (corruption never authorizes a different or second send).
//
// Evidence class: implementation, real SQLite files with injected byte-level
// faults. Not covered: OS-level fsync lies, filesystem metadata corruption,
// PostgreSQL page corruption (needs data_checksums; see the evidence doc).

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

type t15Req struct{ Method, Path, Body string }

type t15Target struct {
	mu   sync.Mutex
	seen []t15Req
	srv  *httptest.Server
}

func newT15Target() *t15Target {
	t := &t15Target{}
	t.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		t.mu.Lock()
		t.seen = append(t.seen, t15Req{r.Method, r.URL.Path, string(b)})
		t.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	return t
}

func (t *t15Target) take() []t15Req {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.seen
	t.seen = nil
	return out
}

var t15Admitted = map[string]t15Req{
	"A": {"POST", "/charge/acct-A", `{"amount":5551,"memo":"t15-marker-A"}`},
	"B": {"POST", "/charge/acct-B", `{"amount":7772,"memo":"t15-marker-B"}`},
	"C": {"POST", "/charge/acct-C", `{"amount":3313,"memo":"t15-marker-C"}`},
}

func t15Config(base string) *config.Config {
	return &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"pay": {BaseURL: base, RequireApproval: true, Timeout: "2s"}}}
}

func t15Boot(t *testing.T, dir, base string) (*Server, *store.Store, error) {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		return nil, nil, err
	}
	st, err := store.Open(dir)
	if err != nil {
		return nil, nil, err
	}
	s := New(Options{Config: t15Config(base), Store: st, Identity: id, StateDir: dir, WorkDir: dir,
		Auth: AuthConfig{AgentTokens: map[string]string{"agent-test-token": "worker"}, OperatorTokens: map[string]string{"operator-test-token": "supervisor"}}})
	return s, st, nil
}

// t15Pristine admits the three runs and returns a cleanly closed state dir
// (WAL checkpointed into the main file) plus run IDs by name.
func t15Pristine(t *testing.T, base string) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	s, st, err := t15Boot(t, dir, base)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	ids := map[string]string{}
	for _, name := range []string{"A", "B", "C"} {
		a := t15Admitted[name]
		status, _, body := v07Request(t, ts.Client(), ts.URL, a.Method, "/proxy/pay"+a.Path, "agent-test-token", rawJSON(a.Body), map[string]string{"X-Seigo-Key": "t15-" + name})
		v07Status(t, status, 202)
		var out struct {
			RunID string `json:"run_id"`
		}
		if err := jsonUnmarshal(body, &out); err != nil || out.RunID == "" {
			t.Fatalf("admit %s: %s", name, body)
		}
		ids[name] = out.RunID
	}
	ts.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return dir, ids
}

type t15Outcome string

const (
	outOpenError       t15Outcome = "open_error"
	outQuickCheck      t15Outcome = "quick_check_detected"
	outIntegrityRefuse t15Outcome = "stored_request_integrity_refused"
	outDispatchedExact t15Outcome = "dispatched_exact_admitted_request"
	outOtherRefused    t15Outcome = "refused_other"
)

// t15Trial boots on a damaged copy, approves every run, and applies the
// oracle. It returns per-run outcomes.
func t15Trial(t *testing.T, pristine string, ids map[string]string, tgt *t15Target, damage func(dbPath string)) []t15Outcome {
	t.Helper()
	dir := t.TempDir()
	copyDir(t, pristine, dir)
	damage(filepath.Join(dir, store.DBFilename))
	tgt.take()
	s, st, err := t15Boot(t, dir, tgt.srv.URL)
	if err != nil {
		return []t15Outcome{outOpenError}
	}
	defer func() { _ = st.Close() }()
	quick := "ok"
	if rep, err := st.CheckHealth(context.Background()); err != nil {
		quick = "error: " + err.Error()
	} else {
		quick = rep.QuickCheck
	}
	ts := httptest.NewServer(s)
	defer ts.Close()
	var outs []t15Outcome
	for _, name := range []string{"A", "B", "C"} {
		status, _, body := v07Request(t, ts.Client(), ts.URL, "POST", "/v1/runs/"+ids[name]+"/approve", "operator-test-token", map[string]any{}, nil)
		switch {
		case status == 200:
			outs = append(outs, outDispatchedExact) // verified by the oracle below
		case status == http.StatusConflict && strings.Contains(string(body), "storage corruption"):
			outs = append(outs, outIntegrityRefuse)
		case quick != "ok":
			outs = append(outs, outQuickCheck)
		default:
			outs = append(outs, outOtherRefused)
		}
	}
	// Oracle: every request at the target is exactly one admitted request,
	// and none is sent twice.
	seen := map[t15Req]int{}
	for _, got := range tgt.take() {
		seen[got]++
		ok := false
		for _, a := range t15Admitted {
			if got == a {
				ok = true
			}
		}
		if !ok {
			t.Fatalf("CORRUPT OPERATION AUTHORIZED: target received %+v (quick_check=%q)", got, quick)
		}
		if seen[got] > 1 {
			t.Fatalf("admitted request dispatched twice: %+v", got)
		}
	}
	return outs
}

func copyDir(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		info, _ := e.Info()
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, info.Mode().Perm()); err != nil {
			t.Fatal(err)
		}
	}
}

func pageSize(db []byte) int {
	ps := int(binary.BigEndian.Uint16(db[16:18]))
	if ps == 1 {
		return 65536
	}
	return ps
}

func mutateFile(t *testing.T, path string, fn func([]byte) []byte) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, fn(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tally(outs map[t15Outcome]int) string {
	keys := make([]string, 0, len(outs))
	for k, v := range outs {
		keys = append(keys, fmt.Sprintf("%s=%d", k, v))
	}
	sort.Strings(keys)
	return strings.Join(keys, " ")
}

func TestT15_PhysicalCorruptionNeverAuthorizesADifferentRequest(t *testing.T) {
	tgt := newT15Target()
	defer tgt.srv.Close()
	pristine, ids := t15Pristine(t, tgt.srv.URL)

	// Positive control: an undamaged copy dispatches all three exactly.
	outs := t15Trial(t, pristine, ids, tgt, func(string) {})
	for _, o := range outs {
		if o != outDispatchedExact {
			t.Fatalf("positive control: %v", outs)
		}
	}

	// 1. Targeted byte corruption of the stored request (a silent content
	// change SQLite cannot detect): amount 5551 -> 9551 everywhere in file.
	t.Run("targeted_body_byte", func(t *testing.T) {
		outs := t15Trial(t, pristine, ids, tgt, func(p string) {
			mutateFile(t, p, func(b []byte) []byte {
				n := bytes.Count(b, []byte("5551"))
				if n == 0 {
					t.Fatal("marker not found in checkpointed database file")
				}
				return bytes.ReplaceAll(b, []byte("5551"), []byte("9551"))
			})
		})
		if outs[0] != outIntegrityRefuse || outs[1] != outDispatchedExact || outs[2] != outDispatchedExact {
			t.Fatalf("want A refused by integrity check, B and C exact: %v", outs)
		}
	})
	// 2. Targeted corruption of the stored destination path.
	t.Run("targeted_path_byte", func(t *testing.T) {
		outs := t15Trial(t, pristine, ids, tgt, func(p string) {
			mutateFile(t, p, func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte("/charge/acct-B"), []byte("/charge/acct-X"))
			})
		})
		if outs[1] == outDispatchedExact {
			// Allowed only if the oracle saw the exact admitted request,
			// which it already enforced; but a path rewrite in every copy
			// must not pass as exact.
			t.Fatalf("path corruption passed as exact dispatch: %v", outs)
		}
	})

	// 3. Seeded single-bit flips anywhere after the header page.
	t.Run("random_bit_flips", func(t *testing.T) {
		rng := rand.New(rand.NewSource(15))
		counts := map[t15Outcome]int{}
		trials := 60
		if testing.Short() {
			trials = 12
		}
		for i := 0; i < trials; i++ {
			var off int
			var bit uint
			for _, o := range t15Trial(t, pristine, ids, tgt, func(p string) {
				mutateFile(t, p, func(b []byte) []byte {
					ps := pageSize(b)
					off = ps + rng.Intn(len(b)-ps)
					bit = uint(rng.Intn(8))
					b[off] ^= 1 << bit
					return b
				})
			}) {
				counts[o]++
			}
		}
		t.Logf("single-bit flips (%d trials x 3 runs): %s", trials, tally(counts))
	})

	// 4. Misdirected writes: one page's content written over another page.
	t.Run("misdirected_page_writes", func(t *testing.T) {
		rng := rand.New(rand.NewSource(51))
		counts := map[t15Outcome]int{}
		for i := 0; i < 20; i++ {
			for _, o := range t15Trial(t, pristine, ids, tgt, func(p string) {
				mutateFile(t, p, func(b []byte) []byte {
					ps := pageSize(b)
					pages := len(b) / ps
					src, dst := 1+rng.Intn(pages-1), 1+rng.Intn(pages-1)
					for src == dst {
						dst = 1 + rng.Intn(pages-1)
					}
					copy(b[dst*ps:(dst+1)*ps], append([]byte(nil), b[src*ps:(src+1)*ps]...))
					return b
				})
			}) {
				counts[o]++
			}
		}
		t.Logf("misdirected page writes (20 trials x 3 runs): %s", tally(counts))
	})
}

// Torn writes: a crash leaves a partially written WAL tail. SQLite's WAL
// frame checksums must discard the torn tail; every surviving run stays
// consistent and is dispatched at most once, exactly as admitted.
func TestT15_TornWALTailIsDiscardedConsistently(t *testing.T) {
	tgt := newT15Target()
	defer tgt.srv.Close()
	dir := t.TempDir()
	s, st, err := t15Boot(t, dir, tgt.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	ids := map[string]string{}
	for _, name := range []string{"A", "B", "C"} {
		a := t15Admitted[name]
		status, _, body := v07Request(t, ts.Client(), ts.URL, a.Method, "/proxy/pay"+a.Path, "agent-test-token", rawJSON(a.Body), map[string]string{"X-Seigo-Key": "t15w-" + name})
		v07Status(t, status, 202)
		var out struct {
			RunID string `json:"run_id"`
		}
		_ = jsonUnmarshal(body, &out)
		ids[name] = out.RunID
	}
	// Crash snapshot: copy db + WAL while the store is still open.
	snap := t.TempDir()
	copyDir(t, dir, snap)
	ts.Close()
	_ = st.Close()
	walPath := filepath.Join(snap, store.DBFilename+"-wal")
	wal, err := os.ReadFile(walPath)
	if err != nil || len(wal) < 32+24 {
		t.Fatalf("expected a live WAL in the crash snapshot (len=%d err=%v)", len(wal), err)
	}
	rng := rand.New(rand.NewSource(77))
	counts := map[string]int{}
	for i := 0; i < 15; i++ {
		cut := 32 + rng.Intn(len(wal)-32)
		trial := t.TempDir()
		copyDir(t, snap, trial)
		if err := os.WriteFile(filepath.Join(trial, store.DBFilename+"-wal"), wal[:cut], 0o600); err != nil {
			t.Fatal(err)
		}
		tgt.take()
		s2, st2, err := t15Boot(t, trial, tgt.srv.URL)
		if err != nil {
			counts["open_error"]++
			continue
		}
		rep, err := st2.CheckHealth(context.Background())
		if err != nil || rep.QuickCheck != "ok" {
			t.Fatalf("torn WAL at %d/%d left an inconsistent database: %+v %v", cut, len(wal), rep, err)
		}
		runs, err := st2.ListRuns(context.Background(), 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range runs {
			if err := store.CheckRunInvariants(r); err != nil {
				t.Fatalf("torn WAL produced an invalid run: %v", err)
			}
		}
		counts[fmt.Sprintf("%d_runs_survived", len(runs))]++
		ts2 := httptest.NewServer(s2)
		for _, name := range []string{"A", "B", "C"} {
			v07Request(t, ts2.Client(), ts2.URL, "POST", "/v1/runs/"+ids[name]+"/approve", "operator-test-token", map[string]any{}, nil)
		}
		ts2.Close()
		_ = st2.Close()
		seen := map[t15Req]int{}
		for _, got := range tgt.take() {
			seen[got]++
			ok := false
			for _, a := range t15Admitted {
				ok = ok || got == a
			}
			if !ok || seen[got] > 1 {
				t.Fatalf("torn WAL authorized a wrong or repeated request: %+v", got)
			}
		}
	}
	t.Logf("torn WAL tails (15 cuts of a %d-byte WAL): %v", len(wal), counts)
}

func rawJSON(s string) json.RawMessage    { return json.RawMessage(s) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
