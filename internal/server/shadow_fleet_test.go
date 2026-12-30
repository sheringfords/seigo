package server

import (
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// These tests run the real server, store and Git with many agents at once.

const fleetPackages = 24

// newFleet is a world with a code-only app "mono", without write scopes in its
// configuration, and agents agent-0 to agent-5. command is its verify command.
func newFleet(t *testing.T, command ...string) *shadowWorld {
	t.Helper()
	root := t.TempDir()
	w := &shadowWorld{t: t, repo: filepath.Join(root, "repo")}
	for i := range fleetPackages {
		dir := filepath.Join(w.repo, fmt.Sprintf("pkg%02d", i))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "a.go"), "package a\n\nfunc A() int { return 0 }\n")
	}
	run(t, w.repo, "git", "init", "-q", "-b", "main")
	run(t, w.repo, "git", "add", ".")
	run(t, w.repo, "git", "commit", "-qm", "start")
	w.cfg = &config.Config{Version: 1, Shadow: &config.ShadowConfig{Apps: map[string]config.ShadowApp{
		"mono": {Stewards: []string{"steward"}, Repository: w.repo, TargetRef: "refs/heads/main", VerifyCommand: command}}}}
	if err := w.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "state")
	st, err := store.Open(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	auth := AuthConfig{AgentTokens: map[string]string{"tok-foreign-agent": "foreign-agent"}, OperatorTokens: map[string]string{"tok-operator": "operator", "tok-steward": "steward"},
		PrincipalTenants: map[string]string{"operator": "default", "steward": "default", "foreign-agent": "acme"}}
	for i := range 6 {
		name := fmt.Sprintf("agent-%d", i)
		auth.AgentTokens["tok-"+name], auth.PrincipalTenants[name] = name, "default"
	}
	w.opts = Options{AllowLocalShadowVerify: true, Warnings: io.Discard, Config: w.cfg, Store: st, Identity: id, StateDir: stateDir, WorkDir: root, Now: w.now, Auth: auth}
	w.srv = New(w.opts)
	return w
}

// call is do for concurrent use.
func (w *shadowWorld) call(who, method, path, body string) shadowReply {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer tok-"+who)
	if session, ok := strings.CutSuffix(path, "/promote"); ok {
		r.Header.Set("X-Seigo-Seen-Witness", w.witness("Bearer tok-"+who, session))
	}
	rec := httptest.NewRecorder()
	testintent.Add(r)
	w.srv.ServeHTTP(rec, r)
	return parseShadowReply(rec.Code, rec.Body.Bytes())
}

// together runs fn(0) to fn(n-1) at the same time and reports their errors.
func together(t *testing.T, n int, fn func(int) error) {
	t.Helper()
	var wg sync.WaitGroup
	start, errs := make(chan struct{}), make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn(i)
		}()
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("%d: %v", i, err)
		}
	}
	if t.Failed() {
		t.FailNow()
	}
}

func expect(r shadowReply, code int, state string) error {
	if r.code != code || state != "" && (r.Sess == nil || r.Sess.State != state) {
		return fmt.Errorf("got %d %s, want %d %s", r.code, r.raw, code, state)
	}
	return nil
}

// Every verification waits until all of them run. If anything made one session
// wait for another, the test would end in timeouts, however fast the machine.
func TestShadowFleetVerifiesInParallel(t *testing.T) {
	barrier := t.TempDir()
	w := newFleet(t, "sh", "-c", fmt.Sprintf(`: > "%s/$$"; i=0
while [ $(ls "%s" | wc -l) -lt %d ]; do i=$((i+1)); [ $i -gt 1200 ] && exit 9; sleep 0.1; done`, barrier, barrier, fleetPackages))
	ids := make([]string, fleetPackages)
	together(t, fleetPackages, func(i int) error {
		r := w.call(fmt.Sprintf("agent-%d", i%6), "POST", "/v1/shadow/sessions", `{"app":"mono"}`)
		if err := expect(r, 201, shadow.StateOpen); err != nil {
			return err
		}
		ids[i] = r.Sess.ID
		file := filepath.Join(r.Acc.Repository, fmt.Sprintf("pkg%02d", i), "a.go")
		if err := os.WriteFile(file, []byte(fmt.Sprintf("package a\n\nfunc A() int { return %d }\n", i+1)), 0o600); err != nil {
			return err
		}
		if out, err := gitIn(r.Acc.Repository, "commit", "-qam", "work"); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return expect(w.call("operator", "POST", "/v1/shadow/sessions/"+ids[i]+"/verify", ""), 200, shadow.StateVerified)
	})

	// A third of them promote at once. Whoever loses a race changes nothing and tries
	// again; in the end every change is there, each in a commit of its own.
	const promoted = fleetPackages / 3
	var mu sync.Mutex
	landed, refused := 0, 0
	together(t, promoted, func(i int) error {
		path := "/v1/shadow/sessions/" + ids[i]
		for range 400 {
			switch r := w.call("steward", "POST", path+"/promote", ""); r.Err {
			case "":
				mu.Lock()
				landed++
				mu.Unlock()
				return expect(r, 200, shadow.StatePromoted)
			case "scope_conflict": // it is still verified
				if s := w.call("operator", "GET", path, ""); s.Sess == nil || s.Sess.State != shadow.StateVerified {
					return fmt.Errorf("a promotion that had to wait lost its witness: %s", s.raw)
				}
			case "base_moved":
				if err := expect(w.call("operator", "POST", path+"/verify", ""), 200, shadow.StateVerified); err != nil && !strings.Contains(err.Error(), "moved during verification") {
					return err
				}
			case "wrong_state": // main moved during the verification above
				if v := w.call("operator", "POST", path+"/verify", ""); v.code != 200 && v.code != 422 {
					return fmt.Errorf("%d %s", v.code, v.raw)
				}
			default:
				return fmt.Errorf("%d %s", r.code, r.raw)
			}
			mu.Lock()
			refused++
			mu.Unlock()
		}
		return fmt.Errorf("never promoted")
	})
	if landed != promoted || refused == 0 {
		t.Errorf("%d landed, %d were refused in between", landed, refused)
	}
	if n := run(t, w.repo, "git", "rev-list", "--first-parent", "--count", "main"); n != fmt.Sprint(promoted+1) {
		t.Errorf("main has %s commits", n)
	}
	for i := range promoted {
		if got := run(t, w.repo, "git", "show", fmt.Sprintf("main:pkg%02d/a.go", i)); !strings.Contains(got, fmt.Sprintf("return %d ", i+1)) {
			t.Errorf("package %d: %s", i, got)
		}
	}
}

// Two agents change the same line. Both may verify; only one can land.
func TestShadowConflictingWorkLandsOnce(t *testing.T) {
	w := newFleet(t, "true")
	ids := make([]string, 2)
	together(t, 2, func(i int) error {
		r := w.call(fmt.Sprintf("agent-%d", i), "POST", "/v1/shadow/sessions", `{"app":"mono"}`)
		if err := expect(r, 201, shadow.StateOpen); err != nil {
			return err
		}
		ids[i] = r.Sess.ID
		if err := os.WriteFile(filepath.Join(r.Acc.Repository, "pkg00", "a.go"), []byte(fmt.Sprintf("package a\n\nfunc A() int { return %d }\n", i+1)), 0o600); err != nil {
			return err
		}
		if out, err := gitIn(r.Acc.Repository, "commit", "-qam", "work"); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		return expect(w.call("operator", "POST", "/v1/shadow/sessions/"+ids[i]+"/verify", ""), 200, shadow.StateVerified)
	})
	won := make([]bool, 2)
	together(t, 2, func(i int) error {
		r := w.call("steward", "POST", "/v1/shadow/sessions/"+ids[i]+"/promote", "")
		if won[i] = r.code == 200; !won[i] && r.Err != "scope_conflict" && r.Err != "base_moved" {
			return fmt.Errorf("%d %s", r.code, r.raw)
		}
		return nil
	})
	if won[0] == won[1] {
		t.Fatalf("landed: %v", won)
	}
	loser := ids[0]
	if won[0] {
		loser = ids[1]
	}
	head := run(t, w.repo, "git", "rev-parse", "main")
	if r := w.call("steward", "POST", "/v1/shadow/sessions/"+loser+"/promote", ""); r.code != 409 {
		t.Errorf("the loser was promoted again: %d %s", r.code, r.raw)
	}
	if r := w.call("operator", "POST", "/v1/shadow/sessions/"+loser+"/verify", ""); r.code != 422 || !strings.Contains(string(r.raw), "does not merge cleanly") {
		t.Errorf("%d %s", r.code, r.raw)
	}
	if now := run(t, w.repo, "git", "rev-parse", "main"); now != head {
		t.Error("main moved")
	}
}

// Many requests at once cannot exceed a limit, and one agent's sessions leave
// places for the others.
func TestShadowSessionQuotas(t *testing.T) {
	w := newFleet(t, "true")
	w.cfg.Shadow.Limits = config.ShadowLimits{MaxLiveSessions: 6, MaxLiveSessionsPerPrincipal: 3, MaxLiveSessionsPerTenant: 5}
	app := w.cfg.Shadow.Apps["mono"]
	app.Tenant = "acme"
	w.cfg.Shadow.Apps["theirs"] = app
	w.srv = New(w.opts)
	var mu sync.Mutex
	var ids []string
	burst := func(who, app string, n, want int, why string) {
		t.Helper()
		got := 0
		together(t, n, func(int) error {
			r := w.call(who, "POST", "/v1/shadow/sessions", `{"app":"`+app+`"}`)
			mu.Lock()
			defer mu.Unlock()
			if r.code == 201 {
				ids = append(ids, r.Sess.ID)
				got++
			} else if r.code != 429 || r.Err != "session_quota" || !strings.Contains(r.Det, why) {
				return fmt.Errorf("%d %s", r.code, r.raw)
			}
			return nil
		})
		if got != want {
			t.Fatalf("%s got %d sessions, want %d", who, got, want)
		}
	}
	burst("agent-0", "mono", 12, 3, "agent-0 already has 3")
	burst("agent-1", "mono", 12, 2, "the tenant already has 5")
	burst("foreign-agent", "theirs", 4, 1, "the server has no place")
	if err := expect(w.call("agent-0", "DELETE", "/v1/shadow/sessions/"+ids[0], ""), 200, shadow.StateDiscarded); err != nil {
		t.Fatal(err)
	}
	burst("agent-0", "mono", 4, 1, "agent-0 already has 3")
}
