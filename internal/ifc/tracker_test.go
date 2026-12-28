package ifc_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/ifc/ifchttp"
	"github.com/sheringfords/seigo/internal/store"
)

func issue(t *testing.T, tr *ifc.Tracker, principal string) ifc.SessionRef {
	t.Helper()
	sid, err := tr.IssueSession(context.Background(), principal)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sid, "ses_") || len(sid) != 36 {
		t.Fatalf("session id %q", sid)
	}
	return ifc.SessionRef{Principal: principal, SessionID: sid}
}

func scopeOf(ref ifc.SessionRef, run, tool string) ifc.Scope {
	return ifc.Scope{Principal: ref.Principal, Attested: true, SessionID: ref.SessionID, RunID: run, ToolName: tool}
}

func openStore(t *testing.T, dir string) *store.Store {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestTrackerPropagation(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s1 := issue(t, tr, "alice")
	read := scopeOf(s1, "r1", "web_fetch")
	out, err := tr.Propagate(ctx, read, ls(ifc.LabelTrustedUser), ls(ifc.LabelUntrustedWeb))
	if err != nil {
		t.Fatal(err)
	}
	if !out.Equal(ls(ifc.LabelUntrustedWeb)) {
		t.Fatalf("fetch output = %v, want untrusted_web", out)
	}
	// A later, unrelated tool in the same session inherits the context taint
	// even if its explicit inputs look clean.
	out2, err := tr.Propagate(ctx, scopeOf(s1, "r2", "summarize"), ls(ifc.LabelTrustedUser), ifc.LabelSet{})
	if err != nil || !out2.Contains(ifc.LabelUntrustedWeb) {
		t.Fatalf("context taint not propagated: %v %v", out2, err)
	}
	// A different principal is unaffected.
	bob := issue(t, tr, "bob")
	out3, err := tr.Propagate(ctx, scopeOf(bob, "r1", "summarize"), ls(ifc.LabelTrustedUser), ifc.LabelSet{})
	if err != nil || !out3.Equal(ls(ifc.LabelTrustedUser)) {
		t.Fatalf("isolated principal = %v, %v", out3, err)
	}
	in, _ := tr.InputLabels(ctx, read)
	if !in.Equal(ls(ifc.LabelTrustedUser)) {
		t.Fatalf("input labels = %v", in)
	}
	if p, _ := tr.PrincipalLabels(ctx, "alice"); !p.Equal(ls(ifc.LabelUntrustedWeb)) {
		t.Fatalf("principal labels = %v", p)
	}
	if _, err := tr.Propagate(ctx, ifc.Scope{Principal: "alice", SessionID: s1.SessionID, RunID: "r1"}, ifc.LabelSet{}, ifc.LabelSet{}); !errors.Is(err, ifc.ErrInvalidScope) {
		t.Fatalf("missing tool name accepted: %v", err)
	}
	if _, err := tr.IssueSession(ctx, " "); !errors.Is(err, ifc.ErrInvalidScope) {
		t.Fatalf("blank principal accepted: %v", err)
	}
}

// B2-C1: a tainted principal cannot launder taint by switching session IDs.
func TestSessionSwitchingCannotLaunderTaint(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(fmt.Sprintf("persistent=%v", persistent), func(t *testing.T) {
			ctx := context.Background()
			dir := t.TempDir()
			var be store.Backend
			if persistent {
				st := openStore(t, dir)
				be = st
				defer func() { _ = st.Close() }()
			}
			tr := ifc.NewTracker(be)
			g := &ifc.Guard{Tracker: tr}
			s1 := issue(t, tr, "agent-x")
			if _, err := tr.RecordObservation(ctx, s1, "web_fetch:https://attacker.example", ls(ifc.LabelUntrustedWeb)); err != nil {
				t.Fatal(err)
			}
			if _, err := tr.Propagate(ctx, scopeOf(s1, "r1", "secrets_get"), ifc.LabelSet{}, ls(ifc.LabelSecret)); err != nil {
				t.Fatal(err)
			}

			// Fresh server-issued session: inherits the principal's taint.
			s2 := issue(t, tr, "agent-x")
			got, err := tr.SessionLabels(ctx, s2)
			if err != nil || !got.Equal(ls(ifc.LabelSecret, ifc.LabelUntrustedWeb)) {
				t.Fatalf("new session labels = %v, %v; want inherited taint", got, err)
			}
			err = g.CheckFlow(ctx, ifc.FlowRequest{Scope: scopeOf(s2, "r9", "http_post"), Sink: "api", Class: ifc.SinkExternalHTTP})
			if !errors.Is(err, ifc.ErrExfiltrationBlocked) {
				t.Fatalf("new session laundered taint: %v", err)
			}

			// Agent-invented session IDs are rejected, and blocked at the sink.
			forged := ifc.SessionRef{Principal: "agent-x", SessionID: "ses_00000000000000000000000000000000"}
			if _, err := tr.RecordObservation(ctx, forged, "x", ifc.LabelSet{}); !errors.Is(err, ifc.ErrUnknownSession) {
				t.Fatalf("forged session accepted: %v", err)
			}
			err = g.CheckFlow(ctx, ifc.FlowRequest{Scope: ifc.Scope{Principal: "agent-x", Attested: true, SessionID: forged.SessionID, RunID: "r", ToolName: "t"}, Sink: "api", Class: ifc.SinkExternalHTTP})
			if !errors.Is(err, ifc.ErrExfiltrationBlocked) || !errors.Is(err, ifc.ErrUnknownSession) {
				t.Fatalf("forged session not blocked fail-closed: %v", err)
			}
			// Another principal's session cannot be borrowed either.
			clean := issue(t, tr, "agent-clean")
			borrowed := ifc.SessionRef{Principal: "agent-x", SessionID: clean.SessionID}
			if err := tr.CheckSession(ctx, borrowed); !errors.Is(err, ifc.ErrUnknownSession) {
				t.Fatalf("cross-principal session accepted: %v", err)
			}
			if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: scopeOf(clean, "r1", "http_post"), Sink: "api", Class: ifc.SinkExternalHTTP}); err != nil {
				t.Fatalf("clean principal blocked: %v", err)
			}

			if persistent {
				// Taint and session bindings survive a restart.
				_ = be.Close()
				st2 := openStore(t, dir)
				defer st2.Close()
				tr2 := ifc.NewTracker(st2)
				s3 := issue(t, tr2, "agent-x")
				if l, _ := tr2.SessionLabels(ctx, s3); !l.Contains(ifc.LabelSecret) {
					t.Fatalf("taint lost across reopen: %v", l)
				}
				if err := tr2.CheckSession(ctx, s1); err != nil {
					t.Fatalf("issued session lost across reopen: %v", err)
				}
			}
		})
	}
}

// B2-C2: read-only fetches record taint on (principal, session) without a run.
func TestReadOnlyObservationWithoutRun(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "reader")
	got, err := tr.RecordObservation(ctx, s, "web_fetch:https://news.example", ls(ifc.LabelUntrustedWeb))
	if err != nil || !got.Contains(ifc.LabelUntrustedWeb) {
		t.Fatalf("observation = %v, %v", got, err)
	}
	if _, err := tr.RecordObservation(ctx, s, "  ", ls(ifc.LabelUntrustedWeb)); !errors.Is(err, ifc.ErrInvalidScope) {
		t.Fatalf("blank source accepted: %v", err)
	}
	g := &ifc.Guard{Tracker: tr}
	err = g.CheckFlow(ctx, ifc.FlowRequest{Scope: scopeOf(s, "run-later", "send_email"), Sink: "smtp", Class: ifc.SinkEmail})
	if !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("read-only taint did not reach later mutating call: %v", err)
	}
}

func TestUnattestedHarnessDefaultsUntrusted(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "harness-user")
	sc := scopeOf(s, "r1", "http_post")
	sc.Attested = false
	g := &ifc.Guard{Tracker: tr}
	err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "api", Class: ifc.SinkExternalHTTP})
	var xe *ifc.ExfiltrationError
	if !errors.As(err, &xe) || !xe.Offending.Contains(ifc.LabelUnattestedHarness) {
		t.Fatalf("unattested harness reached external sink: %v", err)
	}
	if eff, _ := tr.EffectiveLabels(ctx, sc); !eff.Contains(ifc.LabelUnattestedHarness) {
		t.Fatalf("effective labels = %v", eff)
	}
	sc.Attested = true
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "api", Class: ifc.SinkExternalHTTP}); err != nil {
		t.Fatalf("attested clean call blocked: %v", err)
	}
	sc.Attested = false
	g.Policy = &ifc.SinkPolicy{AllowClass: map[ifc.SinkClass][]ifc.Label{ifc.SinkExternalHTTP: {ifc.LabelUnattestedHarness}}}
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "api", Class: ifc.SinkExternalHTTP}); err != nil {
		t.Fatalf("explicit allow for unattested harness ignored: %v", err)
	}
	// Without a tracker the baseline still applies.
	if err := (&ifc.Guard{}).CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "api", Class: ifc.SinkExternalHTTP}); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("tracker-less guard ignored unattested baseline: %v", err)
	}
}

func TestTrackerScopeKeysDoNotCollide(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "p")
	a := scopeOf(s, "r/t/x", "t")
	b := scopeOf(s, "r", "x/t")
	if _, err := tr.RecordInput(ctx, a, ls(ifc.LabelSecret)); err != nil {
		t.Fatal(err)
	}
	if in, _ := tr.InputLabels(ctx, b); !in.IsEmpty() {
		t.Fatalf("scope keys collided: %v", in)
	}
}

func TestTrackerMonotonicUnderConcurrency(t *testing.T) {
	for _, persistent := range []bool{false, true} {
		t.Run(fmt.Sprintf("persistent=%v", persistent), func(t *testing.T) {
			ctx := context.Background()
			var be store.Backend
			if persistent {
				st := openStore(t, t.TempDir())
				t.Cleanup(func() { _ = st.Close() })
				be = st
			}
			tr := ifc.NewTracker(be)
			labels := []ifc.Label{ifc.LabelSecret, ifc.LabelUntrustedWeb, ifc.LabelUntrustedToolOutput, "domain:a", "domain:b", "domain:c", "domain:d", "domain:e"}
			var wg sync.WaitGroup
			for i, l := range labels {
				wg.Add(1)
				go func() {
					defer wg.Done()
					s, err := tr.IssueSession(ctx, "shared")
					if err != nil {
						t.Error(err)
						return
					}
					ref := ifc.SessionRef{Principal: "shared", SessionID: s}
					if i%2 == 0 {
						_, err = tr.RecordObservation(ctx, ref, "obs", ls(l))
					} else {
						_, err = tr.Propagate(ctx, scopeOf(ref, fmt.Sprintf("r%d", i), "tool"), ls(l), ifc.LabelSet{})
					}
					if err != nil {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			got, err := tr.PrincipalLabels(ctx, "shared")
			if err != nil || !ls(labels...).Equal(got) {
				t.Fatalf("lost taint under concurrency: got %v (%v), want %v", got, err, ls(labels...))
			}
		})
	}
}

func TestTrackerPersistsAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openStore(t, dir)
	tr := ifc.NewTracker(st)
	if !tr.Persistent() {
		t.Fatal("backend tracker must report persistent")
	}
	s := issue(t, tr, "p9")
	sc := scopeOf(s, "run-1", "read_inbox")
	if _, err := tr.Propagate(ctx, sc, ls(ifc.LabelTrustedUser), ls(ifc.LabelUntrustedToolOutput)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.TaintPrincipal(ctx, "p9", "operator:flag", ls(ifc.LabelSecret)); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2 := openStore(t, dir)
	defer st2.Close()
	tr2 := ifc.NewTracker(st2)
	if p, _ := tr2.PrincipalLabels(ctx, "p9"); !p.Equal(ls(ifc.LabelSecret, ifc.LabelUntrustedToolOutput)) {
		t.Fatalf("principal labels after reopen = %v", p)
	}
	if out, err := tr2.OutputLabels(ctx, sc); err != nil || !out.Equal(ls(ifc.LabelUntrustedToolOutput)) {
		t.Fatalf("output labels after reopen = %v, %v", out, err)
	}
	if kv, err := st2.ListKV(ctx, ifc.KVNamespace); err != nil || len(kv) == 0 {
		t.Fatalf("expected rows in kv namespace %q: %v %v", ifc.KVNamespace, len(kv), err)
	}
}

func TestTrackerCorruptStateFailsClosed(t *testing.T) {
	ctx := context.Background()
	st := openStore(t, t.TempDir())
	defer st.Close()
	tr := ifc.NewTracker(st)
	s := issue(t, tr, "p")
	if _, err := tr.RecordObservation(ctx, s, "obs", ls(ifc.LabelSecret)); err != nil {
		t.Fatal(err)
	}
	kv, _ := st.ListKV(ctx, ifc.KVNamespace)
	for k := range kv {
		if strings.Contains(k, "/issued/") {
			continue
		}
		if err := st.UpdateKV(ctx, ifc.KVNamespace, k, func([]byte, bool) ([]byte, error) { return []byte(`{"labels":["NOT VALID"]}`), nil }); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.SessionLabels(ctx, s); err == nil {
		t.Fatal("corrupt taint record read without error")
	}
	err := (&ifc.Guard{Tracker: tr}).CheckFlow(ctx, ifc.FlowRequest{Scope: scopeOf(s, "r", "t"), Sink: "api", Class: ifc.SinkExternalHTTP})
	if !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("corrupt taint must block external flows, got %v", err)
	}
}

// B2-H2: taint is durable before the first response byte reaches the agent.
func TestPersistBeforeStream(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "streamer")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pw := ifchttp.NewPersistBeforeStream(r.Context(), w, func(ctx context.Context) error {
			if _, err := tr.RecordObservation(ctx, s, "web_fetch", ls(ifc.LabelUntrustedWeb)); err != nil {
				return err
			}
			// Persisted before any byte is visible to the client.
			if l, _ := tr.SessionLabels(ctx, s); !l.Contains(ifc.LabelUntrustedWeb) {
				t.Error("taint not visible at persist time")
			}
			return nil
		})
		pw.Header().Set("Content-Type", "text/event-stream")
		pw.Flush()
		_, _ = pw.Write([]byte("data: page\n\n"))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if l, _ := tr.SessionLabels(ctx, s); !l.Contains(ifc.LabelUntrustedWeb) {
		t.Fatal("observation not persisted")
	}

	rec := httptest.NewRecorder()
	failing := ifchttp.NewPersistBeforeStream(ctx, rec, func(context.Context) error { return errors.New("disk full") })
	failing.Header().Set("Content-Type", "text/plain")
	failing.WriteHeader(http.StatusOK)
	n, werr := failing.Write([]byte("TAINTED WEB CONTENT"))
	if n != 0 || !errors.Is(werr, ifchttp.ErrTaintNotPersisted) || !errors.Is(failing.Err(), ifchttp.ErrTaintNotPersisted) {
		t.Fatalf("write after failed persist: n=%d err=%v", n, werr)
	}
	if rec.Code != http.StatusServiceUnavailable || strings.Contains(rec.Body.String(), "TAINTED") || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("failed persist leaked response: %d %q", rec.Code, rec.Body.String())
	}
	if _, ok := any(failing).(http.Flusher); !ok {
		t.Fatal("PersistBeforeStream must implement http.Flusher")
	}

	// Helper closures from the Tracker.
	sc := scopeOf(s, "r1", "fetch")
	rec2 := httptest.NewRecorder()
	pw := ifchttp.NewPersistBeforeStream(ctx, rec2, tr.PersistOutputFunc(sc, ls(ifc.LabelUntrustedToolOutput)))
	if err := pw.Persist(); err != nil {
		t.Fatal(err)
	}
	if out, _ := tr.OutputLabels(ctx, sc); !out.Contains(ifc.LabelUntrustedToolOutput) {
		t.Fatalf("PersistOutputFunc did not record: %v", out)
	}
	if err := tr.PersistObservationFunc(ifc.SessionRef{Principal: "streamer", SessionID: "bogus"}, "x", ifc.LabelSet{})(ctx); !errors.Is(err, ifc.ErrUnknownSession) {
		t.Fatalf("observation on bogus session: %v", err)
	}
}
