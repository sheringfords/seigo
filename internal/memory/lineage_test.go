package memory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func lineageBackends(t *testing.T, fn func(*testing.T, *Store, store.Backend, *proof.Identity, string)) {
	for _, kind := range []string{"sqlite", "postgres", "fallback"} {
		t.Run(kind, func(t *testing.T) {
			if kind == "fallback" {
				fn(t, New(nil, nil, Options{}), nil, nil, "fallback")
				return
			}
			dir := t.TempDir()
			id, _, err := proof.LoadOrCreateIdentity(dir)
			if err != nil {
				t.Fatal(err)
			}
			var be store.Backend
			if kind == "postgres" {
				dsn := os.Getenv("SEIGO_TEST_PG_DSN")
				if dsn == "" {
					t.Skip("SEIGO_TEST_PG_DSN not set")
				}
				be, err = store.OpenPostgres(t.Context(), dsn)
			} else {
				be, err = store.Open(dir)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer be.Close()
			p := fmt.Sprintf("lineage-%d", time.Now().UnixNano())
			fn(t, New(be, id, Options{}), be, id, p)
		})
	}
}
func TestCrossSessionLineageRollback(t *testing.T) {
	lineageBackends(t, func(t *testing.T, m *Store, be store.Backend, id *proof.Identity, p string) {
		ctx := t.Context()
		origin := "origin-" + p
		write := func(name, session string, parents ...string) Entry {
			e := Entry{ID: p + name, Content: "observation", Principal: p, SessionID: p + session, BranchID: "main", Epoch: 1, Provenance: UntrustedWeb, EntryKind: Fact, Origin: origin, DerivedFrom: parents}
			out, err := m.Write(ctx, e)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		a := write("a", "A")
		b := write("b", "B", a.ID)
		c := write("c", "C", b.ID)
		query := QueryOptions{Principal: p, AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 32, ExcludeQuarantined: true, SessionID: p + "reader"}
		if got, err := m.Query(ctx, query); err != nil || len(got) != 3 {
			t.Fatal("before rollback", got, err)
		}
		if err := m.RollbackEpoch(ctx, "", p+"A", "main", 1); err != nil {
			t.Fatal(err)
		}
		if got, err := m.Query(ctx, query); err != nil || len(got) != 0 {
			t.Fatal("cross-session summary survived rollback", got, err)
		}
		rq := RetrievalQuery{Principal: p, Reader: p, SessionID: p + "C", Epoch: 1, MaxResults: 32}
		if got, _, err := m.Retrieve(ctx, rq, nil); err != nil || len(got) != 0 {
			t.Fatal("retrieve survived rollback", got, err)
		}
		if be != nil {
			stored, err := be.(store.RelationalStore).QueryMemoryEntries(ctx, p, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range stored {
				if !row.Quarantined {
					t.Fatal("descendant quarantine was not materialized", row.ID)
				}
			}
			rows, err := be.(store.RelationalStore).QueryMemoryEntries(ctx, p, false)
			if err != nil || len(rows) != 0 {
				t.Fatal("relational read survived rollback", rows, err)
			}
		}
		bad := c
		bad.ID += "later"
		if _, err := m.Write(ctx, bad); !errors.Is(err, ErrInvalidEntry) && !errors.Is(err, ErrRolledBack) {
			t.Fatal("new poisoned summary accepted", err)
		}
	})
}
func TestOriginRevocationAndInfluencedRuns(t *testing.T) {
	lineageBackends(t, func(t *testing.T, m *Store, be store.Backend, id *proof.Identity, p string) {
		if be == nil {
			t.Skip("source revocation requires indexed backend")
		}
		ctx := context.Background()
		origin := "source-" + p
		a := Entry{ID: p + "a", Content: "source", Principal: p, SessionID: p + "A", BranchID: "main", Epoch: 1, Provenance: UntrustedWeb, EntryKind: Fact, Origin: origin}
		if _, err := m.Write(ctx, a); err != nil {
			t.Fatal(err)
		}
		b := a
		b.ID = p + "b"
		b.SessionID = p + "B"
		b.Origin = "summary-" + p
		b.DerivedFrom = []string{a.ID}
		if _, err := m.Write(ctx, b); err != nil {
			t.Fatal(err)
		}
		rq := RetrievalQuery{Principal: p, Reader: p, SessionID: b.SessionID, Epoch: 1, MaxResults: 32}
		if got, _, err := m.Retrieve(ctx, rq, nil); err != nil || len(got) != 1 {
			t.Fatal(got, err)
		}
		now := time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano)
		for _, spec := range []struct{ name, session string }{{"affected", b.SessionID}, {"unrelated", p + "other"}} {
			if err := be.CreateRun(ctx, store.RunRecord{ID: p + spec.name, ActionName: "send", IdempotencyKey: p + spec.name, PrincipalID: p, State: store.StateReported, CreatedAt: now, UpdatedAt: now, Inputs: map[string]string{"_guard_session_id": spec.session, "_seigo_submitter": p}}); err != nil {
				t.Fatal(err)
			}
		}
		ev, err := m.RevokeOrigin(ctx, "", origin, "steward", id)
		if err != nil || ev.Signature == "" {
			t.Fatal(ev, err)
		}
		again, err := m.RevokeOrigin(ctx, "", origin, "steward", id)
		if err != nil || again.EventHash != ev.EventHash {
			t.Fatal("revocation not idempotent", err)
		}
		if got, _, err := m.Retrieve(ctx, rq, nil); err != nil || len(got) != 0 {
			t.Fatal("revoked summary readable", got, err)
		}
		reads, err := m.Influence(ctx, "", origin)
		if err != nil || len(reads) != 1 || reads[0].MemoryID != b.ID || !slices.Equal(reads[0].RunIDs, []string{p + "affected"}) {
			t.Fatal("wrong influence audit", reads, err)
		}
		if other, err := m.Influence(ctx, "other-tenant", origin); err != nil || len(other) != 0 {
			t.Fatal("foreign audit exposed", other, err)
		}
		a.ID = p + "future"
		if _, err := m.Write(ctx, a); !errors.Is(err, ErrRolledBack) {
			t.Fatal("revoked source accepted future write", err)
		}
	})
}
func TestHTTPOriginCapFlooding(t *testing.T) {
	be, id := openBackend(t)
	m := New(be, id, Options{PerPrincipalCap: 200, PerPartitionCap: 200})
	access := Access{Principal: "writer", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), Current: func(string) (uint64, string, error) { return 1, "main", nil }}
	h := m.Handler(func(*http.Request) (Access, bool) { return access, true })
	for i := range 100 {
		e := Entry{ID: fmt.Sprintf("flood-%d", i), Content: "flood", Origin: fmt.Sprintf("fake-%d", i), Origins: []string{fmt.Sprintf("fake-%d", i)}, SessionID: "session", Epoch: 1, BranchID: "main", Provenance: UntrustedWeb, EntryKind: Fact}
		raw, _ := json.Marshal(e)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/memory", bytes.NewReader(raw)))
		if w.Code != http.StatusCreated {
			t.Fatal(w.Code, w.Body.String())
		}
		var out Entry
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if out.Origin != AuthenticatedOrigin("", "writer") {
			t.Fatal("caller controls origin", out.Origin)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/memory/retrieve?session_id=session&epoch=1&max_results=100&per_origin_cap=2", nil))
	var out struct {
		Entries []Entry `json:"entries"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || len(out.Entries) != 2 {
		t.Fatal("origin cap bypassed", w.Code, len(out.Entries))
	}
}

func TestRevocationRacesDerivedWrite(t *testing.T) {
	lineageBackends(t, func(t *testing.T, m *Store, be store.Backend, id *proof.Identity, p string) {
		if be == nil {
			t.Skip("indexed atomic transactions")
		}
		for i := range 12 {
			origin := fmt.Sprintf("racing-%s-%d", p, i)
			root := Entry{ID: origin, Origin: origin, Content: "source", Principal: p, SessionID: "A", BranchID: "main", Epoch: 1, EntryKind: Fact, Provenance: UntrustedWeb}
			if _, err := m.Write(t.Context(), root); err != nil {
				t.Fatal(err)
			}
			derived := root
			derived.ID += "-summary"
			derived.SessionID = "B"
			derived.DerivedFrom = []string{root.ID}
			start := make(chan struct{})
			done := make(chan error, 2)
			go func() {
				<-start
				_, err := m.Write(t.Context(), derived)
				if errors.Is(err, ErrInvalidEntry) || errors.Is(err, ErrRolledBack) {
					err = nil
				}
				done <- err
			}()
			go func() { <-start; _, err := m.RevokeOrigin(t.Context(), "", origin, "steward", id); done <- err }()
			close(start)
			for range 2 {
				if err := <-done; err != nil {
					t.Fatal(err)
				}
			}
			rows, err := be.(store.RelationalStore).QueryMemoryEntries(t.Context(), p, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				if (row.ID == root.ID || row.ID == derived.ID) && !row.Quarantined {
					t.Fatal("write escaped concurrent revocation", row.ID)
				}
			}
		}
	})
}
