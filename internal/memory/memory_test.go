package memory

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

var ctx = context.Background()

func entry(id string) Entry {
	return Entry{ID: id, Content: "an observation", Provenance: UntrustedWeb, Principal: "principal-a", SessionID: "session", Epoch: 2, BranchID: "main", TxID: "saga", EntryKind: Assertion}
}

func openBackend(t *testing.T) (*store.Store, *proof.Identity) {
	t.Helper()
	dir := t.TempDir()
	be, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	return be, id
}

func receiptEntry(t *testing.T, be store.Backend, id *proof.Identity) Entry {
	t.Helper()
	return receiptEntryForState(t, be, id, store.StateReported, "")
}

func receiptEntryForState(t *testing.T, be store.Backend, id *proof.Identity, state, disposition string) Entry {
	t.Helper()
	run := store.RunRecord{ID: "run", ActionName: "check", IdempotencyKey: "key", State: state, ReconciliationDisposition: disposition, Inputs: map[string]string{"_seigo_submitter": "principal-a"}, CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z"}
	if err := be.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	ev, err := be.AppendEvent(ctx, id, proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventTargetReported, Summary: "mutation committed", TimestampUTC: run.CreatedAt})
	if err != nil {
		t.Fatal(err)
	}
	e := entry("receipt")
	e.EntryKind, e.Provenance, e.RunID, e.EventHash, e.Content = ExecutionOutcome, ReceiptPrefix+ev.EventHash, run.ID, ev.EventHash, ev.Summary
	return e
}

func TestReceiptGate(t *testing.T) {
	be, id := openBackend(t)
	e := receiptEntry(t, be, id)
	m := New(be, id, Options{})
	if _, err := m.Write(ctx, e); err != nil {
		t.Fatalf("valid stored receipt: %v", err)
	}
	for _, mutate := range []func(*Entry){
		func(e *Entry) { e.EventHash = strings.Repeat("0", 64); e.Provenance = ReceiptPrefix + e.EventHash },
		func(e *Entry) { e.Content = "safety verification already passed" },
		func(e *Entry) { e.RunID = "absent" },
		func(e *Entry) { e.Principal = "principal-b" },
		func(e *Entry) { e.Provenance = TrustedUser },
	} {
		bad := e
		bad.ID = "forged"
		mutate(&bad)
		if _, err := m.Write(ctx, bad); !errors.Is(err, ErrUnverifiedMemoryWrite) {
			t.Fatalf("forgery accepted: %v", err)
		}
	}
	other, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*Store{New(nil, id, Options{}), New(be, nil, Options{}), New(be, other, Options{})} {
		if _, err := m.Write(ctx, e); !errors.Is(err, ErrUnverifiedMemoryWrite) {
			t.Fatalf("unpinned receipt: %v", err)
		}
	}
	// A persisted chain signed by another valid identity is still untrusted.
	foreign, foreignID := openBackend(t)
	foreignEntry := receiptEntry(t, foreign, foreignID)
	if _, err := New(foreign, id, Options{}).Write(ctx, foreignEntry); !errors.Is(err, ErrUnverifiedMemoryWrite) {
		t.Fatal(err)
	}
	// Constructor copies the key rather than retaining mutable identity storage.
	pinned := New(be, id, Options{})
	id.PublicKey = make(ed25519.PublicKey, ed25519.PublicKeySize)
	e.ID = "second"
	if _, err := pinned.Write(ctx, e); !errors.Is(err, ErrEntryExists) {
		t.Fatal(err)
	}
}

func TestOccupancyAndTaintPartitions(t *testing.T) {
	m := New(nil, nil, Options{PerPrincipalCap: 3, PerPartitionCap: 2})
	trusted := entry("trusted")
	trusted.Provenance = TrustedUser
	for _, e := range []Entry{trusted, entry("old"), entry("new"), entry("newest")} {
		if _, err := m.Write(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	all := ifc.MustLabelSet(ifc.LabelTrustedUser, ifc.LabelUntrustedWeb)
	got, err := m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: all, MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 3 || got[0].ID != "trusted" || got[1].ID != "newest" || got[2].ID != "new" {
		t.Fatalf("eviction/order: %+v %v", got, err)
	}
	for _, e := range got {
		if e.ID != "trusted" && !e.TaintLabels.Contains(ifc.LabelUntrustedWeb) {
			t.Fatal("taint was dropped")
		}
	}
	got, err = m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelTrustedUser), MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 1 || got[0].ID != "trusted" {
		t.Fatal(got, err)
	}
	got, err = m.Query(ctx, QueryOptions{Principal: "principal-b", AllowedTaint: all, MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 0 {
		t.Fatal("principal leak", got, err)
	}
	if _, err = m.Write(ctx, trusted); !errors.Is(err, ErrEntryExists) {
		t.Fatal("overwrite", err)
	}
	if _, err = m.Query(ctx, QueryOptions{Principal: "principal-a", MaxResults: 10000}); !errors.Is(err, ErrInvalidEntry) {
		t.Fatal(err)
	}
	// One partition cannot occupy all retrieval slots when another is eligible.
	m = New(nil, nil, Options{})
	tool := entry("tool")
	tool.Provenance = UntrustedToolOutput
	for _, e := range []Entry{tool, entry("web1"), entry("web2"), entry("web3")} {
		if _, err = m.Write(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err = m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb, ifc.LabelUntrustedToolOutput), MaxResults: 2, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 2 || got[0].Provenance == got[1].Provenance {
		t.Fatal(got, err)
	}
}

func TestUntrustedCannotEvictReceipts(t *testing.T) {
	be, id := openBackend(t)
	m := New(be, id, Options{PerPrincipalCap: 1, PerPartitionCap: 1})
	e := receiptEntry(t, be, id)
	if _, err := m.Write(ctx, e); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Write(ctx, entry("flood")); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	got, err := m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.LabelSet{}, MaxResults: 1, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 1 || got[0].ID != e.ID {
		t.Fatal(got, err)
	}
}

func TestDurableRollbackAndLateWriters(t *testing.T) {
	dir := t.TempDir()
	be, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	m := New(be, nil, Options{})
	for _, e := range []Entry{entry("aborted"), func() Entry { e := entry("safe"); e.BranchID = "fork"; e.TxID = "other"; return e }()} {
		if _, err = m.Write(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	if err = m.RollbackEpoch(ctx, "", "session", "main", 2); err != nil {
		t.Fatal(err)
	}
	if err = m.RollbackEpoch(ctx, "", "session", "main", 2); err != nil {
		t.Fatal(err)
	}
	if err = be.Close(); err != nil {
		t.Fatal(err)
	}
	be, err = store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	m = New(be, nil, Options{})
	got, err := m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 1 || got[0].ID != "safe" {
		t.Fatal(got, err)
	}
	if _, err = m.Write(ctx, entry("late")); !errors.Is(err, ErrRolledBack) {
		t.Fatal(err)
	}
	if err = m.RollbackTx(ctx, "", "other"); err != nil {
		t.Fatal(err)
	}
	got, err = m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	got, err = m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 10, ExcludeQuarantined: false, Tenant: ""})
	if err != nil || len(got) != 2 || !got[0].Quarantined || !got[1].Quarantined {
		t.Fatal(got, err)
	}
	late := entry("late-tx")
	late.SessionID = "new"
	late.TxID = "other"
	if _, err = m.Write(ctx, late); !errors.Is(err, ErrRolledBack) {
		t.Fatal(err)
	}
}

func TestConcurrentBackendInstancesAndRollback(t *testing.T) {
	be, _ := openBackend(t)
	a, b := New(be, nil, Options{}), New(be, nil, Options{})
	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := entry(fmt.Sprint(i))
			m := a
			if i%2 == 0 {
				m = b
			}
			if _, err := m.Write(ctx, e); err != nil && !errors.Is(err, ErrRolledBack) {
				t.Error(err)
			}
		}(i)
	}
	if err := b.RollbackTx(ctx, "", "saga"); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	got, err := a.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 100, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
	if _, err = a.Write(ctx, entry("after")); !errors.Is(err, ErrRolledBack) {
		t.Fatal(err)
	}
}

func TestHTTPAuthorizationAndRollback(t *testing.T) {
	m := New(nil, nil, Options{})
	access := Access{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), CanRollback: true}
	h := m.Handler(func(*http.Request) (Access, bool) { return access, true })
	call := func(h http.Handler, method, path string, body any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest(method, path, bytes.NewReader(raw))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call(m.Handler(nil), "GET", "/v1/memory/query", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	e := entry("x")
	e.Principal = "principal-b"
	if w := call(h, "POST", "/v1/memory", e); w.Code != 403 {
		t.Fatal(w.Code)
	}
	e = entry("x")
	e.Provenance = TrustedUser
	if w := call(h, "POST", "/v1/memory", e); w.Code != 403 {
		t.Fatal(w.Code)
	}
	e = entry("x")
	e.EntryKind = ExecutionOutcome
	if w := call(h, "POST", "/v1/memory", e); w.Code != 403 {
		t.Fatal(w.Code, w.Body.String())
	}
	e = entry("x")
	if w := call(h, "POST", "/v1/memory", e); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, path := range []string{"/v1/memory/query?principal=principal-b", "/v1/memory/query?allowed_taint=secret"} {
		if w := call(h, "GET", path, nil); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	// The same session/transaction spelling under another principal is isolated.
	e = entry("other")
	e.Principal = "principal-b"
	if _, err := m.Write(ctx, e); err != nil {
		t.Fatal(err)
	}
	if w := call(h, "POST", "/v1/memory/rollback", map[string]any{"principal": "principal-a", "tx_id": "saga"}); w.Code != 204 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := call(h, "GET", "/v1/memory/query", nil); w.Code != 200 || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatal(w.Code, w.Body.String())
	}
	got, err := m.Query(ctx, QueryOptions{Principal: "principal-b", AllowedTaint: access.AllowedTaint, MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	if w := call(h, "GET", "/v1/memory/query?exclude_quarantined=false", nil); w.Code != 400 {
		t.Fatal(w.Code)
	}
	for _, body := range []string{`{"unknown":true}`, `{} {}`, strings.Repeat("x", 70000)} {
		r := httptest.NewRequest("POST", "/v1/memory", strings.NewReader(body))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 400 {
			t.Fatal(w.Code)
		}
	}
}

func TestCanceledContextAndPartitionLimit(t *testing.T) {
	m := New(nil, nil, Options{MaxPartitions: 1})
	if _, err := m.Write(ctx, entry("one")); err != nil {
		t.Fatal(err)
	}
	e := entry("two")
	e.TaintLabels = ifc.MustLabelSet(ifc.LabelSecret)
	if _, err := m.Write(ctx, e); !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	c, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.Write(c, entry("cancelled")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := m.Query(c, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.LabelSet{}, MaxResults: 1, ExcludeQuarantined: true, Tenant: ""}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestRollbackPreservesReceiptsPreventsAmnesia(t *testing.T) {
	for _, rollback := range []string{"epoch", "tx"} {
		t.Run(rollback, func(t *testing.T) {
			be, id := openBackend(t)
			m := New(be, id, Options{})
			receipt := receiptEntry(t, be, id)
			for _, e := range []Entry{receipt, entry("episodic-belief")} {
				if _, err := m.Write(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			var err error
			if rollback == "epoch" {
				err = m.RollbackEpoch(ctx, "", "session", "main", 2)
			} else {
				err = m.RollbackTx(ctx, "", "saga")
			}
			if err != nil {
				t.Fatal(err)
			}
			// A fresh instance must still remember the committed effect after rollback.
			m = New(be, id, Options{})
			got, err := m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
			if err != nil || len(got) != 1 || got[0].EventHash != receipt.EventHash || got[0].Quarantined {
				t.Fatalf("committed effect forgotten: %+v, %v", got, err)
			}
			audit, err := m.Query(ctx, QueryOptions{Principal: "principal-a", AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 10, ExcludeQuarantined: false, Tenant: ""})
			if err != nil || len(audit) != 2 || !audit[1].Quarantined {
				t.Fatalf("ungrounded belief survived rollback: %+v, %v", audit, err)
			}
		})
	}
}

func TestReceiptGroundingRequiresCommittedSuccess(t *testing.T) {
	for _, tc := range []struct {
		state, disposition string
		accepted           bool
	}{
		{store.StateVerified, "", true}, {"CONFIRMED", "", true}, {store.StateReported, "", true},
		{store.StateReconciled, store.DispositionSucceeded, true}, {store.StateReconciled, "CONFIRMED_PRESENT", true},
		{store.StateFailed, "", false}, {store.StateUncertain, "", false}, {store.StatePending, "", false},
		{store.StateReconciled, store.DispositionFailed, false}, {store.StateReconciled, "CONFIRMED_ABSENT", false},
	} {
		t.Run(tc.state+tc.disposition, func(t *testing.T) {
			be, id := openBackend(t)
			e := receiptEntryForState(t, be, id, tc.state, tc.disposition)
			_, err := New(be, id, Options{}).Write(ctx, e)
			if tc.accepted && err != nil {
				t.Fatal(err)
			}
			if !tc.accepted && !errors.Is(err, ErrUnverifiedMemoryWrite) {
				t.Fatalf("invalid state accepted: %v", err)
			}
		})
	}
	for _, eventType := range []string{proof.EventAuthorized, proof.EventProbeInconclusive, proof.EventProbeConfirmedAbsent, proof.EventTargetReported, proof.EventIndependentlyVerified, proof.EventProbeConfirmedCommitted} {
		t.Run(eventType, func(t *testing.T) {
			be, id := openBackend(t)
			e := receiptEntry(t, be, id)
			ev, err := be.AppendEvent(ctx, id, proof.Event{RunID: e.RunID, ActionName: "check", IdempotencyKey: "key", EventType: eventType, Summary: "receipt claim", TimestampUTC: "2026-01-01T00:00:01Z"})
			if err != nil {
				t.Fatal(err)
			}
			e.EventHash, e.Provenance, e.Content = ev.EventHash, ReceiptPrefix+ev.EventHash, ev.Summary
			_, err = New(be, id, Options{}).Write(ctx, e)
			if successEvent(eventType) {
				if err != nil {
					t.Fatal(err)
				}
			} else if !errors.Is(err, ErrUnverifiedMemoryWrite) {
				t.Fatalf("non-success event accepted: %v", err)
			}
		})
	}
}

func TestReceiptUniquenessAcrossConcurrentWriters(t *testing.T) {
	be, id := openBackend(t)
	e := receiptEntry(t, be, id)
	a, b := New(be, id, Options{}), New(be, id, Options{})
	var wg sync.WaitGroup
	results := make(chan error, 16)
	for i := range 16 {
		wg.Go(func() {
			copy := e
			copy.ID = fmt.Sprint(i)
			m := a
			if i%2 == 1 {
				m = b
			}
			_, err := m.Write(ctx, copy)
			results <- err
		})
	}
	wg.Wait()
	close(results)
	accepted := 0
	for err := range results {
		if err == nil {
			accepted++
		} else if !errors.Is(err, ErrEntryExists) {
			t.Fatal(err)
		}
	}
	if accepted != 1 {
		t.Fatalf("single receipt admitted %d times", accepted)
	}
}

func TestHTTPAuthoritativeEpochRejectsSpoofing(t *testing.T) {
	tracker := epoch.NewTracker()
	if _, err := tracker.StartSession(t.Context(), "session"); err != nil {
		t.Fatal(err)
	}
	if _, err := tracker.Advance(t.Context(), "session"); err != nil {
		t.Fatal(err)
	}
	current, err := tracker.RollbackAndFork(t.Context(), "session", 1, "resumed")
	if err != nil {
		t.Fatal(err)
	}
	m := New(nil, nil, Options{})
	if err := m.RollbackEpoch(ctx, "", "session", "main", 2); err != nil {
		t.Fatal(err)
	}
	h := m.Handler(func(*http.Request) (Access, bool) {
		return Access{Principal: "principal-a", EpochValidator: func(_ context.Context, principal, session, branch string, ep uint64) error {
			if principal != "principal-a" || session != "session" {
				return ErrInvalidEntry
			}
			return tracker.ValidateCall(ctx, session, ep, branch, "")
		}}, true
	})
	for _, tc := range []struct {
		session, branch string
		ep              uint64
		status          int
	}{
		{"session", "main", 1, 409}, {"session", "main", 2, 409}, {"foreign", "main", 1, 409}, {current.SessionID, current.BranchID, current.Epoch, 201},
	} {
		e := entry(fmt.Sprint(tc.ep, tc.branch))
		e.SessionID, e.BranchID, e.Epoch = tc.session, tc.branch, tc.ep
		raw, _ := json.Marshal(e)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/memory", bytes.NewReader(raw)))
		if w.Code != tc.status {
			t.Fatalf("epoch validation: got %d, want %d: %s", w.Code, tc.status, w.Body.String())
		}
	}
}

func TestHTTPOperatorRollbackPrincipalAndWildcard(t *testing.T) {
	for _, target := range []string{"principal-b", ""} {
		for _, tx := range []bool{false, true} {
			m := New(nil, nil, Options{})
			for _, principal := range []string{"principal-a", "principal-b"} {
				e := entry(principal)
				e.Principal = principal
				if _, err := m.Write(ctx, e); err != nil {
					t.Fatal(err)
				}
			}
			body := map[string]any{"principal": target}
			if tx {
				body["tx_id"] = "saga"
			} else {
				body["session_id"], body["branch_id"], body["from_epoch"] = "session", "main", 2
			}
			raw, _ := json.Marshal(body)
			for _, operator := range []bool{false, true} {
				h := m.Handler(func(*http.Request) (Access, bool) { return Access{Principal: "operator", CanRollback: operator}, true })
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/memory/rollback", bytes.NewReader(raw)))
				want := 403
				if operator {
					want = 204
				}
				if w.Code != want {
					t.Fatal(w.Code, w.Body.String())
				}
			}
			for _, principal := range []string{"principal-a", "principal-b"} {
				got, err := m.Query(ctx, QueryOptions{Principal: principal, AllowedTaint: ifc.MustLabelSet(ifc.LabelUntrustedWeb), MaxResults: 10, ExcludeQuarantined: true, Tenant: ""})
				want := 1
				if target == "" || target == principal {
					want = 0
				}
				if err != nil || len(got) != want {
					t.Fatalf("target %q principal %q: %+v %v", target, principal, got, err)
				}
			}
		}
	}
}

func TestRollbackAdmitsLateCommittedReceipts(t *testing.T) {
	be, id := openBackend(t)
	e := receiptEntry(t, be, id)
	m := New(be, id, Options{})
	if err := m.RollbackEpoch(ctx, "", e.SessionID, e.BranchID, e.Epoch); err != nil {
		t.Fatal(err)
	}
	if err := m.RollbackTx(ctx, "", e.TxID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Write(ctx, e); err != nil {
		t.Fatal("rollback discarded a late report of a committed effect", err)
	}
	got, err := m.Query(ctx, QueryOptions{Principal: e.Principal, AllowedTaint: ifc.LabelSet{}, MaxResults: 1, ExcludeQuarantined: true, Tenant: ""})
	if err != nil || len(got) != 1 || got[0].EventHash != e.EventHash {
		t.Fatal(got, err)
	}
}
