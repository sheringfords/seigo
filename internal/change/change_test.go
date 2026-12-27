package change

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// What a person sees must never be better than what is known.
func TestStatusesSayOnlyWhatIsKnown(t *testing.T) {
	approved := []proof.Event{{EventType: proof.EventApprovalRequested, Summary: "amount > 100"}, {EventType: proof.EventApproved}}
	for _, c := range []struct {
		run     store.RunRecord
		events  []proof.Event
		status  string
		waits   bool
		promise string
		actions string
	}{
		{run: store.RunRecord{State: store.StateAwaitingApproval}, events: approved[:1], status: StatusApproval, waits: true, promise: "nothing was sent", actions: "approve deny"},
		{run: store.RunRecord{State: store.StateAwaitingApproval}, events: approved, status: StatusOpen, promise: "nothing was sent", actions: "deny"},
		{run: store.RunRecord{State: store.StateUncertain}, status: StatusUnknown, waits: true, promise: "may have taken effect", actions: "probe reconcile"},
		{run: store.RunRecord{State: store.StateDispatched}, status: StatusRunning, promise: "not recorded yet"},
		{run: store.RunRecord{State: store.StateReported}, status: StatusDone, promise: "no independent check"},
		{run: store.RunRecord{State: store.StateVerified}, status: StatusDone, promise: "independent check confirmed"},
		{run: store.RunRecord{State: store.StateReconciled, ReconciliationDisposition: "succeeded", ReconciliationActor: "ops"}, status: StatusDone, promise: "settled as succeeded by ops"},
		{run: store.RunRecord{State: store.StateReconciled, ReconciliationDisposition: "failed"}, status: StatusFailed, promise: "settled as failed"},
		{run: store.RunRecord{State: store.StateFailed}, status: StatusFailed, promise: "refused"},
		{run: store.RunRecord{State: "SOMETHING_NEW"}, status: StatusFailed, promise: "refused"},
	} {
		got := FromRun(c.run, c.events)
		if got.Status != c.status || got.Waits != c.waits || !strings.Contains(got.Promise, c.promise) || strings.Join(got.Actions, " ") != c.actions {
			t.Errorf("%s: %+v", c.run.State, got)
		}
	}
	for state, want := range map[string]string{
		shadow.StateOpen: "open verify discard", shadow.StateVerified: "ready to promote* promote discard", shadow.StatePromoting: "promotion unfinished* promote",
		shadow.StatePromoted: "done ", shadow.StatePartial: "failed ", shadow.StateDiscarded: "failed ", shadow.StateVerifying: "running ",
	} {
		c := FromSession(&shadow.Session{State: state})
		star := ""
		if c.Waits {
			star = "*"
		}
		if got := c.Status + star + " " + strings.Join(c.Actions, " "); got != want {
			t.Errorf("%s: %q, want %q", state, got, want)
		}
	}
	if c := FromSaga(&tx.Saga{State: tx.StateCompensationUncertain}); !c.Waits || c.Status != StatusUnknown {
		t.Errorf("%+v", c)
	}
}

func TestFromSagaStatesAndStepEvidence(t *testing.T) {
	for _, c := range []struct {
		name   string
		saga   *tx.Saga
		status string
		waits  bool
		want   []string
		forbid []string
	}{
		{
			name: "open with committed irreversible pivot",
			saga: &tx.Saga{
				TxID:  "tenant/acme/tx-pivot",
				State: tx.StateOpen,
				Steps: map[string]*tx.Step{
					"s1": {ID: "s1", Effect: "pivot", State: tx.StepCommitted},
				},
			},
			status: StatusOpen,
			want:   []string{"irreversible pivot", "forward recovery"},
			forbid: []string{"committed steps are undone"},
		},
		{
			name: "committed with pivot",
			saga: &tx.Saga{
				TxID:  "tx-committed-pivot",
				State: tx.StateCommitted,
				Steps: map[string]*tx.Step{
					"s1": {ID: "s1", Effect: "pivot", State: tx.StepCommitted},
				},
			},
			status: StatusDone,
			want:   []string{"irreversible pivot", "effects persist"},
			forbid: []string{"undone by their inverse"},
		},
		{
			name: "completed compensation",
			saga: &tx.Saga{
				TxID:  "tx-comp",
				State: tx.StateCompensated,
				Steps: map[string]*tx.Step{
					"s1": {ID: "s1", State: tx.StepCompensated, CompensateAction: "undo_1"},
					"s2": {ID: "s2", State: tx.StepCompensated, CompensateAction: "undo_2"},
				},
			},
			status: StatusFailed,
			want:   []string{"compensation completed", "2 committed step(s)"},
		},
		{
			name: "compensation uncertain",
			saga: &tx.Saga{
				TxID:  "tx-uncertain",
				State: tx.StateCompensationUncertain,
				Steps: map[string]*tx.Step{
					"s1": {ID: "s1", State: tx.StepCompensated},
					"s2": {ID: "s2", State: tx.StepCompensationUncertain},
				},
			},
			status: StatusUnknown,
			waits:  true,
			want:   []string{"compensation outcome is uncertain", "1 step(s) compensated", "may persist"},
			forbid: []string{"committed steps are undone"},
		},
		{
			name: "compensation aborted",
			saga: &tx.Saga{
				TxID:  "tx-aborted",
				State: tx.StateAborted,
				Steps: map[string]*tx.Step{
					"s1": {ID: "s1", State: tx.StepCommitted},
					"s2": {ID: "s2", State: tx.StepCompensationFailed},
				},
			},
			status: StatusFailed,
			want:   []string{"compensation aborted", "1 failed compensation", "1 still committed", "uncompensated effects persist"},
			forbid: []string{"committed steps are undone"},
		},
		{
			name: "COMPENSATION_ABORTED alias",
			saga: &tx.Saga{
				TxID:  "tx-comp-aborted",
				State: "COMPENSATION_ABORTED",
				Steps: map[string]*tx.Step{
					"s1": {ID: "s1", State: tx.StepCompensationFailed},
				},
			},
			status: StatusFailed,
			want:   []string{"compensation aborted", "uncompensated effects persist"},
		},
	} {
		got := FromSaga(c.saga)
		if got.Status != c.status || got.Waits != c.waits {
			t.Errorf("%s: status=%q waits=%v, want status=%q waits=%v", c.name, got.Status, got.Waits, c.status, c.waits)
		}
		for _, w := range c.want {
			if !strings.Contains(got.Promise, w) {
				t.Errorf("%s: promise %q missing %q", c.name, got.Promise, w)
			}
		}
		for _, f := range c.forbid {
			if strings.Contains(got.Promise, f) {
				t.Errorf("%s: promise %q must not contain %q", c.name, got.Promise, f)
			}
		}
	}
}

func TestSecretsAndControlCharactersStayOut(t *testing.T) {
	c := FromRun(store.RunRecord{State: store.StateFailed, ErrorSummary: "Authorization: Bearer sk_live_abcdefghijklmnop"}, nil)
	if strings.Contains(c.Reason, "sk_live") {
		t.Errorf("reason %q", c.Reason)
	}
	if got := Text("a\x1b[2J\"b\"\n\u202e\u00e9"); strings.ContainsFunc(got, func(r rune) bool { return r < ' ' || r > '~' }) || !strings.Contains(got, `"b"`) {
		t.Errorf("Text gave %q", got)
	}
}

// A held call stays in the list however many newer calls there are, and
// Truncated says when a list is not complete.
func TestWaitingIsNeverHidden(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	add := func(i int, tenant, state string) string {
		id := fmt.Sprintf("run_%016d", i)
		at := time.Unix(int64(i), 0).UTC().Format("2006-01-02T15:04:05.000000Z")
		if _, _, err := st.CreateRunIfNotExists(ctx, store.RunRecord{ID: id, TenantID: tenant, ActionName: "a", IdempotencyKey: id, State: state, CreatedAt: at, UpdatedAt: at,
			Inputs: map[string]string{"api_token": "hush-hush-hush"}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	held, unknown := add(1, "acme", store.StateAwaitingApproval), add(2, "", store.StateUncertain)
	for i := 3; i < 160; i++ {
		add(i, "acme", store.StateReported)
	}
	raw, _ := json.Marshal(shadow.Session{ID: "00112233445566aa", App: "billing", State: shadow.StateVerified, CreatedAt: "2026-01-01T00:00:00Z"})
	if err := st.UpdateKV(ctx, "shadow_sessions", "00112233445566aa", func([]byte, bool) ([]byte, error) { return raw, nil }); err != nil {
		t.Fatal(err)
	}
	l, err := Local(ctx, st, 5)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, c := range l.Changes[:3] {
		ids = append(ids, c.ID)
	}
	if want := []string{unknown, held, "00112233445566aa"}; !slices.Equal(ids, want) || l.Waiting != 3 || len(l.Changes) != 8 || l.Truncated {
		t.Fatalf("%v, %d waiting, %d in all, truncated %v", ids, l.Waiting, len(l.Changes), l.Truncated)
	}
	cs, truncated, err := Runs(ctx, st, "acme", MaxWaiting, 5)
	if err != nil || truncated || slices.ContainsFunc(cs, func(c Change) bool { return c.ID == unknown }) || cs[0].ID != held {
		t.Fatalf("tenant list: %v %v %v", cs, truncated, err)
	}
	add(200, "acme", store.StateAwaitingApproval)
	if cs, truncated, err = Runs(ctx, st, "acme", 1, 0); err != nil || !truncated || len(cs) != 1 {
		t.Fatalf("%v %v %v", cs, truncated, err)
	}

	d, err := Find(ctx, st, held)
	if err != nil || d.Run == nil || strings.Contains(fmt.Sprint(d.Run.Inputs), "hush") {
		t.Fatalf("%+v %v", d, err)
	}
	if d, err = Find(ctx, st, "00112233445566aa"); err != nil || d.Session == nil || d.Change.Kind != KindSession {
		t.Fatalf("%+v %v", d, err)
	}
	if _, err = Find(ctx, st, "nothing"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

type failingSagaListStore struct {
	store.Backend
	err error
}

func (f failingSagaListStore) ListKV(ctx context.Context, namespace string) (map[string][]byte, error) {
	if namespace == "sagas" {
		return nil, f.err
	}
	return f.Backend.ListKV(ctx, namespace)
}

func TestLocalPropagatesSagaErrors(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sentinel := errors.New("saga store down")
	if l, err := Local(ctx, failingSagaListStore{Backend: st, err: sentinel}, 10); !errors.Is(err, sentinel) || l != nil {
		t.Fatalf("Local with failing saga store: got list=%v err=%v, want %v", l, err, sentinel)
	}

	if err := st.UpdateKV(ctx, "sagas", "tx-corrupt", func([]byte, bool) ([]byte, error) {
		return []byte("{not-json"), nil
	}); err != nil {
		t.Fatal(err)
	}
	if l, err := Local(ctx, st, 10); err == nil || !strings.Contains(err.Error(), "tx-corrupt") || l != nil {
		t.Fatalf("Local with corrupt saga JSON: got list=%v err=%v", l, err)
	}
}
