package store

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// gateStore refuses events, and hands each UpdateKV to the test.
type gateStore struct {
	Backend
	entered chan struct{}
	result  chan error
}

func (*gateStore) AppendEvent(context.Context, *proof.Identity, proof.Event) (proof.Event, error) {
	return proof.Event{}, errors.New("disk full")
}

func (g *gateStore) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	g.entered <- struct{}{}
	if err := <-g.result; err != nil {
		return err
	}
	return g.Backend.UpdateKV(ctx, ns, key, fn)
}

func openForAudit(t *testing.T) *Store {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func wantGaps(t *testing.T, be Backend, count int64, run string) {
	t.Helper()
	g, err := ReadAuditGaps(context.Background(), be)
	if err != nil || g.Count != count || g.RunID != run {
		t.Fatalf("%+v %v, want %d gaps and %q", g, err, count, run)
	}
}

func gapEvent(run string, second int) proof.Event {
	return proof.Event{RunID: run, EventType: "refused", TimestampUTC: time.Date(2026, 12, 27, 0, 0, second, 0, time.UTC).Format(time.RFC3339Nano)}
}

// TestAuditGapsDuringAFlush: gaps that are being written stay visible, and a
// flush that fails does not replace the newer event that came meanwhile.
func TestAuditGapsDuringAFlush(t *testing.T) {
	for name, fail := range map[string]error{"the flush succeeds": nil, "the flush fails": errors.New("locked")} {
		t.Run(name, func(t *testing.T) {
			st := openForAudit(t)
			g := &gateStore{Backend: st, entered: make(chan struct{}), result: make(chan error)}
			done := make(chan struct{})
			go func() {
				defer close(done)
				RecordAudit(context.Background(), g, nil, gapEvent("old", 1))
			}()
			<-g.entered
			wantGaps(t, g, 1, "old")
			// It does not wait for the flush that runs.
			RecordAudit(context.Background(), g, nil, gapEvent("new", 2))
			wantGaps(t, g, 2, "new")
			g.result <- fail
			if fail == nil { // the same call writes the second gap
				<-g.entered
				wantGaps(t, g, 2, "new")
				g.result <- nil
			}
			<-done
			wantGaps(t, g, 2, "new")
			if fail != nil {
				wantGaps(t, st, 0, "")
				go func() { <-g.entered; g.result <- nil }()
				RecordAudit(context.Background(), g, nil, gapEvent("last", 3))
				wantGaps(t, st, 3, "last")
			} else {
				wantGaps(t, st, 2, "new")
			}
			auditState.Lock()
			defer auditState.Unlock()
			if _, ok := auditState.gaps[g]; ok {
				t.Fatal("written gaps are still in memory")
			}
		})
	}
}

// A gap that waited in one process does not hide the later one of another.
func TestAuditGapsKeepTheLaterEvent(t *testing.T) {
	a, b := AuditGaps{Count: 2, RunID: "later", At: "2026-12-27T00:00:00.5Z"}, AuditGaps{Count: 1, RunID: "earlier", At: "2026-12-27T00:00:00Z"}
	for _, g := range []AuditGaps{a.plus(b), b.plus(a)} {
		if g.Count != 3 || g.RunID != "later" || g.At != a.At {
			t.Fatalf("%+v", g)
		}
	}
}

// sliceStore cannot be a map key.
type sliceStore struct {
	Backend
	_ []int
}

func (sliceStore) AppendEvent(context.Context, *proof.Identity, proof.Event) (proof.Event, error) {
	return proof.Event{}, errors.New("disk full")
}

func TestAuditGapsOfABackendThatIsNoMapKey(t *testing.T) {
	be := sliceStore{Backend: openForAudit(t)}
	RecordAudit(context.Background(), be, nil, gapEvent("run", 1))
	wantGaps(t, be, 1, "run")
}

// A server puts the warnings into its own log.
func TestAuditWarningsGoWhereTheServerSays(t *testing.T) {
	var log strings.Builder
	SetAuditWarnings(&log)
	defer SetAuditWarnings(os.Stderr)
	g := &gateStore{Backend: openForAudit(t), entered: make(chan struct{}, 1), result: make(chan error, 1)}
	g.result <- nil
	RecordAudit(t.Context(), g, nil, gapEvent("run_1", 1))
	if !strings.Contains(log.String(), "audit gap: event refused of run run_1 was not written: disk full") {
		t.Errorf("the log has %q", log.String())
	}
}
