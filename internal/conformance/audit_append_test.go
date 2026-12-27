package conformance

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// deafStore loses events, and the count of them while countFails is set.
type deafStore struct {
	*store.Store
	eventsFail, countFails bool
}

var errDeaf = errors.New("disk full")

func (d *deafStore) AppendEvent(ctx context.Context, id *proof.Identity, ev proof.Event) (proof.Event, error) {
	if d.eventsFail {
		return proof.Event{}, errDeaf
	}
	return d.Store.AppendEvent(ctx, id, ev)
}

func (d *deafStore) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	if d.countFails {
		return errDeaf
	}
	return d.Store.UpdateKV(ctx, ns, key, fn)
}

// An event that could not be appended was dropped without a word at 21 places,
// so the signed log had a gap that nothing showed.
func TestNoSilentAuditAppendFailure(t *testing.T) {
	t.Run("no caller drops the error", func(t *testing.T) {
		root := filepath.Join("..", "..")
		fset := token.NewFileSet()
		calls := 0
		for _, dir := range []string{"internal", "cmd"} {
			if err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return err
				}
				file, err := parser.ParseFile(fset, path, nil, 0)
				if err != nil {
					return err
				}
				isAppend := func(e ast.Expr) bool {
					call, ok := e.(*ast.CallExpr)
					if !ok {
						return false
					}
					switch fn := call.Fun.(type) {
					case *ast.SelectorExpr:
						return strings.EqualFold(fn.Sel.Name, "AppendEvent") || fn.Sel.Name == "pgAppendEvent"
					case *ast.Ident:
						return strings.EqualFold(fn.Name, "AppendEvent") || fn.Name == "pgAppendEvent"
					}
					return false
				}
				dropped := func(n ast.Node) {
					t.Errorf("%s: the error of AppendEvent is dropped: return it, or use store.RecordAudit", fset.Position(n.Pos()))
				}
				ast.Inspect(file, func(n ast.Node) bool {
					switch n := n.(type) {
					case *ast.CallExpr:
						if isAppend(n) {
							calls++
						}
					case *ast.ExprStmt:
						if isAppend(n.X) {
							dropped(n)
						}
					case *ast.GoStmt:
						if isAppend(n.Call) {
							dropped(n)
						}
					case *ast.DeferStmt:
						if isAppend(n.Call) {
							dropped(n)
						}
					case *ast.AssignStmt:
						if len(n.Rhs) == 1 && isAppend(n.Rhs[0]) {
							if id, ok := n.Lhs[len(n.Lhs)-1].(*ast.Ident); ok && id.Name == "_" {
								dropped(n)
							}
						}
					}
					return true
				})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		if calls < 20 {
			t.Fatalf("found %d calls of AppendEvent, so the scan is broken", calls)
		}
	})

	t.Run("a lost event is counted", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		id, _, err := proof.LoadOrCreateIdentity(dir)
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		if err := st.CreateRun(ctx, store.RunRecord{ID: "run_1", ActionName: "a", IdempotencyKey: "k", State: store.StatePending,
			CreatedAt: "2026-12-27T00:00:00.000000Z", UpdatedAt: "2026-12-27T00:00:00.000000Z"}); err != nil {
			t.Fatal(err)
		}
		be := &deafStore{Store: st, eventsFail: true}
		gaps := func(be store.Backend, want int64) store.AuditGaps {
			t.Helper()
			g, err := store.ReadAuditGaps(ctx, be)
			if err != nil || g.Count != want {
				t.Fatalf("audit gaps %+v %v, want %d", g, err, want)
			}
			return g
		}
		ev := proof.Event{RunID: "run_1", ActionName: "a", IdempotencyKey: "k", EventType: "refused", TimestampUTC: "2026-12-27T00:00:00.000000Z"}
		cancelled, cancel := context.WithCancel(ctx)
		cancel()

		gaps(be, 0)
		store.RecordAudit(cancelled, be, id, ev)
		if g := gaps(st, 1); g.RunID != "run_1" || g.EventType != "refused" {
			t.Fatalf("the gap on record does not name the event: %+v", g)
		}
		// The store refuses the count as well: it is kept, and written later.
		be.countFails = true
		store.RecordAudit(ctx, be, id, ev)
		store.RecordAudit(ctx, be, id, ev)
		gaps(be, 3)
		gaps(st, 1)
		be.eventsFail, be.countFails = false, false
		store.RecordAudit(ctx, be, id, ev)
		gaps(st, 3)
		gaps(be, 3)
		if events, err := st.ListEvents(ctx, "run_1"); err != nil || len(events) != 1 {
			t.Fatalf("%d events, want the one that was written (%v)", len(events), err)
		}
	})
}
