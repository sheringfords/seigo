package authority

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// kvOnly hides the relational tables, as a fault-injecting backend does.
type kvOnly struct{ store.Backend }

type env struct {
	t    *testing.T
	be   store.Backend
	dir  string
	file string
	now  time.Time
}

func newEnv(t *testing.T, kv bool) *env {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{t: t, be: st, dir: dir, file: filepath.Join(t.TempDir(), "checkpoint.json"), now: time.Now()}
	if kv {
		e.be = kvOnly{st}
	}
	return e
}

func (e *env) authority(path string) *Authority {
	return New(e.be, path, func() time.Time { return e.now })
}

func (e *env) start(path string, accept uint64) (*Authority, uint64) {
	e.t.Helper()
	a := e.authority(path)
	if err := a.Start(context.Background(), accept); err != nil {
		e.t.Fatal(err)
	}
	n, err := a.Current(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return a, n
}

// both runs f on the relational tables and on the KV fallback.
func both(t *testing.T, f func(t *testing.T, e *env)) {
	t.Run("relational", func(t *testing.T) { f(t, newEnv(t, false)) })
	t.Run("kv", func(t *testing.T) { f(t, newEnv(t, true)) })
}

func TestEveryStartIsANewIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		if n, err := e.authority("").Current(ctx); err != nil || n != 0 {
			t.Fatalf("before the first start: %d %v", n, err)
		}
		first, n1 := e.start("", 0)
		_, n2 := e.start("", 0) // within the same millisecond
		if n1 < uint64(e.now.UnixMilli()) || n2 <= n1 {
			t.Fatalf("incarnations %d, %d at %d", n1, n2, e.now.UnixMilli())
		}
		// The first server goes by the store, not by its memory.
		if n, err := first.Current(ctx); err != nil || n != n2 {
			t.Fatalf("the first server sees %d %v, want %d", n, err, n2)
		}
	})
}

func TestLeadershipAndIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		current := func(a *Authority) uint64 {
			t.Helper()
			n, err := a.Current(ctx)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		lead := func(a *Authority, epoch uint64) uint64 {
			t.Helper()
			if err := a.Lead(ctx, epoch); err != nil {
				t.Fatal(err)
			}
			return current(a)
		}
		if n := lead(e.authority(""), 1); n != 0 {
			t.Fatalf("a server that never started began incarnation %d", n)
		}
		a, n := e.start("", 0)
		if got := lead(a, 2); got != n {
			t.Fatalf("the first leadership ended the incarnation of the start: %d, then %d", n, got)
		}
		if got := lead(a, 2); got != n {
			t.Fatal("a sweep of the same leadership began an incarnation")
		}
		regained := lead(a, 3)
		if regained <= n {
			t.Fatal("a regained leadership kept its incarnation")
		}
		b, nb := e.start("", 0)
		na := lead(a, 4)
		if na <= nb {
			t.Fatal("taking over from another server kept that server's incarnation")
		}
		if got := lead(b, 5); got <= na {
			t.Fatal("a first leadership after another server's kept that server's incarnation")
		}
	})
}

// rewind puts the authority of the store back to what it was, as a restored
// backup does.
func (e *env) rewind(incarnation, mark uint64) {
	e.t.Helper()
	ctx := context.Background()
	if _, ok := e.be.(*store.Store); ok {
		db, err := sql.Open("sqlite", filepath.Join(e.dir, store.DBFilename))
		if err != nil {
			e.t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.ExecContext(ctx, `UPDATE leader_leases SET authority_incarnation = ? WHERE name = ?`, incarnation, rowName); err != nil {
			e.t.Fatal(err)
		}
	} else {
		e.setKV(rowName, incarnation)
	}
	e.setKV(markKey, mark)
}

func (e *env) setKV(key string, n uint64) {
	e.t.Helper()
	err := e.be.UpdateKV(context.Background(), kvNamespace, key, func([]byte, bool) ([]byte, error) { return strconv.AppendUint(nil, n, 10), nil })
	if err != nil {
		e.t.Fatal(err)
	}
}

func TestCheckpointFindsARestoredDatabase(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, n1 := e.start(e.file, 0)
		_, n2 := e.start(e.file, 0)
		refused := func(accept uint64, want string) {
			t.Helper()
			if err := e.authority(e.file).Start(ctx, accept); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("start with accept=%d: %v, want %q", accept, err, want)
			}
		}
		refused(n2, "not behind")

		e.rewind(n1, 1)
		if _, err := a.Current(ctx); err != nil {
			t.Fatalf("the first server saw %d only: %v", n1, err)
		}
		refused(0, ErrRewound.Error())
		refused(n1, ErrRewound.Error())
		if n, _ := e.authority("").Current(ctx); n != n1 {
			t.Fatalf("a refused start changed the incarnation to %d", n)
		}
		e.now = e.now.Add(time.Second)
		_, n3 := e.start(e.file, n2)
		if n3 <= n2 {
			t.Fatalf("incarnation %d after the restore, %d before it", n3, n2)
		}
		refused(n2, "not behind") // the answer was for that restore

		// A backup from within the last incarnation is found by the mark.
		b, n4 := e.start(e.file, 0)
		mark := b.mark
		e.now = e.now.Add(markInterval)
		if err := b.Lead(ctx, 1); err != nil || b.mark <= mark {
			t.Fatalf("mark %d after %d: %v", b.mark, mark, err)
		}
		e.rewind(n4, mark)
		refused(0, ErrRewound.Error())
		// The running server notices as well, and stays wary.
		e.now = e.now.Add(markInterval)
		if err := b.Lead(ctx, 1); !errors.Is(err, ErrRewound) {
			t.Fatalf("a running leader on a restored database: %v", err)
		}
		if _, err := b.Current(ctx); !errors.Is(err, ErrRewound) {
			t.Fatalf("after that: %v", err)
		}
		_, n5 := e.start(e.file, n4)

		// Without the file, nothing can be said about a database that had one.
		if err := os.Remove(e.file); err != nil {
			t.Fatal(err)
		}
		refused(0, "there is none")
		e.start(e.file, n5)
		if err := os.WriteFile(e.file, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(0, "not an authority checkpoint")
	})
}

// A clock that is behind the checkpoint must not number an incarnation again.
func TestClockBehindTheCheckpoint(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, n1 := e.start(e.file, 0)
		_, n2 := e.start(e.file, 0)
		_, n3 := e.start(e.file, 0)
		e.rewind(n1, 1)
		e.now = e.now.Add(-time.Hour)
		if err := e.authority(e.file).Start(ctx, n3); !errors.Is(err, ErrRewound) {
			t.Fatalf("incarnation %d was given out again: %v", n2, err)
		}
	})
}
