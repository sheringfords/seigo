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

func (e *env) life() store.Life {
	e.t.Helper()
	l, err := e.authority("").Life(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return l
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
		if got := lead(a, 3); got != n {
			t.Fatal("a leadership that nobody else had in between began an incarnation")
		}
		if got := lead(a, 5); got <= n {
			t.Fatal("an incarnation survived the leadership of another server")
		}
		n = current(a)
		if got := lead(a, 4); got <= n {
			t.Fatal("an incarnation survived a leadership with an older epoch")
		}
		b, nb := e.start("", 0)
		na := lead(a, 5)
		if na <= nb {
			t.Fatal("taking over from another server kept that server's incarnation")
		}
		if got := lead(b, 6); got <= na {
			t.Fatal("a first leadership after another server's kept that server's incarnation")
		}
	})
}

// A sweep that fails gives the leadership up, and the same server takes it again
// a moment later. Nobody else led, so what it issued stays good. This runs the
// real leader loop.
func TestFailedSweepKeepsTheIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, n := e.start(e.file, 0)
		gone, cancel := context.WithCancel(ctx)
		cancel()
		leader, err := store.NewLeader(e.be, "sweep", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		errSweep := errors.New("database is locked")
		var epochs []uint64
		run := func(by *store.Leader, lead func(epoch uint64) error) {
			t.Helper()
			err := store.LeaderLoop(ctx, by, time.Millisecond, func(_ context.Context, l store.Leadership) error {
				epochs = append(epochs, l.Epoch)
				if err := lead(l.Epoch); err != nil {
					t.Error(err)
				}
				return errSweep
			})
			if !errors.Is(err, errSweep) {
				t.Fatalf("leader loop: %v", err)
			}
		}
		works := func(epoch uint64) error { return a.Lead(ctx, epoch) }
		run(leader, works)
		run(leader, works)
		// The store may fail for the authority as well.
		run(leader, func(epoch uint64) error {
			if a.Lead(gone, epoch) == nil {
				return errors.New("control: Lead worked without a database")
			}
			return nil
		})
		run(leader, works)
		if len(epochs) != 4 || epochs[3] != epochs[0]+3 {
			t.Fatalf("control: the leadership was not taken again each time: epochs %v", epochs)
		}
		if got, err := a.Current(ctx); err != nil || got != n {
			t.Fatalf("incarnation %d became %d %v through failed sweeps", n, got, err)
		}
		// Another server leads in between, and the first one does not see it.
		other, err := store.NewLeader(e.be, "sweep", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		run(other, func(uint64) error { return nil })
		run(leader, works)
		if got, err := a.Current(ctx); err != nil || got <= n {
			t.Fatalf("incarnation %d is %d %v after another server led", n, got, err)
		}
	})
}

// A checkpoint that cannot be written would not show a restore, so nothing is
// issued or spent until it can be. No incarnation is lost over it.
func TestUnwritableCheckpointHasNoIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, n := e.start(e.file, 0)
		dir := filepath.Dir(e.file)
		if err := os.Rename(dir, dir+".away"); err != nil {
			t.Fatal(err)
		}
		e.now = e.now.Add(markInterval)
		var mark uint64
		for i := range 3 {
			if err := a.Lead(ctx, 1); err == nil {
				t.Fatal("Lead did not report the checkpoint")
			}
			if _, err := a.Current(ctx); err == nil || errors.Is(err, ErrRewound) {
				t.Fatalf("an incarnation without a checkpoint: %v", err)
			}
			got, err := a.readKV(ctx, markKey)
			if err != nil || i > 0 && got != mark {
				t.Fatalf("mark %d after %d, though no checkpoint has it: %v", got, mark, err)
			}
			mark = got
		}
		if err := os.Rename(dir+".away", dir); err != nil {
			t.Fatal(err)
		}
		if got, err := a.Current(ctx); err != nil || got != n {
			t.Fatalf("with the checkpoint back: %d %v, want %d", got, err, n)
		}
		if c, err := a.load(); err != nil || c.Mark != mark || c.Incarnation != n {
			t.Fatalf("checkpoint %+v %v, want mark %d", c, err, mark)
		}
	})
}

// The flag is for a database that had a checkpoint. On any other it is refused,
// also if there is no file to compare it with.
func TestAcceptWithoutAnyCheckpoint(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		if err := e.authority(e.file).Start(context.Background(), 12345); err == nil || !strings.Contains(err.Error(), "remove the flag") {
			t.Fatalf("start: %v", err)
		}
		if n, _ := e.authority("").Current(context.Background()); n != 0 {
			t.Fatalf("a refused start began incarnation %d", n)
		}
		e.start(e.file, 0)
	})
}

// rewind puts the authority of the store back to what it was, as a restored
// backup does.
func (e *env) rewind(l store.Life, mark uint64) {
	e.t.Helper()
	ctx := context.Background()
	if _, ok := e.be.(*store.Store); ok {
		db, err := sql.Open("sqlite", filepath.Join(e.dir, store.DBFilename))
		if err != nil {
			e.t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		if _, err := db.ExecContext(ctx, `UPDATE leader_leases SET authority_incarnation = ?, authority_nonce = ? WHERE name = ?`, l.Number, l.Nonce, rowName); err != nil {
			e.t.Fatal(err)
		}
	} else {
		e.setKV(rowName, l.String())
	}
	e.setKV(markKey, strconv.FormatUint(mark, 10))
}

func (e *env) setKV(key, value string) {
	e.t.Helper()
	err := e.be.UpdateKV(context.Background(), kvNamespace, key, func([]byte, bool) ([]byte, error) { return []byte(value), nil })
	if err != nil {
		e.t.Fatal(err)
	}
}

func TestCheckpointFindsARestoredDatabase(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, n1 := e.start(e.file, 0)
		life1 := e.life()
		_, n2 := e.start(e.file, 0)
		refused := func(accept uint64, want string) {
			t.Helper()
			if err := e.authority(e.file).Start(ctx, accept); err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("start with accept=%d: %v, want %q", accept, err, want)
			}
		}
		refused(n2, "not behind")

		e.rewind(life1, 1)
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
		e.rewind(e.life(), mark)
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
		e.start(e.file, 0)
		life1 := e.life()
		_, n2 := e.start(e.file, 0)
		_, n3 := e.start(e.file, 0)
		e.rewind(life1, 1)
		e.now = e.now.Add(-time.Hour)
		if err := e.authority(e.file).Start(ctx, n3); !errors.Is(err, ErrRewound) {
			t.Fatalf("incarnation %d was given out again: %v", n2, err)
		}
	})
}

// Without a checkpoint, a server on a restored database can number an incarnation
// as a forgotten one was numbered, when its clock is behind. The nonce still tells
// the two apart.
func TestTheSameNumberIsNotTheSameIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, n := e.start("", 0)
		life, err := a.Life(ctx)
		if err != nil || life.Number != n || len(life.Nonce) != 16 {
			t.Fatalf("life %s %v", life, err)
		}
		watching, _ := e.start(e.file, 0)
		if err := os.Remove(e.file); err != nil {
			t.Fatal(err)
		}
		e.rewind(store.Life{Number: n - 1, Nonce: "0123456789abcdef"}, 0)
		b, again := e.start("", 0)
		if again != n {
			t.Fatalf("control: incarnation %d, want %d again", again, n)
		}
		if other, err := b.Life(ctx); err != nil || other.Nonce == life.Nonce || other == life {
			t.Fatalf("the incarnation %s was given twice: %s %v", life, other, err)
		}
		if _, err := a.Current(ctx); !errors.Is(err, ErrRewound) {
			t.Fatalf("a server that saw the first one: %v", err)
		}
		if _, err := watching.Current(ctx); !errors.Is(err, ErrRewound) {
			t.Fatalf("a server that saw a later one: %v", err)
		}
	})
}

// The checkpoint has the nonce as well. One of an older version has none.
func TestCheckpointComparesTheNonce(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, n := e.start(e.file, 0)
		c, err := a.load()
		if life, _ := a.Life(ctx); err != nil || c.Nonce != life.Nonce || c.Nonce == "" {
			t.Fatalf("checkpoint %+v %v, life %s", c, err, life)
		}
		write := func(nonce string) {
			t.Helper()
			raw := `{"schema":"` + fileSchema + `","incarnation":` + strconv.FormatUint(n, 10) + `,"mark":1,"nonce":"` + nonce + `"}`
			if err := os.WriteFile(e.file, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		write("0123456789abcdef")
		if err := e.authority(e.file).Start(ctx, 0); !errors.Is(err, ErrRewound) {
			t.Fatalf("a database in another incarnation of the same number: %v", err)
		}
		write("")
		e.start(e.file, 0)
	})
}
