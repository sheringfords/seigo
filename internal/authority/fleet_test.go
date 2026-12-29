package authority

// Clean stops, rolling restarts and copies of a stopped database. Evidence class:
// implementation, on a real SQLite store and on the KV fallback.

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

func shortJoin(t *testing.T, d time.Duration) {
	old := joinWait
	joinWait = d
	t.Cleanup(func() { joinWait = old })
}

func (e *env) stop(a *Authority) {
	e.t.Helper()
	if err := a.Stop(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

// begun starts a server and returns why its incarnation is new, "" if it was kept.
func (e *env) begun(path string, accept uint64) (*Authority, store.Life, string) {
	e.t.Helper()
	a, _ := e.start(path, accept)
	life, why := a.Started()
	return a, life, why
}

// copied is what a copy of the database has of the authority.
type copied struct {
	life  store.Life
	mark  uint64
	fleet string
}

func (e *env) copy() copied {
	e.t.Helper()
	ctx := context.Background()
	a := e.authority("")
	life, err := a.read(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	mark, err := a.readKV(ctx, markKey)
	if err != nil {
		e.t.Fatal(err)
	}
	raw, _, err := e.be.GetKV(ctx, kvNamespace, fleetKey)
	if err != nil {
		e.t.Fatal(err)
	}
	return copied{life, mark, string(raw)}
}

func (e *env) restore(c copied) {
	e.t.Helper()
	e.rewind(c.life, c.mark)
	e.setKV(fleetKey, c.fleet)
}

func TestCleanStopKeepsTheIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, life, why := e.begun(e.file, 0)
		if why == "" {
			t.Fatal("the first start kept an incarnation")
		}
		for i := range 3 {
			e.stop(a)
			if _, err := a.Life(ctx); !errors.Is(err, ErrStopped) {
				t.Fatalf("a server that stopped still has an incarnation: %v", err)
			}
			if _, err := e.authority("").Life(ctx); !errors.Is(err, ErrStopped) {
				t.Fatalf("a command can spend after a clean stop: %v", err)
			}
			var kept store.Life
			if a, kept, why = e.begun(e.file, 0); why != "" || kept != life {
				t.Fatalf("start %d after a clean stop: %s became %s: %s", i, life, kept, why)
			}
			if err := a.Lead(ctx, uint64(i+1)); err != nil {
				t.Fatal(err)
			}
			if got, err := a.Life(ctx); err != nil || got != life {
				t.Fatalf("the first sweep made %s of %s: %v", got, life, err)
			}
		}
		// It did not stop: the word was good for one start.
		crashed, next, why := e.begun(e.file, 0)
		if why == "" || next == life {
			t.Fatalf("a crash kept incarnation %s", life)
		}
		// The operator can ask for a new one.
		e.stop(crashed)
		r := e.authority(e.file)
		r.Rotate = true
		if err := r.Start(ctx, 0); err != nil {
			t.Fatal(err)
		}
		if got, why := r.Started(); got == next || why == "" {
			t.Fatalf("--rotate-incarnation kept %s", next)
		}
	})
}

// The database alone never decides: a copy of it says the same.
func TestCleanStopWithoutCheckpoint(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		a, life, _ := e.begun("", 0)
		e.stop(a)
		if _, next, why := e.begun("", 0); why == "" || next == life {
			t.Fatalf("incarnation %s was kept on the word of the database", life)
		}
	})
}

// A copy that was made while the server was stopped has the mark of a clean stop.
// It must not be taken for the database that was left.
func TestCopyOfAStoppedDatabase(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, life, _ := e.begun(e.file, 0)
		running := e.copy()
		e.stop(a)
		cold := e.copy()
		b, _, why := e.begun(e.file, 0)
		if why != "" {
			t.Fatalf("control: %s", why)
		}
		e.stop(b) // the last stop was clean, too, but it was another one
		for name, c := range map[string]copied{"while it ran": running, "after the stop": cold} {
			e.restore(c)
			if err := e.authority(e.file).Start(ctx, 0); !errors.Is(err, ErrRewound) {
				t.Fatalf("a copy from %s was served: %v", name, err)
			}
			// Without the mark, the word alone still tells them apart.
			known, err := b.load()
			if err != nil {
				t.Fatal(err)
			}
			e.setKV(markKey, strconv.FormatUint(known.Mark, 10))
			probe := e.authority(e.file)
			probe.id = known.Server
			if kept, why, err := probe.resume(ctx, known, c.life); kept || err != nil {
				t.Fatalf("a copy from %s was taken for a clean stop: %s %v", name, why, err)
			}
		}
		e.restore(cold)
		_, next, why := e.begun(e.file, life.Number)
		if why == "" || next == life {
			t.Fatalf("the restored database kept incarnation %s", life)
		}
	})
}

// Servers that share a store are restarted one after the other. The one that goes
// on admits the one that comes back.
func TestRollingRestartKeepsTheIncarnation(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		shortJoin(t, 10*time.Second)
		ctx := context.Background()
		fileB := filepath.Join(t.TempDir(), "b.json")
		a, _, _ := e.begun(e.file, 0)
		c := e.copy()
		b := e.authority(fileB)
		if err := b.Start(ctx, c.life.Number); err != nil { // a file that is new
			t.Fatal(err)
		}
		life, _ := b.Started()
		var epoch uint64
		// leads sweeps with a while the other one starts.
		leads := func(a *Authority, during func()) {
			t.Helper()
			epoch++
			done, ended := make(chan struct{}), make(chan error, 1)
			go func() {
				for {
					if err := a.Lead(ctx, epoch); err != nil {
						ended <- err
						return
					}
					select {
					case <-done:
						ended <- nil
						return
					case <-time.After(20 * time.Millisecond):
					}
				}
			}()
			during()
			close(done)
			if err := <-ended; err != nil {
				t.Fatal(err)
			}
		}
		again := func(old *Authority, file string) (next *Authority) {
			t.Helper()
			e.stop(old)
			next, got, why := e.begun(file, 0)
			if why != "" || got != life {
				t.Fatalf("the restarted server has %s, want %s: %s", got, life, why)
			}
			return next
		}
		if _, err := a.Life(ctx); err != nil { // b's start took it off the list
			t.Fatal(err)
		}
		e.stop(a)
		leads(b, func() {
			var why string
			var got store.Life
			if a, got, why = e.begun(e.file, 0); why != "" || got != life {
				t.Fatalf("a has %s, want %s: %s", got, life, why)
			}
		})
		// b was the leader. It stops cleanly, and a leads.
		stopped := b
		e.stop(stopped)
		leads(a, func() {
			var why string
			if b, _, why = e.begun(fileB, 0); why != "" {
				t.Fatal(why)
			}
		})
		if got, err := a.Life(ctx); err != nil || got != life {
			t.Fatalf("the takeover after a clean stop made %s of %s: %v", got, life, err)
		}
		// Both stop. The last one starts first.
		e.stop(a)
		b = again(b, fileB)
		// b leads and crashes. Nobody can say what it left.
		epoch++
		if err := b.Lead(ctx, epoch); err != nil {
			t.Fatal(err)
		}
		leads(b, func() {
			var why string
			if a, _, why = e.begun(e.file, 0); why != "" {
				t.Fatal(why)
			}
		})
		epoch++
		if err := a.Lead(ctx, epoch); err != nil {
			t.Fatal(err)
		}
		if got, err := a.Life(ctx); err != nil || got == life {
			t.Fatalf("the takeover after a crash kept %s: %v", got, err)
		}
	})
}

// The database was copied while another server ran, and the copy is started where
// that server is not.
func TestNobodyAdmitsAServerToACopy(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		shortJoin(t, 300*time.Millisecond)
		ctx := context.Background()
		a, life, _ := e.begun("", 0) // goes on, and has no checkpoint
		b := e.authority(e.file)
		if err := b.Start(ctx, 0); err != nil {
			t.Fatal(err)
		}
		life, _ = b.Started()
		if _, err := a.Life(ctx); err != nil {
			t.Fatal(err)
		}
		e.stop(b)
		if c := e.copy(); c.life != life {
			t.Fatalf("control: %s, want %s", c.life, life)
		}
		// a leads, also while the next server asks, but cannot know whether the
		// database went back.
		if err := a.Lead(ctx, 1); err != nil {
			t.Fatal(err)
		}
		life = e.copy().life // the one that a began when it took the lead
		done, led := make(chan struct{}), make(chan error, 1)
		go func() {
			for {
				select {
				case <-done:
					led <- nil
					return
				case <-time.After(20 * time.Millisecond):
					if err := a.Lead(ctx, 1); err != nil {
						led <- err
						return
					}
				}
			}
		}()
		_, next, why := e.begun(e.file, 0)
		close(done)
		if err := <-led; err != nil {
			t.Fatal(err)
		}
		if why == "" || next == life {
			t.Fatalf("incarnation %s was kept though nobody vouched for the database", life)
		}
	})
}

// A leader whose own checkpoint is ahead of the database admits nobody.
func TestLeaderOnACopyAdmitsNobody(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a, _, _ := e.begun(e.file, 0)
		if err := a.Lead(ctx, 1); err != nil {
			t.Fatal(err)
		}
		if err := a.updateFleet(ctx, func(f *fleet) error { f.Asking["b"] = true; return nil }); err != nil {
			t.Fatal(err)
		}
		e.setKV(markKey, "1")
		if err := a.Lead(ctx, 1); !errors.Is(err, ErrRewound) {
			t.Fatalf("lead: %v", err)
		}
		if f, err := a.readFleet(ctx); err != nil || f.Servers["b"] {
			t.Fatalf("admitted: %+v %v", f, err)
		}
	})
}

// A server that another one took for gone does not spend in an incarnation that
// was left cleanly without it.
func TestForgottenServerDoesNotSpendAfterTheWord(t *testing.T) {
	both(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		idle, _, _ := e.begun("", 0)
		b, life, _ := e.begun(e.file, 0) // takes idle off the list
		e.stop(b)
		got, err := idle.Life(ctx)
		if err != nil || got == life {
			t.Fatalf("the idle server goes on in %s: %v", got, err)
		}
		if _, next, why := e.begun(e.file, 0); why == "" || next == life {
			t.Fatalf("the stopped server came back to %s", life)
		}
	})
}
