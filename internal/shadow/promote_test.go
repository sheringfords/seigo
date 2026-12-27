package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// An index build has no time limit. It keeps the claim on its session, and
// ends when another server has that claim.
// The bubble's clock moves only while everything in it waits, so a slow disk or a
// busy host cannot use up a limit.
func TestIndexBuildKeepsItsClaim(t *testing.T) {
	synctest.Test(t, testIndexBuildKeepsItsClaim)
}

func testIndexBuildKeepsItsClaim(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	m := &Manager{Options: Options{Store: st, Now: time.Now}, TestBeat: time.Minute}
	const limit = 15 * time.Minute
	start := func(id string) (*promotion, context.Context) {
		t.Helper()
		err := st.UpdateKV(t.Context(), kvNamespace, id, func([]byte, bool) ([]byte, error) {
			return json.Marshal(&Session{ID: id, State: StateVerified})
		})
		if err != nil {
			t.Fatal(err)
		}
		s, nonce, err := m.claim(t.Context(), id, "promote", StatePromoting, limit, StateVerified)
		if err != nil {
			t.Fatal(err)
		}
		work, cancel := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancel(nil) })
		return &promotion{m: m, s: s, nonce: nonce, limit: limit, clock: time.AfterFunc(limit, func() { cancel(context.DeadlineExceeded) })}, work
	}
	expires := func(id string) time.Time {
		t.Helper()
		s, err := m.read(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return s.Op.Expires
	}

	p, work := start("slow")
	before := expires("slow")
	err = p.unlimited(work, func(ctx context.Context) error {
		select {
		case <-time.After(3 * limit):
		case <-ctx.Done():
			return ctx.Err()
		}
		if after := expires("slow"); after.Sub(before) < 2*limit {
			t.Errorf("the claim was not renewed during the build: %v, then %v", before, after)
		}
		return nil
	})
	if err != nil || work.Err() != nil {
		t.Fatalf("a slow build was stopped: %v, %v", err, work.Err())
	}
	select { // the time of the rest starts again
	case <-work.Done():
	case <-time.After(10 * limit):
		t.Error("what follows the build has no time limit")
	}

	p, work = start("lost")
	err = p.unlimited(work, func(ctx context.Context) error {
		if _, err := m.update(t.Context(), "lost", "", func(s *Session) error { s.Op.Nonce = "other"; return nil }); err != nil {
			t.Error(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(limit):
			t.Error("the build went on without the claim")
			return nil
		}
	})
	if !errors.Is(err, ErrIncomplete) || !errors.Is(err, ErrBusy) {
		t.Errorf("got %v", err)
	}
	err = p.unlimited(work, func(context.Context) error { t.Error("a build started without the claim"); return nil })
	if !errors.Is(err, ErrBusy) {
		t.Errorf("got %v", err)
	}
}
