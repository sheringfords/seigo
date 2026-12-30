package lease

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// kvBackend hides the relational tables.
type kvBackend struct{ store.Backend }

// The clock of one server is ahead of the other's. It must not forget a proof that
// the other one still accepts.
func TestDPoPReplayWithClocksThatDiffer(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := open()
		for name, on := range map[string]store.Backend{"relational": be, "kv": kvBackend{be}} {
			ctx, now := context.Background(), time.Now()
			slow, fast := NewDPoPReplayCache(on), NewDPoPReplayCache(on)
			ends := now.Add(time.Minute)
			if err := slow.Consume(ctx, name, ends, now); err != nil {
				t.Fatal(err)
			}
			ahead := now.Add(MaxServerSkew)
			if err := fast.Consume(ctx, name+" other", ahead.Add(time.Minute), ahead); err != nil { // and prunes
				t.Fatal(err)
			}
			if err := slow.Consume(ctx, name, ends, now.Add(59*time.Second)); !errors.Is(err, ErrDPoPReplay) {
				t.Errorf("%s: a proof was accepted twice: %v", name, err)
			}
			// It does not stay for ever.
			late := ends.Add(MaxServerSkew + time.Minute)
			if err := fast.Consume(ctx, name, late.Add(time.Minute), late); err != nil {
				t.Errorf("%s: control: %v", name, err)
			}
		}
	})
}

// A lease names the nonce of its incarnation, under its signature.
func TestLeaseIsBoundToTheNonce(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		be := open()
		if _, err := be.(store.RelationalStore).BeginLife(context.Background(), store.AuthorityLease, time.Now()); err != nil {
			t.Fatal(err)
		}
		id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		m := NewManagerWithBackend(id, be)
		l, err := m.Issue(t.Context(), Lease{AllowedActions: []string{"pay"}, MaxCalls: 9, ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)})
		if err != nil || l.AuthorityNonce == "" {
			t.Fatalf("%+v %v", l, err)
		}
		if err := m.AuthorizeAndConsume(t.Context(), l, "pay", "", model.MustDecimal("0")); err != nil {
			t.Fatal(err)
		}
		forged := *l
		forged.AuthorityNonce = "0123456789abcdef"
		if err := m.VerifySignature(forged); !errors.Is(err, ErrLeaseInvalid) {
			t.Fatalf("the nonce is not signed: %v", err)
		}
		// The same number in another life.
		m.life = func(context.Context) (store.Life, error) {
			return store.Life{Number: l.AuthorityIncarnation, Nonce: "0123456789abcdef"}, nil
		}
		if err := m.AuthorizeAndConsume(t.Context(), l, "pay", "", model.MustDecimal("0")); !errors.Is(err, ErrLeaseSuperseded) {
			t.Fatalf("a lease of a forgotten life: %v", err)
		}
	})
}
