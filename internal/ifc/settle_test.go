package ifc

import (
	"context"
	"errors"
	"testing"
	"time"
)

// failingKV fails writes to one namespace while broken is set.
type failingKV struct {
	kv
	namespace string
	broken    bool
}

func (f *failingKV) UpdateKV(ctx context.Context, ns, key string, fn func([]byte, bool) ([]byte, error)) error {
	if f.broken && ns == f.namespace {
		return errors.New("disk full")
	}
	return f.kv.UpdateKV(ctx, ns, key, fn)
}

// Expiry is an outcome like the others: however it is noticed, the child's
// confidentiality and domain labels are on the parent from then on, and there
// is no moment at which neither the child nor the parent has them.
func TestExpiredScopeTaintsTheParent(t *testing.T) {
	ctx := context.Background()
	domain, _ := DomainLabel("hr")
	want := MustLabelSet(LabelSecret, domain)
	for name, notice := range map[string]func(*ledgerEnv, ChildScope) error{
		"an exit that comes too late": func(e *ledgerEnv, c ChildScope) error {
			_, _, err := e.m.Exit(ctx, "agent", c.ID, []byte("true"))
			if !errors.Is(err, ErrScopeNotActive) {
				return errors.New("the exit was not refused as expired")
			}
			return nil
		},
		"an observation that comes too late": func(e *ledgerEnv, c ChildScope) error {
			_, err := e.m.Observe(ctx, "agent", c.ID, "x", LabelSet{})
			if !errors.Is(err, ErrScopeNotActive) {
				return errors.New("the observation was not refused as expired")
			}
			return nil
		},
		"the next egress": func(e *ledgerEnv, _ ChildScope) error {
			ls, err := e.m.ActivePrincipalLabels(ctx, "agent")
			if err == nil && !ls.Equal(want) {
				return errors.New("the check that settles the scope does not see its labels: " + ls.String())
			}
			return err
		},
		"the next egress, after another write to the index": func(e *ledgerEnv, _ ChildScope) error {
			if _, err := e.m.AddGrant(ctx, "boss", Grant{ID: "g", Principal: "agent", Bits: 1, Reason: "ok"}, 0); err != nil {
				return err
			}
			_, err := e.m.ActivePrincipalLabels(ctx, "agent")
			return err
		},
		"the next fork": func(e *ledgerEnv, _ ChildScope) error {
			c, err := e.fork()
			if err == nil && !want.FlowsTo(c.ForkLabels) {
				return errors.New("the new scope does not know what the parent learned")
			}
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newLedgerEnv(t, 100)
			c, err := e.m.ForkScope(ctx, e.parent, ForkRequest{Initial: MustLabelSet(LabelUntrustedWeb, domain), Ceiling: MustLabelSet(LabelSecret), Exit: ExitShape{Kind: ShapeBool}, TTL: time.Minute})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.m.Observe(ctx, "agent", c.ID, "vault", MustLabelSet(LabelSecret)); err != nil {
				t.Fatal(err)
			}
			if ls, _ := e.m.tracker.PrincipalLabels(ctx, "agent"); !ls.IsEmpty() {
				t.Fatalf("the parent has %v while the child is active", ls)
			}
			e.now = e.now.Add(time.Minute)
			if err := notice(e, c); err != nil {
				t.Fatal(err)
			}
			principal, _ := e.m.tracker.PrincipalLabels(ctx, "agent")
			session, _ := e.m.tracker.SessionLabels(ctx, e.parent)
			if !principal.Equal(want) || !session.Equal(want) {
				t.Fatalf("principal %v, session %v, want %v", principal, session, want)
			}
			got, err := e.m.Get(ctx, "agent", c.ID)
			if err != nil || got.State != ScopeDiscarded || got.Outcome() != "expired" || len(got.Events) != 2 {
				t.Fatalf("%+v %v", got, err)
			}
			if b, _ := e.m.Budget(ctx, "agent"); b.Spent < c.ChargedMillibits {
				t.Fatal("the charge was given back")
			}
		})
	}
}

// What a grant declassifies stays behind when the scope expires, too.
func TestExpiredScopeUnderAGrant(t *testing.T) {
	ctx := context.Background()
	e := newLedgerEnv(t, 0)
	domain, _ := DomainLabel("hr")
	if _, err := e.m.AddGrant(ctx, "boss", Grant{ID: "d", Principal: "agent", Bits: 4, Declassify: MustLabelSet(LabelSecret), Reason: "ok"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Fork(ctx, e.parent, MustLabelSet(LabelSecret, domain), ExitShape{Kind: ShapeBool}, time.Minute, "d"); err != nil {
		t.Fatal(err)
	}
	e.now = e.now.Add(time.Hour)
	if ls, err := e.m.ActivePrincipalLabels(ctx, "agent"); err != nil || !ls.Equal(MustLabelSet(domain)) {
		t.Fatalf("%v %v", ls, err)
	}
}

// If the parent cannot be tainted, nobody gets an answer, and the labels are
// not forgotten: neither after an exit nor after an expiry.
func TestScopeStaysUntilTheParentIsTainted(t *testing.T) {
	ctx := context.Background()
	for name, expire := range map[string]bool{"exit": false, "expiry": true} {
		t.Run(name, func(t *testing.T) {
			e := newLedgerEnv(t, 100)
			c, err := e.m.Fork(ctx, e.parent, MustLabelSet(LabelSecret), ExitShape{Kind: ShapeBool}, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			broken := &failingKV{kv: e.m.tracker.kv, namespace: KVNamespace, broken: true}
			e.m.tracker.kv = broken
			if expire {
				e.now = e.now.Add(time.Hour)
			}
			if v, _, err := e.m.Exit(ctx, "agent", c.ID, []byte("true")); err == nil || errors.Is(err, ErrScopeNotActive) || v != nil {
				t.Fatalf("answered %s, %v without tainting the parent", v, err)
			}
			if _, err := e.m.ActivePrincipalLabels(ctx, "agent"); err == nil {
				t.Fatal("the restriction was lifted although the parent is not tainted")
			}
			broken.broken = false
			if ls, err := e.m.ActivePrincipalLabels(ctx, "agent"); err != nil || !ls.Contains(LabelSecret) {
				t.Fatalf("%v %v", ls, err)
			}
			if ls, _ := e.m.tracker.PrincipalLabels(ctx, "agent"); !ls.Contains(LabelSecret) {
				t.Fatalf("the parent has %v", ls)
			}
			if ls, err := e.m.ActivePrincipalLabels(ctx, "agent"); err != nil || !ls.IsEmpty() {
				t.Fatalf("the scope is still in the index: %v %v", ls, err)
			}
		})
	}
}
