// Package permit holds the rights that can be used once. A DispatchClaim is the
// right to send the call of one run; an ApprovalPermit is the decision of a
// person about one run.
//
// Only this package can make one, and only from a transaction that succeeded: the
// fields are not exported, and the zero value and nil are refused. Each is used
// up twice, first in memory and then in the database, so neither a second
// goroutine nor a process that was restarted can use it again. A failure uses it
// up as well: whoever does not know whether the database took it must not send.
package permit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

var (
	// ErrUsed means that the right was used before. The holder of the first use
	// may be at work, so the run must be left alone.
	ErrUsed = errors.New("permit: already used")
	// ErrNone means that there is no right at all: nil, or not made here.
	ErrNone = errors.New("permit: not granted")
	// ErrOther means that the right is for something else.
	ErrOther = errors.New("permit: granted for something else")
)

// DispatchClaim is the right to send the call of one run once.
type DispatchClaim struct {
	be    store.Backend
	id    *proof.Identity
	use   store.DispatchUse
	now   func() time.Time
	until time.Time
	used  atomic.Bool
}

// Lease says who claims a run and for how long. The store counts the time from the
// claim on, by its own clock.
type Lease struct {
	Owner string
	Lasts time.Duration
	// Clock is the clock of the caller, for a store that has none of its own. It is
	// read again when the claim is used.
	Clock     func() time.Time
	UpdatedAt string
	Attempt   store.Attempt
	// Events are the evidence that the run may be sent, signed by Signer. They are
	// stored in the transaction of the claim. Signer also signs what Use stores.
	Signer *proof.Identity
	Events []proof.Event
}

// Dispatch claims run, which must be in state from, and returns nil when it is
// no longer there. It fails with store.ErrCircuitFull when a limit is reached.
func Dispatch(ctx context.Context, be store.Backend, run *store.RunRecord, from string, l Lease, limits ...store.CircuitLimit) (*DispatchClaim, error) {
	return claim(ctx, be, run, l, func(c store.ClaimRequest) (store.Grant, bool, error) {
		c.From, c.Limits, c.Events = from, limits, l.Events
		return be.ClaimWithEvents(ctx, l.Signer, c)
	})
}

// Retry claims an UNCERTAIN run whose write is proven absent, together with the
// evidence of that. It returns nil when no retry is left.
func Retry(ctx context.Context, be store.Backend, id *proof.Identity, run *store.RunRecord, l Lease, maxRetries int, evidence proof.Event) (*DispatchClaim, error) {
	l.Signer = id
	return claim(ctx, be, run, l, func(c store.ClaimRequest) (store.Grant, bool, error) {
		return be.ClaimAbsentRetryLease(ctx, id, c, maxRetries, evidence)
	})
}

func claim(ctx context.Context, be store.Backend, run *store.RunRecord, l Lease, take func(store.ClaimRequest) (store.Grant, bool, error)) (*DispatchClaim, error) {
	// Read before the claim: if the store enters another life after this, the
	// claim is void, and not silently a claim of that life.
	life, err := be.Life(ctx)
	if err != nil {
		return nil, err
	}
	if l.Clock == nil {
		l.Clock = time.Now
	}
	begun := time.Now()
	got, ok, err := take(store.ClaimRequest{RunID: run.ID, Owner: l.Owner, Lasts: l.Lasts, Clock: l.Clock(), UpdatedAt: l.UpdatedAt, Attempt: l.Attempt})
	if err != nil || !ok {
		return nil, err
	}
	run.State = store.StateDispatched
	run.DispatchOwner, run.DispatchGeneration, run.LeaseExpiresAt = l.Owner, got.Generation, got.ExpiresAt
	run.AttemptDeadlineAt, run.HeartbeatTimeoutMS, run.LastHeartbeatAt = got.DeadlineAt, l.Attempt.Heartbeat.Milliseconds(), ""
	return &DispatchClaim{be: be, id: l.Signer, now: l.Clock, until: begun.Add(l.Lasts), use: store.DispatchUse{RunID: run.ID, Owner: l.Owner, Generation: got.Generation,
		Operation: run.ActionName, Resource: run.InputHash, Life: life}}, nil
}

// Until is when the lease of the claim ends at the earliest if nobody renews it, on the
// clock of this process that never jumps. Without a claim it is over.
func (c *DispatchClaim) Until() time.Time {
	if c == nil {
		return time.Unix(0, 0)
	}
	return c.until
}

// Use uses the claim up for run and stores evs, which say so, in the same
// transaction. Only after a nil error may the call be sent. With ErrUsed the run
// must not be settled either: see Unsent.
func (c *DispatchClaim) Use(ctx context.Context, run store.RunRecord, evs ...proof.Event) error {
	if c == nil || c.be == nil {
		return fmt.Errorf("%w: run %s has no dispatch claim", ErrNone, run.ID)
	}
	if run.ID != c.use.RunID || run.DispatchOwner != c.use.Owner || run.DispatchGeneration != c.use.Generation ||
		run.ActionName != c.use.Operation || run.InputHash != c.use.Resource {
		return fmt.Errorf("%w: run %s", ErrOther, run.ID)
	}
	if !c.used.CompareAndSwap(false, true) {
		return fmt.Errorf("%w: run %s, generation %d", ErrUsed, run.ID, c.use.Generation)
	}
	use := c.use
	use.Now = c.now()
	err := c.be.UseDispatch(ctx, c.id, use, evs...)
	if errors.Is(err, store.ErrClaimSpent) {
		return fmt.Errorf("%w: %w", ErrUsed, err)
	}
	return err
}

// Unsent reports whether err, from Use, means that nobody sent the call under
// this claim and nobody else will, so that the holder has to settle the run.
func Unsent(err error) bool {
	return err != nil && !errors.Is(err, ErrUsed) && !errors.Is(err, store.ErrLeaseLost)
}

// Approval is one approval token and what it was issued for.
type Approval struct {
	TokenID   string
	RunID     string
	InputHash string
	Approver  string
	Now       string
}

// ApprovalPermit is the right to act on the approval of one run once.
type ApprovalPermit struct {
	of   Approval
	used atomic.Bool
}

// approvalTokens is the namespace of the tokens that were redeemed. Older versions
// wrote the same rows.
const approvalTokens = "approval_tokens"

// Redeem uses up an approval token in the store and returns the permit for it.
// It is ErrUsed for a token that was redeemed before, by whichever process.
func Redeem(ctx context.Context, be store.Backend, a Approval) (*ApprovalPermit, error) {
	if a.TokenID == "" || a.RunID == "" || a.Approver == "" {
		return nil, fmt.Errorf("%w: an approval names a token, a run and an approver", ErrNone)
	}
	err := be.UpdateKV(ctx, approvalTokens, a.TokenID, func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, fmt.Errorf("%w: approval token %s", ErrUsed, a.TokenID)
		}
		return json.Marshal(map[string]string{"run_id": a.RunID, "approver": a.Approver, "consumed_at": a.Now})
	})
	if err != nil {
		return nil, err
	}
	return &ApprovalPermit{of: a}, nil
}

// Use uses the permit up for run, as approver.
func (p *ApprovalPermit) Use(run store.RunRecord, approver string) error {
	if p == nil || p.of.TokenID == "" {
		return fmt.Errorf("%w: run %s is not approved", ErrNone, run.ID)
	}
	if run.ID != p.of.RunID || run.InputHash != p.of.InputHash || approver != p.of.Approver {
		return fmt.Errorf("%w: run %s", ErrOther, run.ID)
	}
	if !p.used.CompareAndSwap(false, true) {
		return fmt.Errorf("%w: the approval of run %s", ErrUsed, run.ID)
	}
	return nil
}
