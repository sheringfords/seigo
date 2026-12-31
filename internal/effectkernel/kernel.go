// Package effectkernel is the one path from a proposed call to its outcome.
//
// Every surface (the REST proxy, MCP over HTTP and over stdio, the command line,
// approvals and the calls of a promotion) puts its request into one form and
// answers in its own: that is a Surface. What lies between is here and nowhere
// else, so the surfaces cannot drift apart:
//
//	Propose  the surface reads and binds the request
//	Submit   the kernel: admission, policy, budget, claim, last gate, dispatch, settlement
//	Render   the surface writes the Outcome
//
// The parts of the kernel are the Gate (may this run go on: gate.go), the
// Authority (who holds a run: authority.go), the budget (what a call costs, charged
// once: budget.go) and the Dispatcher (send once, and record what became of it:
// dispatch.go). What to do in which state is decided in decide.go, without any
// input or output.
//
// A new call takes four transactions, each of which carries its own signed
// evidence: the run and its admission; the claim and why it may be sent; the use of
// the claim, right before the call leaves; and the outcome. The last check lies
// between the claim and its use, so these two cannot be one. A crash after any of
// them leaves a run whose state says what is known.
//
// A wait for a person, a timer or a queue belongs in Outcome and Terms, not into a
// surface.
package effectkernel

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// Surface is one way into Seigo.
type Surface interface {
	// Propose reads the request. It returns nil when it has refused and answered it
	// already: such a request never becomes a run.
	Propose(ctx context.Context) *Proposal
	// Render answers with what became of the call.
	Render(ctx context.Context, out Outcome)
}

// Proposal is a call that wants to become a run.
type Proposal struct {
	// Run is the candidate row. If its operation key has a run already, that one
	// goes on instead.
	Run store.RunRecord
	// AdmittedBy is the actor of the admission event.
	AdmittedBy string
	Call       Call
	// Guard is what the caller said about locks, leases and epochs. An existing run
	// keeps what it was admitted with.
	Guard guard.Request
	// Inline is the approval that came with the request itself, if any.
	Inline *Approval
	// Match refuses to answer for a run that is not of this request or caller.
	Match func(ctx context.Context, existing store.RunRecord) error
	// Admitted finishes the admission of a run that was just created. A refusal ends it.
	Admitted func(ctx context.Context, run store.RunRecord) *admission.Refusal
	// Approved finds the approval of a run that waits for one: nil while there is none.
	Approved func(ctx context.Context, run store.RunRecord) (*Approval, error)
}

// Approval is the decision of a person to send a run.
type Approval struct {
	By string
	// Permit is the single-use right that the person got, if this is not their own
	// command line.
	Permit *permit.ApprovalPermit
	// Recorded is true when the signed event of the approval is stored already.
	Recorded bool
	Note     Note
}

// Call is how a surface sends one kind of call. It decides nothing about whether or
// when: the kernel asks it.
type Call interface {
	// Terms are the operator's rules for run as they are configured now.
	Terms(run store.RunRecord) Terms
	// Check looks at the stored request of a run that exists already, before
	// anything is charged for it.
	Check(ctx context.Context, run store.RunRecord) *admission.Refusal
	// Gate is the last check, under the claim. The kernel has looked at the
	// quarantine.
	Gate(ctx context.Context, run store.RunRecord) *admission.Refusal
	// Send sends the call once. ctx ends when the claim is lost.
	Send(ctx context.Context, run store.RunRecord, fence *concurrency.FenceToken) Report
}

// Note is the part of a signed event that its author writes.
type Note struct {
	Summary string
	Details map[string]any
}

// Terms are the operator's rules for one run.
type Terms struct {
	Actor string // who the kernel's events name

	Scope           string // of rate limits and of the circuit breaker
	Policy          *config.PolicyConfig
	RequireApproval bool
	Params          map[string]any // what the policy, the lease and the risk hook read
	ParamsErr       error          // the stored request cannot be read
	Risk            guard.RiskRequest

	Effect           config.EffectClass
	Retention        time.Duration // how long the target knows a key
	TimedAbsentRetry bool
	Driver           reconcile.Driver // asks the target what happened; may be nil

	// Identity is the declared identity of the effect, and Operation what the call
	// does, without its arguments.
	Identity  config.EffectIdentity
	Operation string

	Guard    config.GuardPolicy
	Resource string // for runs from before it was stored
	Agent    string // for runs without one

	// Timeout is the attempt timeout. After it nobody waits for the answer. It says
	// nothing about the request, which can still arrive.
	Timeout time.Duration
	// Checks is how long the check after the call may take. The claim lasts so much
	// longer.
	Checks time.Duration
	// Heartbeat is how long the worker may be silent before its claim ends, 0 when
	// it sends no heartbeats.
	Heartbeat time.Duration
	// TotalDeadline is how long after its admission a run may still be sent, 0 for
	// ever.
	TotalDeadline time.Duration

	// PrepareOnly stops where a run would be claimed. Nothing is reserved, claimed,
	// probed or sent.
	PrepareOnly bool
	// Worker says that somebody outside this process carries out the effect. Call.Send
	// is never asked: the claim is handed over instead.
	Worker bool

	Authorized Note
	Dispatched Note
}

// Evidence is what the target, or somebody who looked, said about the outcome.
type Evidence struct {
	Type, Actor string
	Note
}

// Report is what is known after a call was sent.
type Report struct {
	State             string // REPORTED_SUCCESS, INDEPENDENTLY_VERIFIED, FAILED or UNCERTAIN
	ExitCode          *int
	Output            string
	OutputContentType string
	OutputTruncated   bool
	VerifyOutput      string
	Reason            string // why not a success
	Actor             string // who said FAILED; Terms.Actor if empty
	Evidence          []Evidence
	// RetryAfter is how long the target wants to be left alone, for an UNCERTAIN run.
	RetryAfter time.Duration
}

// Kind says how a proposal ended.
type Kind int

const (
	Faulted       Kind = iota // Seigo itself failed: see Doing and Err
	Mismatched                // Proposal.Match or Approved refused: Err
	GuardRefused              // quarantine, epoch, lock or lease: Err
	PolicyRefused             // Err
	Refused                   // a check of the surface, or the last gate: Refusal
	CircuitOpen               // Err; Full if calls in flight fill it
	Held                      // waits for a person
	Settled                   // the run was over already
	Reconciled                // a probe just found that the write is there
	InFlight                  // somebody else has the run
	Blocked                   // the outcome of an earlier attempt is unknown: Detail
	Sent                      // see the state of Run
	Lost                      // the claim was lost: another one settles the run
	Ready                     // nothing stands in the way of a claim: see Terms.PrepareOnly
	Granted                   // a worker has the claim now: see Terms.Worker
)

// Outcome is what a surface renders.
type Outcome struct {
	Kind    Kind
	Run     store.RunRecord
	Terms   Terms
	Policy  policy.Result
	Refusal *admission.Refusal
	Probe   *reconcile.ProbeResult
	Doing   string
	Detail  string
	Err     error
	// Repeated is true for a run that waited for a person before this request.
	Repeated bool
	Full     bool
	// Retried is true when an UNCERTAIN run was sent again.
	Retried bool
	// RetryAfter is there for an UNCERTAIN run whose target asked for a pause, if the
	// same call can lead further after it.
	RetryAfter time.Duration
	// Token is the fence token of a Granted run.
	Token string
	// Fence is why the lock could not be committed after a success.
	Fence error
	// Unrecorded is why the store does not say that a Sent call succeeded. The run in
	// the store stays DISPATCHED or UNCERTAIN, and Run is what is known here.
	Unrecorded error

	applied bool // the target reported success, whatever Kind says
}

// Kernel has no state of its own, so a surface makes one for each request from what
// it has now.
type Kernel struct {
	Store    store.Backend
	Identity *proof.Identity
	Guards   *guard.Kernel
	Config   *config.Config
	Notifier *alert.Notifier
	Owner    string // of the claims that this process takes
	WorkDir  string
	Active   *Active

	// Now is the clock of events and Wall that of leases and rate limits. They
	// differ only in simulations, which is what Simulated says.
	Now, Wall func() time.Time
	Simulated bool
	// SettleWithin bounds the tries to record an outcome; 0 is the constant of that name.
	SettleWithin time.Duration
	// PendingStaleAfter is after what time an unclaimed run was left behind.
	PendingStaleAfter time.Duration

	// Detached calls go on when the caller leaves, until their timeout or until Cut
	// ends.
	Detached bool
	Cut      context.Context

	// Log hears of what went wrong beside a call and changes nothing for its caller,
	// such as a lock that could not be given back. Nil is standard error.
	Log *slog.Logger
	// Metrics counts for a server, whose Log then also gets each decision. It may be
	// nil.
	Metrics *metrics.Registry
	// OnSettled is told when it is known what became of a run.
	OnSettled func(ctx context.Context, run store.RunRecord)
	// Hide returns what callers and stored runs may see of an internal error.
	Hide func(doing string, err error) string
	// BeforeBudget is for tests that interleave another request.
	BeforeBudget func(run store.RunRecord)
}

// Active are the runs that this process is sending. They are not taken for
// abandoned, whatever their lease says, unless their worker has to send heartbeats.
type Active struct {
	mu   sync.Mutex
	runs map[string]int
}

func (a *Active) add(run string) (remove func()) {
	if a == nil {
		return func() {}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.runs == nil {
		a.runs = map[string]int{}
	}
	a.runs[run]++
	return sync.OnceFunc(func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.runs[run]--; a.runs[run] == 0 {
			delete(a.runs, run)
		}
	})
}

// Has reports whether this process is sending run.
func (a *Active) Has(run string) bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.runs[run] > 0
}

// Serve takes a request of s from end to end.
func (k *Kernel) Serve(ctx context.Context, s Surface) {
	ctx, done := k.timed(ctx)
	if p := s.Propose(ctx); p != nil {
		out := k.Submit(ctx, p)
		done(out)
		s.Render(ctx, out)
	}
}

// Submit admits a proposal, or finds the run that its key has already, and takes
// it as far as it can go now.
func (k *Kernel) Submit(ctx context.Context, p *Proposal) Outcome {
	locks, err := k.waitForLocks(ctx, p)
	if err != nil {
		unknown := p.Run // there is no row, so nobody is told its ID
		unknown.ID = ""
		return Outcome{Kind: GuardRefused, Run: unknown, Terms: p.Call.Terms(p.Run), Err: err}
	}
	defer locks.Release(ctx)
	if d := p.Call.Terms(p.Run).TotalDeadline; d > 0 {
		p.Run.TotalDeadlineAt = k.now().Add(d).Format(store.DeadlineTime)
	}
	// Evidence before effect: the run and its first signed event commit together.
	run, created, err := k.Store.CreateRunWithEventIfNotExists(ctx, k.Identity, p.Run, store.AdmittedEvent(p.Run, p.AdmittedBy))
	if errors.Is(err, store.ErrIntentScopeEnded) {
		// Another caller began a new scope after this one had looked. There is no row. The
		// same call again finds the scope that is in force.
		none := p.Run
		none.ID, none.State = "", ""
		return Outcome{Kind: Refused, Run: none, Terms: p.Call.Terms(p.Run),
			Refusal: &admission.Refusal{Code: "operation_conflict", Detail: "the time scope of this call ended while the call was being admitted, and nothing was sent"}}
	}
	if left := store.PrunedRun(err); left != nil {
		none := p.Run
		none.ID, none.State = "", ""
		return Outcome{Kind: Refused, Run: none, Terms: p.Call.Terms(p.Run), Refusal: admission.Pruned(left, err)}
	}
	if err != nil {
		unknown := p.Run // whether the row is there, so nobody is told its ID
		unknown.ID = ""
		return fault(unknown, "record the run", err)
	}
	if !created {
		// Another call with the key was faster. What becomes of its run takes locks of
		// its own, and would wait for these.
		locks.Release(ctx)
		if p.Match != nil {
			if err := p.Match(ctx, run); err != nil {
				return Outcome{Kind: Mismatched, Run: run, Err: err}
			}
		}
		if p.Run.CallbackURL != "" {
			// First the callback and then the state: what happens to the run from now on
			// is either in the answer or announced.
			state, err := k.Store.RegisterAwakeable(ctx, store.Awakeable{RunID: run.ID, CallbackURL: p.Run.CallbackURL, Now: k.stamp()})
			if err != nil {
				return fault(run, "register the callback", err)
			}
			if state != run.State {
				now, err := k.Store.GetRunByID(ctx, run.ID)
				if err != nil {
					return fault(run, "read the run", err)
				}
				run = *now
			}
		}
		return k.resume(ctx, run, p)
	}
	if p.Admitted != nil {
		if ref := p.Admitted(ctx, run); ref != nil {
			return k.Refuse(ctx, run, p.Call.Terms(run).Actor, ref)
		}
	}
	req := p.Guard
	req.Locks = locks
	return k.admit(ctx, run, p.Call, &req, p.Inline)
}

func fault(run store.RunRecord, doing string, err error) Outcome {
	return Outcome{Kind: Faulted, Run: run, Doing: doing, Err: err}
}

func (k *Kernel) now() time.Time {
	if k.Now != nil {
		return k.Now().UTC()
	}
	return time.Now().UTC()
}

func (k *Kernel) wall() time.Time {
	if k.Wall != nil {
		return k.Wall().UTC()
	}
	return time.Now().UTC()
}

// EventTime is the form of the times in events and runs.
const EventTime = "2006-01-02T15:04:05.000000Z"

func (k *Kernel) stamp() string { return k.now().Format(EventTime) }

func (k *Kernel) event(run store.RunRecord, kind, actor string, n Note) proof.Event {
	return proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: kind, TimestampUTC: k.stamp(), Actor: actor, Summary: n.Summary, Details: n.Details}
}

func (k *Kernel) hide(doing string, err error) string {
	if k.Hide != nil {
		return k.Hide(doing, err)
	}
	return err.Error()
}

func (k *Kernel) alert(what string, run store.RunRecord, detail string) {
	if k.Notifier != nil {
		k.Notifier.Emit(alert.Payload{Event: what, RunID: run.ID, ActionName: run.ActionName,
			IdempotencyKey: run.IdempotencyKey, State: run.State, Detail: detail})
	}
}
