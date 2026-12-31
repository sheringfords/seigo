package store

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/tracectx"
)

// Backend is the durable storage interface implemented by both local SQLite WAL
// (*Store) and distributed PostgreSQL (*PostgresStore).
type Backend interface {
	Close() error
	CreateRun(ctx context.Context, r RunRecord) error
	CreateRunIfNotExists(ctx context.Context, r RunRecord) (RunRecord, bool, error)
	// CreateRunWithEventIfNotExists inserts r and appends ev (its first signed
	// event, with ev.RunID forced to r.ID) in ONE transaction, so an admitted
	// run never exists without its signed audit record (evidence before
	// effect). If the idempotency key is already used it returns the existing
	// run and appends nothing.
	CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r RunRecord, ev proof.Event) (RunRecord, bool, error)
	// ClaimResourceFrontier atomically advances the dispatch frontier of
	// (tenant, resource) to epoch, or fails with ErrStaleResourceFrontier
	// when the frontier is already past epoch (migration v8).
	ClaimResourceFrontier(ctx context.Context, tenant, resource string, epoch uint64, runID, now string) (ResourceFrontier, error)
	GetResourceFrontier(ctx context.Context, tenant, resource string) (ResourceFrontier, bool, error)
	ClaimTransition(ctx context.Context, runID, fromState, toState string, dispatchPID int, errorSummary, updatedAt string) (bool, error)
	// TransitionRunState changes the state and signs nothing. It is for changes
	// that say nothing about the effect; all others need TransitionWithEvent.
	TransitionRunState(ctx context.Context, runID, fromState, toState, errorSummary, updatedAt string) (bool, error)
	// TransitionWithEvent is TransitionRunState that appends the signed evidence
	// for the new state in the same transaction. It reports false, and appends
	// nothing, when the run is no longer in fromState.
	TransitionWithEvent(ctx context.Context, id *proof.Identity, runID, fromState, toState, errorSummary, updatedAt string, evs ...proof.Event) (bool, error)
	// ClaimDispatchLease moves a run to DISPATCHED. With limits it fails with
	// ErrCircuitFull instead when the runs that are UNCERTAIN or DISPATCHED
	// already fill one; the count and the claim are one atomic step.
	ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string, limits ...CircuitLimit) (int64, bool, error)
	// ClaimWithEvents is ClaimDispatchLease that appends the signed evidence for
	// the claim in the same transaction. Every claim, this one included, fails
	// with ErrKeyClosed when the saga of the call is being undone. The times of the
	// claim are counted from now by the clock of the store.
	ClaimWithEvents(ctx context.Context, id *proof.Identity, c ClaimRequest) (Grant, bool, error)
	// UseDispatch uses up a dispatch claim, right before the call is sent, and
	// appends evs, which say so, in the same transaction. It succeeds once for
	// each generation of a run, and only while the claim holds, its lease is not over
	// by the clock of the store, and everything that it is bound to is unchanged. Otherwise it returns ErrLeaseOver, ErrClaimSpent,
	// ErrClaimMismatch or ErrLeaseLost and changes nothing.
	UseDispatch(ctx context.Context, id *proof.Identity, u DispatchUse, evs ...proof.Event) error
	// Life returns the authority incarnation in force, or the zero value before
	// the first.
	Life(ctx context.Context) (Life, error)
	// Clock returns the time that all processes on this store agree on. own is the
	// caller's time, and the answer if they share its clock.
	Clock(ctx context.Context, own time.Time) (time.Time, error)
	// RenewDispatchLease extends the lease of a dispatch for the process that made
	// it, and returns how much time the lease has left. It reports false when the
	// claim is no longer that of its owner and generation, and when the lease or the
	// attempt is over. The lease never goes beyond the deadline of the attempt. While
	// a run expects heartbeats, only those extend its lease, and this only looks
	// whether it holds.
	RenewDispatchLease(ctx context.Context, r Renew) (left time.Duration, ok bool, err error)
	// RecoverDispatch ends the claim of a DISPATCHED run whose holder is gone and
	// appends the evidence. It reads in the same transaction whether the lease is over
	// by the clock of the store, and whether the claim was used: r says what becomes of
	// the run in either case. It reports false, and changes nothing, when the claim is
	// another one by now or its lease is not over.
	RecoverDispatch(ctx context.Context, id *proof.Identity, r Recovery) (v Verdict, ok bool, err error)
	CompleteDispatchedRun(ctx context.Context, ownerID string, generation int64, r RunRecord) error
	// CompleteWithEvents is CompleteDispatchedRun that appends the signed
	// evidence for the outcome in the same transaction.
	CompleteWithEvents(ctx context.Context, id *proof.Identity, ownerID string, generation int64, r RunRecord, evs ...proof.Event) error
	UpdateRun(ctx context.Context, r RunRecord) error
	GetRunByID(ctx context.Context, id string) (*RunRecord, error)
	GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error)
	ListRuns(ctx context.Context, limit int) ([]RunRecord, error)
	ListTenantRuns(ctx context.Context, tenant string, limit int) ([]RunRecord, error)
	ListRunsInState(ctx context.Context, tenant, state string, limit int) ([]RunRecord, error)
	// QueryRuns returns one page of the runs that match q, newest first, and the
	// cursor of the next page. A run that was committed before the first page was
	// read, and that matches all the time, is on exactly one page.
	QueryRuns(ctx context.Context, q RunQuery) (RunPage, error)
	// RunAttributes returns the search attributes of one run, or nil.
	RunAttributes(ctx context.Context, runID string) (model.Attributes, error)
	// RegisterAwakeable asks for word of what becomes of a run and returns its state.
	// Every later change of the state finds the awakeable. A run that has settled
	// gets none.
	RegisterAwakeable(ctx context.Context, a Awakeable) (state string, err error)
	// RegisterEffect notes the declared identity of the effect of a run. It returns
	// the ID of another run that had, has or may still have the same effect, or "".
	RegisterEffect(ctx context.Context, e EffectIdentity) (other string, err error)
	// RunStates returns the state of each of these runs that exists.
	RunStates(ctx context.Context, ids []string) (map[string]string, error)
	// ListOpenRuns returns the runs that recovery may have to act on (PENDING
	// and DISPATCHED), by ID, beginning after afterID ("" for the first page).
	ListOpenRuns(ctx context.Context, afterID string, limit int) ([]RunRecord, error)
	CountRunsSince(ctx context.Context, actionName, sinceUTC string) (int, error)
	// ReserveRate is documented at policy.Runs. The window is on the clock of the
	// database where servers can have clocks of their own.
	ReserveRate(ctx context.Context, l model.RateLimit, now time.Time) (used int, ok bool, err error)
	CountOpenUncertain(ctx context.Context, actionName string) (int, error)
	// OldestUncertain returns when the run that is UNCERTAIN for the longest time became
	// so, and the zero time if no run is.
	OldestUncertain(ctx context.Context) (time.Time, error)
	AppendEvent(ctx context.Context, id *proof.Identity, ev proof.Event) (proof.Event, error)
	// Reconcile settles an UNCERTAIN run as an operator decided. The decision is about
	// the run as it was read: under the generation of r, and last changed at seenAt. It
	// fails with ErrRunChanged, and changes nothing, if either is different by now.
	Reconcile(ctx context.Context, id *proof.Identity, r RunRecord, seenAt string, ev proof.Event) error
	// AutoReconcile settles an UNCERTAIN run under the generation of r. It also stores
	// the answer of the target in r, which can have arrived after the run became
	// UNCERTAIN.
	AutoReconcile(ctx context.Context, id *proof.Identity, r RunRecord, probeEv, reconcileEv proof.Event) (bool, error)
	ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, dispatchPID int, updatedAt string, maxRetries int, probeEv proof.Event) (bool, error)
	// ClaimAbsentRetryLease claims an UNCERTAIN run once more, with the evidence that
	// its write is absent. From and Events of c are not used.
	ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, c ClaimRequest, maxRetries int, probeEv proof.Event) (Grant, bool, error)
	// RecordHeartbeat extends the lease of a dispatch for the worker that runs it.
	// It fails with ErrLeaseLost when the claim ended or belongs to another
	// generation, and changes nothing then.
	RecordHeartbeat(ctx context.Context, h Heartbeat) (Beat, error)
	// ListOverdueApprovals returns the runs that wait for an approval and whose
	// total deadline is not after now, by ID, beginning after afterID.
	ListOverdueApprovals(ctx context.Context, now time.Time, afterID string, limit int) ([]RunRecord, error)
	ListEvents(ctx context.Context, runID string) ([]proof.Event, error)
	// LatestEvent and ListEventsSince read the events of all runs in one order,
	// in which none is skipped, however late its transaction commits.
	LatestEvent(ctx context.Context) (EventCursor, error)
	ListEventsSince(ctx context.Context, after EventCursor, limit int) ([]StoredEvent, error)
	// Ping asks the database for nothing but an answer. CheckHealth reads all
	// of it: it counts the rows and checks their integrity.
	Ping(ctx context.Context) error
	CheckHealth(ctx context.Context) (*HealthReport, error)
	// Transactional KV persistence for durable v0.6 primitives (sagas, airlock, leases, locks, epochs).
	GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error)
	ListKV(ctx context.Context, namespace string) (map[string][]byte, error)
	UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error
	// UpdateKVWithRuns is UpdateKV whose decision depends on runs: fn reads them
	// in the same transaction, and no claim can come in between.
	UpdateKVWithRuns(ctx context.Context, namespace, key string, fn func(runs RunView, current []byte, exists bool) ([]byte, error)) error
}

var _ Backend = (*Store)(nil)
var _ Backend = (*PostgresStore)(nil)

// ResolveDSN returns explicitDSN if non-empty, otherwise SEIGO_DSN.
func ResolveDSN(explicitDSN string) string {
	if s := strings.TrimSpace(explicitDSN); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("SEIGO_DSN"))
}

// OpenBackend opens a PostgreSQL backend when dsn (or SEIGO_DSN) is a postgres://
// or postgresql:// URL, otherwise opens the local SQLite WAL store in stateDir.
func OpenBackend(ctx context.Context, stateDir, explicitDSN string) (Backend, string, error) {
	return OpenBackendWith(ctx, stateDir, explicitDSN, PostgresOptions{})
}

// OpenBackendWith is OpenBackend with the settings of the connections to PostgreSQL.
func OpenBackendWith(ctx context.Context, stateDir, explicitDSN string, o PostgresOptions) (Backend, string, error) {
	dsn := ResolveDSN(explicitDSN)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		pg, err := OpenPostgresWith(ctx, dsn, o)
		if err != nil {
			return nil, "postgres", err
		}
		return pg, "postgres", nil
	}
	st, err := Open(stateDir)
	if err != nil {
		return nil, "sqlite", err
	}
	return st, "sqlite", nil
}

// AdmittedEvent builds the first signed event of run r (proof.EventAdmitted),
// recorded atomically with the run row by CreateRunWithEventIfNotExists. It
// binds the admission descriptor hash, tenant and principal before any
// effect can be dispatched.
func AdmittedEvent(r RunRecord, actor string) proof.Event {
	tenant := r.TenantID
	if tenant == "" {
		tenant = "default"
	}
	details := map[string]any{
		"input_hash": r.InputHash,
		"tenant":     tenant,
		"principal":  r.PrincipalID,
	}
	if r.TotalDeadlineAt != "" {
		details["total_deadline_at"] = r.TotalDeadlineAt
	}
	if id := tracectx.FromInputs(r.Inputs).TraceID(); id != "" {
		details["trace_id"] = id
	}
	return proof.Event{
		RunID:          r.ID,
		ActionName:     r.ActionName,
		IdempotencyKey: r.IdempotencyKey,
		EventType:      proof.EventAdmitted,
		TimestampUTC:   r.CreatedAt,
		Actor:          actor,
		Summary:        "Admitted " + r.ActionName,
		Details:        details,
	}
}
