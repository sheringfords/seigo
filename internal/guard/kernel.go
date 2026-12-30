package guard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
)

var (
	ErrQuarantined       = errors.New("quarantined")
	ErrEpochRejected     = errors.New("stale_epoch_replay")
	ErrLeaseDenied       = errors.New("lease_denied")
	ErrResourceConflict  = errors.New("resource_conflict")
	ErrInvalidGuardInput = errors.New("invalid_guard_input")
	// ErrQueueShed comes with ErrResourceConflict: nobody waited until the lock was
	// free. The same call can be sent again.
	ErrQueueShed = concurrency.ErrQueueShed
)

// Request carries the transport-agnostic v0.6 guard metadata for a single execution.
type Request struct {
	// Context bounds what is written for the request before its call is sent. Nil
	// is the background. What is given back afterwards does not depend on it.
	Context context.Context
	// RunID is the run about to be dispatched; empty before a run exists.
	RunID           string
	AgentID         string
	ParentRunID     string
	TxID            string
	SessionID       string
	Epoch           uint64
	BranchID        string
	ApprovalID      string
	RawLease        string
	ResourceKey     string
	ExpectedVersion uint64
	LockTTL         time.Duration
	MinLockTTL      time.Duration
	ActionName      string
	DefaultResource string
	OwnerID         string
	Method          string
	Transport       string
	WorkloadID      string
	// Tenant owns the resource locks this request takes ("" = default).
	Tenant string
	// Budget names the charge of the capability lease. Everybody who competes for
	// the same dispatch has to use the same one, and the lease is charged once.
	// Without a name this is a charge of its own.
	Budget string
	// Locks are the locks of this request, if they were taken before it had a run.
	Locks *Locks
}

// Kernel is the shared execution guard kernel invoked by CLI (engine), stdio MCP (proxy),
// and HTTP/HTTP-MCP (server) so all three transports enforce identical safety semantics.
type Kernel struct {
	Airlock     *airlock.Airlock
	Concurrency *concurrency.Controller
	Leases      *lease.Manager
	Epochs      *epoch.Tracker
	// Log hears of locks that could not be given back. Nil is standard error.
	Log *slog.Logger
}

// New constructs a durable Kernel backed by store.Backend (SQLite WAL or PostgreSQL).
func New(be store.Backend, id *proof.Identity) *Kernel {
	if be != nil {
		return &Kernel{
			Airlock:     airlock.NewWithBackend(be),
			Concurrency: concurrency.NewControllerWithBackend(be),
			Leases:      lease.NewManagerWithBackend(id, be),
			Epochs:      epoch.NewTrackerWithBackend(be),
		}
	}
	al, _ := airlock.New("")
	return &Kernel{
		Airlock:     al,
		Concurrency: concurrency.NewController(),
		Leases:      lease.NewManager(id),
		Epochs:      epoch.NewTracker(),
	}
}

// MergePolicy combines global and per-target/per-action GuardPolicy (OR for booleans,
// local override for AmountField).
func MergePolicy(global, local *config.GuardPolicy) config.GuardPolicy {
	var out config.GuardPolicy
	if global != nil {
		out = *global
	}
	if local != nil {
		out.RequireLease = out.RequireLease || local.RequireLease
		out.RequireEpoch = out.RequireEpoch || local.RequireEpoch
		out.RequireFencing = out.RequireFencing || local.RequireFencing
		if local.LeaseResource != "" {
			out.LeaseResource = local.LeaseResource
		}
		if strings.TrimSpace(local.AmountField) != "" {
			out.AmountField = strings.TrimSpace(local.AmountField)
		}
		if strings.TrimSpace(local.CurrencyField) != "" {
			out.CurrencyField = local.CurrencyField
		}
		if strings.TrimSpace(local.TokenField) != "" {
			out.TokenField = local.TokenField
		}
	}
	if out.AmountField == "" {
		out.AmountField = "amount"
	}
	return out
}

// ApplyEffect hardens a merged GuardPolicy with the RFC-002 rules of an effect
// class: pivot operations always require a resource fence, defaulting to the
// operation itself when the caller supplies no explicit resource key.
func ApplyEffect(gp config.GuardPolicy, class config.EffectClass) config.GuardPolicy {
	if config.RulesFor(class).ForceFencing {
		gp.RequireFencing = true
		gp.DefaultResourceFence = true
	}
	return gp
}

// LockKey is the key under which a tenant's resource is locked and versioned.
// A key that already names a tenant is one the server authorized for a global
// operator.
func LockKey(tenant, resource string) string {
	if strings.HasPrefix(resource, tenancy.Prefix) {
		return resource
	}
	return tenancy.Scope(tenant, resource)
}

// PivotLockKey is the lock of a pivot operation, "" when resource is empty. A
// query string is left out: the caller could vary it to get another lock.
func PivotLockKey(resource string) string {
	resource = strings.TrimSpace(resource)
	if strings.HasPrefix(resource, "/") {
		resource, _, _ = strings.Cut(resource, "?")
	}
	if resource == "" {
		return ""
	}
	return PivotLockPrefix + resource
}

// ReservedLockKey reports whether a caller's resource key would name a lock
// that Seigo takes for itself, in its own tenant or in another one.
func ReservedLockKey(resource string) bool {
	if _, bare, ok := tenancy.Split(resource); ok {
		resource = bare
	}
	for _, p := range []string{gitfence.LockPrefix, CheckpointLockPrefix, PivotLockPrefix} {
		if strings.HasPrefix(resource, p) {
			return true
		}
	}
	return false
}

// PivotLockPrefix starts the locks that serialize the pivots of an operation.
const PivotLockPrefix = "effect:"

// CheckpointLockPrefix starts the locks that serialize checkpoint updates.
const CheckpointLockPrefix = "server/checkpoint/"

func (req Request) context() context.Context {
	if req.Context == nil {
		return context.Background()
	}
	return req.Context
}

// CheckQuarantine refuses a request whose agent, parent run, saga or own run
// is quarantined.
func (k *Kernel) CheckQuarantine(req Request) error {
	if err := k.Airlock.Check(req.context(), airlock.Subject{AgentID: req.AgentID, ParentRunID: req.ParentRunID, RunID: req.RunID, TxID: req.TxID}); err != nil {
		return fmt.Errorf("%w: %v", ErrQuarantined, err)
	}
	return nil
}

// CheckIdentityAndEpoch enforces Airlock quarantine and Checkpoint Epoch continuity
// BEFORE creating or replaying any run.
func (k *Kernel) CheckIdentityAndEpoch(req Request, gp config.GuardPolicy) error {
	if err := k.CheckQuarantine(req); err != nil {
		return err
	}
	if req.SessionID == "" {
		if gp.RequireEpoch {
			return fmt.Errorf("%w: checkpoint epoch required by policy (missing session_id/epoch)", ErrEpochRejected)
		}
		return nil
	}
	if req.Epoch == 0 {
		return fmt.Errorf("%w: epoch must be a positive integer when session_id is set", ErrInvalidGuardInput)
	}
	if err := k.Epochs.ValidateCall(req.context(), req.SessionID, req.Epoch, req.BranchID, req.ApprovalID); err != nil {
		return fmt.Errorf("%w: %v", ErrEpochRejected, err)
	}
	return nil
}

// CheckExecutionAndAcquire enforces Resource-Keyed Concurrency Fencing BEFORE
// charging Capability Leases (so a transient 409 conflict never burns lease call budget).
// Note: lease max_amount is enforced as a per-call ceiling, and max_total_amount over
// all calls.
func (k *Kernel) CheckExecutionAndAcquire(req Request, gp config.GuardPolicy, params map[string]any) (*concurrency.FenceToken, error) {
	tok, _, err := k.CheckExecutionWithRefund(req, gp, params)
	return tok, err
}

// CheckExecutionWithRefund does what CheckExecutionAndAcquire does. settle, never
// nil without an error, ends the charge of the lease: spent, or given back because
// this dispatch did not happen. Only the first call counts.
func (k *Kernel) CheckExecutionWithRefund(req Request, gp config.GuardPolicy, params map[string]any) (_ *concurrency.FenceToken, settle func(ctx context.Context, spent bool) error, _ error) {
	settle = func(context.Context, bool) error { return nil }
	// 1. Resource-Keyed Concurrency Control (Fencing) FIRST.
	fenceTok, held := req.Locks.take()
	if !held {
		var err error
		if fenceTok, err = k.acquireLocks(req, gp); err != nil {
			return nil, nil, err
		}
	}

	// 2. Monotonic Capability Leases (charged only after fencing succeeds).
	rawLease := strings.TrimSpace(req.RawLease)
	if rawLease == "" {
		if gp.RequireLease {
			k.dropFence(req.context(), fenceTok)
			return nil, nil, fmt.Errorf("%w: capability lease required by policy", ErrLeaseDenied)
		}
	} else {
		l, err := ParseLease(rawLease)
		if err != nil {
			k.dropFence(req.context(), fenceTok)
			return nil, nil, fmt.Errorf("%w: invalid lease: %v", ErrLeaseDenied, err)
		}
		// Never req.ResourceKey: the caller chooses it, so it may name a lock but
		// not what the call touches.
		resForLease := strings.TrimSpace(req.DefaultResource)
		if gp.LeaseResource != "" && l.LimitsResource() {
			if resForLease, err = DeriveResource(gp.LeaseResource, req.ActionName, params); err != nil {
				k.dropFence(req.context(), fenceTok)
				return nil, nil, fmt.Errorf("%w: %v", ErrLeaseDenied, err)
			}
		}
		cost, err := costOf(&l, req.ActionName, gp, params)
		if err != nil {
			k.dropFence(req.context(), fenceTok)
			return nil, nil, fmt.Errorf("%w: %v", ErrLeaseDenied, err)
		}
		hold := store.LeaseHold{Key: req.Budget, Holder: randomID("hold_")}
		if hold.Key == "" {
			hold.Key = hold.Holder
		}
		if err = k.Leases.Reserve(req.context(), &l, lease.AuthContext{
			Action:      req.ActionName,
			ResourceKey: resForLease,
			Method:      req.Method,
			Transport:   req.Transport,
			WorkloadID:  req.WorkloadID,
			Amount:      cost.amount,
			Currency:    cost.currency,
			Tokens:      cost.tokens,
		}, hold); err != nil {
			k.dropFence(req.context(), fenceTok)
			return nil, nil, fmt.Errorf("%w: %v", ErrLeaseDenied, err)
		}
		settle = func(ctx context.Context, spent bool) error { return k.Leases.Settle(ctx, hold, spent) }
	}

	return fenceTok, settle, nil
}

// RecordProvenance persists the provenance DAG edge in Airlock.
func (k *Kernel) RecordProvenance(runID string, req Request) error {
	if req.AgentID == "" && req.ParentRunID == "" && req.TxID == "" {
		return nil
	}
	return k.Airlock.RecordProvenance(req.context(), runID, req.AgentID, req.ParentRunID, req.TxID)
}

// CommitFence commits an acquired fencing token and propagates any persistence/expiry error.
func (k *Kernel) CommitFence(ctx context.Context, tok *concurrency.FenceToken) error {
	if tok == nil {
		return nil
	}
	_, err := k.Concurrency.Commit(ctx, *tok)
	return errors.Join(err, k.CommitFence(ctx, tok.Narrower))
}

// AbortFence releases an acquired fencing token on clean failure.
func (k *Kernel) AbortFence(ctx context.Context, tok *concurrency.FenceToken) error {
	if tok == nil {
		return nil
	}
	return errors.Join(k.Concurrency.Abort(ctx, *tok), k.AbortFence(ctx, tok.Narrower))
}

// dropFence gives back the locks of a call that is refused. If the store does not
// take them, they stay until they expire: the refusal is the same, but the next call
// waits, so the operator is told.
func (k *Kernel) dropFence(ctx context.Context, tok *concurrency.FenceToken) {
	ctx, cancel := store.Detached(ctx)
	defer cancel()
	if err := k.AbortFence(ctx, tok); err != nil {
		logging.Or(k.Log).Warn("a lock of a refused call could not be given back", "resource", tok.ResourceKey, "error", err)
	}
}

// RenewFence extends an active fencing token's expiration during long dispatches.
func (k *Kernel) RenewFence(ctx context.Context, tok *concurrency.FenceToken, ttl time.Duration) error {
	if tok == nil {
		return nil
	}
	return errors.Join(k.Concurrency.Renew(ctx, *tok, ttl), k.RenewFence(ctx, tok.Narrower, ttl))
}

// PersistToInputs stores guard metadata on a RunRecord's Inputs map so approved or
// absent-retried dispatches re-enforce the exact same guards (never passing nil!).
func PersistToInputs(inputs map[string]string, req Request) {
	if inputs == nil {
		return
	}
	if req.AgentID != "" {
		inputs["_guard_agent_id"] = req.AgentID
	}
	if req.ParentRunID != "" {
		inputs["_guard_parent_run_id"] = req.ParentRunID
	}
	if req.TxID != "" {
		inputs["_guard_tx_id"] = req.TxID
	}
	if req.SessionID != "" {
		inputs["_guard_session_id"] = req.SessionID
		inputs["_guard_epoch"] = strconv.FormatUint(req.Epoch, 10)
	}
	if req.BranchID != "" {
		inputs["_guard_branch_id"] = req.BranchID
	}
	if req.ApprovalID != "" {
		inputs["_guard_approval_id"] = req.ApprovalID
	}
	if req.RawLease != "" {
		inputs["_guard_lease"] = req.RawLease
	}
	if req.DefaultResource != "" {
		inputs["_guard_default_resource"] = req.DefaultResource
	}
	if req.ResourceKey != "" {
		inputs["_guard_resource_key"] = req.ResourceKey
		inputs["_guard_expected_version"] = strconv.FormatUint(req.ExpectedVersion, 10)
	}
	if req.LockTTL > 0 {
		inputs["_guard_lock_ttl_ms"] = strconv.FormatInt(req.LockTTL.Milliseconds(), 10)
	}
}

// RestoreFromRun reconstructs the guard.Request of a persisted run. Leases and
// the fence of a pivot effect are checked against the default resource, so it
// has to be the one of the first admission. legacyResource stands in for it in
// runs from before it was stored.
func RestoreFromRun(run store.RunRecord, legacyResource, ownerID string) Request {
	inputs := run.Inputs
	req := Request{
		RunID:           run.ID,
		ActionName:      run.ActionName,
		DefaultResource: legacyResource,
		OwnerID:         ownerID,
		Tenant:          run.TenantID,
	}
	if inputs == nil {
		return req
	}
	if res := inputs["_guard_default_resource"]; res != "" {
		req.DefaultResource = res
	}
	req.AgentID = inputs["_guard_agent_id"]
	if req.AgentID == "" {
		req.AgentID = inputs["_seigo_submitter"]
	}
	req.ParentRunID = inputs["_guard_parent_run_id"]
	req.TxID = inputs["_guard_tx_id"]
	req.SessionID = inputs["_guard_session_id"]
	if v, err := strconv.ParseUint(inputs["_guard_epoch"], 10, 64); err == nil {
		req.Epoch = v
	}
	req.BranchID = inputs["_guard_branch_id"]
	req.ApprovalID = inputs["_guard_approval_id"]
	req.RawLease = inputs["_guard_lease"]
	req.ResourceKey = inputs["_guard_resource_key"]
	if v, err := strconv.ParseUint(inputs["_guard_expected_version"], 10, 64); err == nil {
		req.ExpectedVersion = v
	}
	if ms, err := strconv.ParseInt(inputs["_guard_lock_ttl_ms"], 10, 64); err == nil && ms > 0 {
		req.LockTTL = time.Duration(ms) * time.Millisecond
	}
	return req
}

// ParseLease decodes a raw JSON or base64-encoded JSON Lease.
func ParseLease(raw string) (lease.Lease, error) {
	var l lease.Lease
	if strings.HasPrefix(raw, "{") {
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			return lease.Lease{}, err
		}
		return l, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(raw)
		if err != nil {
			return lease.Lease{}, err
		}
	}
	if err := json.Unmarshal(decoded, &l); err != nil {
		return lease.Lease{}, err
	}
	return l, nil
}

// cost is what a call states about its price.
type cost struct {
	amount   *model.Decimal
	currency string
	tokens   *int64
}

// costOf reads from the parameters what l limits. A name that is also in the query
// string is refused: the target may read the other one.
func costOf(l *lease.Lease, action string, gp config.GuardPolicy, params map[string]any) (c cost, err error) {
	amountField, currencyField, tokenField := gp.AmountField, policy.CurrencyFieldOr(gp.CurrencyField), strings.TrimSpace(gp.TokenField)
	if amountField == "" {
		amountField = "amount"
	}
	if tokenField == "" {
		tokenField = "max_tokens"
	}
	if c.amount, err = ExtractAmountStrict(params, amountField); err != nil {
		return cost{}, err
	}
	for field, limited := range map[string]bool{amountField: l.LimitsAmount(), currencyField: l.Currency != "", tokenField: l.MaxTotalTokens != 0} {
		if limited && queryNames(action, field) {
			return cost{}, fmt.Errorf("the query string also states %q, and the lease limits it", field)
		}
	}
	if l.Currency != "" {
		if c.currency, err = policy.CurrencyOf(params, currencyField); err != nil {
			return cost{}, err
		}
	}
	if l.MaxTotalTokens != 0 {
		tokens, err := ExtractAmountStrict(params, tokenField)
		if err != nil {
			return cost{}, err
		}
		if tokens != nil {
			n, err := strconv.ParseInt(tokens.String(), 10, 64)
			if err != nil {
				return cost{}, fmt.Errorf("the number of tokens in %q is no whole number: %s", tokenField, tokens)
			}
			c.tokens = &n
		}
	}
	return c, nil
}

// queryNames reports whether the request of an HTTP action
// ("http:<target>:<method>:<path>?<query>") names field in its query string.
// The target may read the amount there instead of in the body. A query that
// cannot be parsed counts as naming it.
func queryNames(action, field string) bool {
	_, query, ok := strings.Cut(action, "?")
	if !ok || !strings.HasPrefix(action, "http:") {
		return false
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return true
	}
	last := field[strings.LastIndex(field, ".")+1:]
	for name := range q {
		if strings.EqualFold(name, field) || strings.EqualFold(name, last) {
			return true
		}
	}
	return false
}

// ExtractAmountStrict looks up amountField (supports dot-notation like "payment.amount")
// and fails closed if a literal dotted key shadows a nested path or if the value is
// non-numeric, NaN, Inf, or negative. It never rounds. An absent field gives nil, which a lease
// that limits the amount refuses.
func ExtractAmountStrict(params map[string]any, amountField string) (*model.Decimal, error) {
	if params == nil {
		return nil, nil
	}
	if amountField == "" {
		amountField = "amount"
	}
	v, ok, err := policy.LookupFieldStrict(params, amountField)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	d, valid := policy.StrictDecimal(v)
	if !valid {
		return nil, fmt.Errorf("unparsable or non-finite amount field %q: %v", amountField, v)
	}
	if d.Sign() < 0 {
		return nil, fmt.Errorf("negative amount field %q: %v", amountField, d)
	}
	return &d, nil
}

// Renewal is what a LeaseRenewer keeps up while a call is on its way: the dispatch
// lease of a run and, if there is one, the lock of its resource.
type Renewal struct {
	Store      store.Backend
	RunID      string
	Owner      string
	Generation int64
	// TTL is how long each renewal lasts, and Every how often the lease is looked at.
	// Every is a third of TTL when it is not set.
	TTL, Every time.Duration
	// Until is when the lease ends that the claim stored, on the monotonic clock of this
	// process. The zero value is TTL from now.
	Until  time.Time
	Now    func() time.Time // nil is the clock of the machine; only SQLite uses it
	Kernel *Kernel
	Fence  *concurrency.FenceToken
	// Lost is called when the claim or the lock is lost, so that the caller can stop
	// the call.
	Lost func()
}

// renewTime bounds one renewal. One that failed is tried again after retryRenewal.
const (
	renewTime    = 2 * time.Second
	retryRenewal = time.Second
)

// StartLeaseRenewer renews in the background until stop is called. An error of the
// store is no renewal: Lost is called when the time of the last lease that is known to
// be stored has passed, whatever the store does meanwhile.
func StartLeaseRenewer(ctx context.Context, r Renewal) (stop func()) {
	leased := r.Store != nil && r.Owner != "" && r.Generation > 0
	fenced := r.Kernel != nil && r.Fence != nil
	if !leased && !fenced {
		return func() {}
	}
	if r.TTL <= 0 {
		r.TTL = 30 * time.Second
	}
	if r.Every <= 0 {
		r.Every = r.TTL / 3
	}
	if fenced && r.Fence.TTL > 0 {
		r.Every = min(r.Every, r.Fence.TTL/3)
	}
	r.Every = min(max(r.Every, 50*time.Millisecond), 10*time.Second)
	if r.Now == nil {
		r.Now = time.Now
	}
	if r.Lost == nil {
		r.Lost = func() {}
	}
	if r.Until.IsZero() {
		r.Until = time.Now().Add(r.TTL)
	}
	renewCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	lost := sync.OnceFunc(func() {
		if renewCtx.Err() == nil {
			r.Lost()
		}
	})
	done := make(chan struct{})
	// Beside the loop, because a renewal can hang.
	var end *time.Timer
	if leased {
		end = time.AfterFunc(time.Until(r.Until), lost)
	}
	go func() {
		defer close(done)
		next := time.NewTimer(r.Every)
		defer next.Stop()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-next.C:
			}
			next.Reset(r.Every)
			if leased {
				begun := time.Now()
				rCtx, rCancel := context.WithTimeout(renewCtx, renewTime)
				left, renewed, err := r.Store.RenewDispatchLease(rCtx, store.Renew{RunID: r.RunID, Owner: r.Owner, Generation: r.Generation, For: r.TTL, Now: r.Now()})
				rCancel()
				if err == nil && !renewed {
					lost()
					return
				}
				if err != nil {
					next.Reset(min(r.Every, retryRenewal))
				} else {
					r.Until = begun.Add(left)
					end.Reset(time.Until(r.Until))
				}
			}
			if fenced && r.Kernel.RenewFence(renewCtx, r.Fence, r.TTL) != nil {
				lost()
				return
			}
		}
	}()
	return func() {
		cancel()
		<-done
		if end != nil {
			end.Stop()
		}
	}
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
