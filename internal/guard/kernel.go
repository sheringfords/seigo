package guard

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/lease"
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
}

// Kernel is the shared execution guard kernel invoked by CLI (engine), stdio MCP (proxy),
// and HTTP/HTTP-MCP (server) so all three transports enforce identical safety semantics.
type Kernel struct {
	Airlock     *airlock.Airlock
	Concurrency *concurrency.Controller
	Leases      *lease.Manager
	Epochs      *epoch.Tracker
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
	if err := k.Airlock.CheckContext(req.context(), airlock.Subject{AgentID: req.AgentID, ParentRunID: req.ParentRunID, RunID: req.RunID, TxID: req.TxID}); err != nil {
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
	if err := k.Epochs.ValidateCall(req.SessionID, req.Epoch, req.BranchID, req.ApprovalID); err != nil {
		return fmt.Errorf("%w: %v", ErrEpochRejected, err)
	}
	return nil
}

// CheckExecutionAndAcquire enforces Resource-Keyed Concurrency Fencing BEFORE
// charging Capability Leases (so a transient 409 conflict never burns lease call budget).
// Note: lease max_amount is enforced as a per-call ceiling.
func (k *Kernel) CheckExecutionAndAcquire(req Request, gp config.GuardPolicy, params map[string]any) (*concurrency.FenceToken, error) {
	tok, _, err := k.CheckExecutionWithRefund(req, gp, params)
	return tok, err
}

// CheckExecutionWithRefund does what CheckExecutionAndAcquire does. settle, never
// nil without an error, ends the charge of the lease: spent, or given back because
// this dispatch did not happen. Only the first call counts.
func (k *Kernel) CheckExecutionWithRefund(req Request, gp config.GuardPolicy, params map[string]any) (_ *concurrency.FenceToken, settle func(spent bool) error, _ error) {
	settle = func(bool) error { return nil }
	// 1. Resource-Keyed Concurrency Control (Fencing) FIRST.
	var fenceTok *concurrency.FenceToken
	callerKey, base := strings.TrimSpace(req.ResourceKey), ""
	if gp.DefaultResourceFence {
		// RFC-002: a pivot is serialized per operation, whatever key the caller
		// names. Its key is a second lock below this one, never a replacement:
		// two keys would otherwise be two independent fences for one effect.
		if base = PivotLockKey(req.DefaultResource); base == "" {
			return nil, nil, fmt.Errorf("%w: a pivot needs the resource of its operation", ErrResourceConflict)
		}
	}
	if callerKey == base {
		callerKey = ""
	}
	if ReservedLockKey(callerKey) {
		return nil, nil, fmt.Errorf("%w: the resource key is reserved for the server's own locks", ErrInvalidGuardInput)
	}
	if callerKey == "" && base == "" {
		if gp.RequireFencing {
			return nil, nil, fmt.Errorf("%w: resource_key fencing required by policy", ErrResourceConflict)
		}
	} else {
		ttl := req.LockTTL
		if ttl <= 0 {
			ttl = 30 * time.Second
		}
		if req.MinLockTTL > ttl {
			ttl = req.MinLockTTL
		}
		if ttl > concurrency.MaxLockTTL {
			ttl = concurrency.MaxLockTTL
		}
		holderRun := randomID("fence_")
		agent := req.AgentID
		if agent == "" {
			agent = req.OwnerID
		}
		// The expected version is that of the key the caller named.
		keys, versions := []string{callerKey}, []uint64{req.ExpectedVersion}
		if base != "" && callerKey != "" {
			keys, versions = []string{base, callerKey}, []uint64{0, req.ExpectedVersion}
		} else if base != "" {
			keys = []string{base}
		}
		for i, key := range keys {
			tok, err := k.Concurrency.AcquireContext(req.context(), LockKey(req.Tenant, key), holderRun, agent, versions[i], ttl)
			if err != nil {
				_ = k.AbortFence(fenceTok)
				return nil, nil, fmt.Errorf("%w: %v", ErrResourceConflict, err)
			}
			if fenceTok == nil {
				fenceTok = &tok
			} else {
				fenceTok.Narrower = &tok
			}
		}
	}

	// 2. Monotonic Capability Leases (charged only after fencing succeeds).
	rawLease := strings.TrimSpace(req.RawLease)
	if rawLease == "" {
		if gp.RequireLease {
			_ = k.AbortFence(fenceTok)
			return nil, nil, fmt.Errorf("%w: capability lease required by policy", ErrLeaseDenied)
		}
	} else {
		l, err := ParseLease(rawLease)
		if err != nil {
			_ = k.AbortFence(fenceTok)
			return nil, nil, fmt.Errorf("%w: invalid lease: %v", ErrLeaseDenied, err)
		}
		// Never req.ResourceKey: the caller chooses it, so it may name a lock but
		// not what the call touches.
		resForLease := strings.TrimSpace(req.DefaultResource)
		if gp.LeaseResource != "" && l.LimitsResource() {
			if resForLease, err = DeriveResource(gp.LeaseResource, req.ActionName, params); err != nil {
				_ = k.AbortFence(fenceTok)
				return nil, nil, fmt.Errorf("%w: %v", ErrLeaseDenied, err)
			}
		}
		amountField := gp.AmountField
		if amountField == "" {
			amountField = "amount"
		}
		amount, err := ExtractAmountStrict(params, amountField)
		if err != nil {
			_ = k.AbortFence(fenceTok)
			return nil, nil, fmt.Errorf("%w: %v", ErrLeaseDenied, err)
		}
		if l.LimitsAmount() && queryNames(req.ActionName, amountField) {
			_ = k.AbortFence(fenceTok)
			return nil, nil, fmt.Errorf("%w: the query string also states %q, and the lease limits it", ErrLeaseDenied, amountField)
		}
		hold := store.LeaseHold{Key: req.Budget, Holder: randomID("hold_")}
		if hold.Key == "" {
			hold.Key = hold.Holder
		}
		if err = k.Leases.ReserveContext(req.context(), &l, lease.AuthContext{
			Action:      req.ActionName,
			ResourceKey: resForLease,
			Method:      req.Method,
			Transport:   req.Transport,
			WorkloadID:  req.WorkloadID,
			Amount:      amount,
		}, hold); err != nil {
			_ = k.AbortFence(fenceTok)
			return nil, nil, fmt.Errorf("%w: %v", ErrLeaseDenied, err)
		}
		settle = func(spent bool) error { return k.Leases.Settle(hold, spent) }
	}

	return fenceTok, settle, nil
}

// RecordProvenance persists the provenance DAG edge in Airlock.
func (k *Kernel) RecordProvenance(runID string, req Request) error {
	if req.AgentID == "" && req.ParentRunID == "" && req.TxID == "" {
		return nil
	}
	return k.Airlock.RecordProvenanceContext(req.context(), runID, req.AgentID, req.ParentRunID, req.TxID)
}

// CommitFence commits an acquired fencing token and propagates any persistence/expiry error.
func (k *Kernel) CommitFence(tok *concurrency.FenceToken) error {
	if tok == nil {
		return nil
	}
	_, err := k.Concurrency.Commit(*tok)
	return errors.Join(err, k.CommitFence(tok.Narrower))
}

// AbortFence releases an acquired fencing token on clean failure.
func (k *Kernel) AbortFence(tok *concurrency.FenceToken) error {
	if tok == nil {
		return nil
	}
	return errors.Join(k.Concurrency.Abort(*tok), k.AbortFence(tok.Narrower))
}

// RenewFence extends an active fencing token's expiration during long dispatches.
func (k *Kernel) RenewFence(tok *concurrency.FenceToken, ttl time.Duration) error {
	if tok == nil {
		return nil
	}
	return errors.Join(k.Concurrency.Renew(*tok, ttl), k.RenewFence(tok.Narrower, ttl))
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
// non-numeric, NaN, Inf, or negative. An absent field gives nil, which a lease
// that limits the amount refuses.
func ExtractAmountStrict(params map[string]any, amountField string) (*float64, error) {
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
	f, valid := policy.StrictFloat(v)
	if !valid {
		return nil, fmt.Errorf("unparsable or non-finite amount field %q: %v", amountField, v)
	}
	if f < 0 {
		return nil, fmt.Errorf("negative amount field %q: %v", amountField, f)
	}
	return &f, nil
}

// StartLeaseRenewer starts a background goroutine that periodically calls
// RenewDispatchLease (and optionally renews an active fence token) until stop() is called.
func StartLeaseRenewer(ctx context.Context, be store.Backend, runID, ownerID string, generation int64, leaseTTL time.Duration) func() {
	return StartLeaseRenewerWithFence(ctx, be, runID, ownerID, generation, leaseTTL, nil, nil, nil)
}

// StartLeaseRenewerWithFence renews both the dispatch lease and an optional fencing token.
// If RenewDispatchLease reports lease loss (!renewed), onLeaseLost (if non-nil) is called
// so the caller can cancel the in-flight execution context.
func StartLeaseRenewerWithFence(
	ctx context.Context,
	be store.Backend,
	runID, ownerID string,
	generation int64,
	leaseTTL time.Duration,
	kernel *Kernel,
	fenceTok *concurrency.FenceToken,
	onLeaseLost func(),
) func() {
	if (be == nil || ownerID == "" || generation <= 0) && (kernel == nil || fenceTok == nil) {
		return func() {}
	}
	if leaseTTL <= 0 {
		leaseTTL = 30 * time.Second
	}
	interval := leaseTTL / 3
	if fenceTok != nil && fenceTok.TTL > 0 {
		interval = min(interval, fenceTok.TTL/3)
	}
	if interval < 50*time.Millisecond {
		interval = 50 * time.Millisecond
	}
	if interval > 10*time.Second {
		interval = 10 * time.Second
	}
	renewCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-renewCtx.Done():
				return
			case <-ticker.C:
				if be != nil && ownerID != "" && generation > 0 {
					rCtx, rCancel := context.WithTimeout(renewCtx, 2*time.Second)
					now := time.Now().UTC()
					renewed, err := be.RenewDispatchLease(
						rCtx, runID, ownerID, generation,
						now.Add(leaseTTL).Format(time.RFC3339Nano),
						now.Format("2006-01-02T15:04:05.000000Z"),
					)
					rCancel()
					if err == nil && !renewed {
						if onLeaseLost != nil {
							onLeaseLost()
						}
						return
					}
				}
				if kernel != nil && fenceTok != nil {
					if err := kernel.RenewFence(fenceTok, leaseTTL); err != nil {
						if onLeaseLost != nil {
							onLeaseLost()
						}
						return
					}
				}
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
