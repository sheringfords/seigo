package speculate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
)

var (
	ErrBranchAborted    = errors.New("speculate: winning branch aborted; mutation must not be replayed")
	ErrUncertain        = errors.New("speculate: winning mutation is UNCERTAIN; reconciliation required")
	ErrUnverifiedResult = errors.New("speculate: result lacks a matching verified receipt")
	ErrDedupCapacity    = errors.New("speculate: branch coordinator full; refusing unsafe eviction")
	ErrEffectMismatch   = errors.New("speculate: effect classification changed for the same mutation")
)

// ResultHashDetail is the signed event detail binding the raw result bytes.
const ResultHashDetail = "speculative_result_sha256"

// PrincipalDetail binds receipt sharing to the authenticated mutation owner.
const PrincipalDetail = "speculative_principal"

type BranchRequest struct {
	Principal string
	SessionID string
	Epoch     uint64
	// Descriptor must include the entire canonical mutation intent, including
	// target, tool, arguments and logical operation identity for repeatable tasks.
	Descriptor any
	Effect     protocol.EffectClass
}

type BranchResult struct {
	Receipt *protocol.ExecutionReceiptBundle
	Result  []byte
}

type flight struct {
	done      chan struct{}
	effect    protocol.EffectClass
	receipt   []byte
	result    []byte
	err       error
	completed bool
	terminal  bool
	expires   time.Time
	order     uint64
}

// BranchDeduplicator shares results within a bounded retention window. Durable
// execution keys must protect evictions, restarts and other coordinators. It is
// not a durable lock; active flights are never evicted.
type BranchDeduplicator struct {
	mu         sync.Mutex
	keys       map[string]ed25519.PublicKey
	maxEntries int
	flights    map[CacheKey]*flight
	ttl        time.Duration
	now        func() time.Time
	order      uint64
}

type BranchDeduplicatorOptions struct {
	MaxEntries int
	TTL        time.Duration
	Now        func() time.Time
}

func NewBranchDeduplicator(identity *proof.Identity, maxEntries int) *BranchDeduplicator {
	return NewBranchDeduplicatorWithOptions(identity, BranchDeduplicatorOptions{MaxEntries: maxEntries})
}

func NewBranchDeduplicatorWithOptions(identity *proof.Identity, opts BranchDeduplicatorOptions) *BranchDeduplicator {
	if opts.MaxEntries <= 0 {
		opts.MaxEntries = 256
	}
	if opts.TTL <= 0 {
		opts.TTL = 5 * time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	d := &BranchDeduplicator{maxEntries: opts.MaxEntries, ttl: opts.TTL, now: opts.Now, flights: map[CacheKey]*flight{}, keys: map[string]ed25519.PublicKey{}}
	if identity != nil && len(identity.PublicKey) == ed25519.PublicKeySize {
		pub := append(ed25519.PublicKey(nil), identity.PublicKey...)
		d.keys[proof.KeyIDFor(pub)] = pub
	}
	return d
}

// Do elects one callback and lets other trajectories await its immutable result.
// A waiting branch may cancel without canceling the winner. Canceling the winner,
// panics, failed receipts, and UNCERTAIN are retained until TTL expiry; only
// completed terminal results may be evicted earlier under capacity pressure.
// The callback MUST use Seigo's durable execution/idempotency path, enforce
// principal ownership, and respect its context; it must not blindly call a target.
func (d *BranchDeduplicator) Do(ctx context.Context, req BranchRequest, execute func(context.Context) (BranchResult, error)) (BranchResult, error) {
	if err := ctx.Err(); err != nil {
		return BranchResult{}, err
	}
	if !req.Effect.Valid() || req.Effect == protocol.EffectReadOnly || execute == nil {
		return BranchResult{}, ErrEffectMismatch
	}
	if req.Descriptor == nil {
		return BranchResult{}, ErrInvalidKey
	}
	hash, err := protocol.DescriptorHash(req.Descriptor)
	if err != nil {
		return BranchResult{}, ErrInvalidKey
	}
	// The descriptor already carries the full canonical mutation intent
	// (target, tool, arguments, operation identity); the branch key is a
	// dedupe identity, not an observational cache key.
	key := CacheKey{Principal: req.Principal, DescriptorHash: hash, SessionID: req.SessionID, Epoch: req.Epoch, Tenant: "branch-dedup", ToolVersion: "descriptor"}
	if !key.valid() {
		return BranchResult{}, ErrInvalidKey
	}
	d.mu.Lock()
	now := d.now()
	for k, old := range d.flights {
		if old.completed && !now.Before(old.expires) {
			delete(d.flights, k)
		}
	}
	f, exists := d.flights[key]
	if exists && f.effect != req.Effect {
		d.mu.Unlock()
		return BranchResult{}, ErrEffectMismatch
	}
	if !exists {
		if len(d.keys) == 0 {
			d.mu.Unlock()
			return BranchResult{}, ErrUnverifiedResult
		}
		if len(d.flights) >= d.maxEntries {
			var victim CacheKey
			var oldest *flight
			for k, old := range d.flights {
				if old.completed && old.terminal && (oldest == nil || old.order < oldest.order) {
					victim, oldest = k, old
				}
			}
			if oldest == nil {
				d.mu.Unlock()
				return BranchResult{}, ErrDedupCapacity
			}
			delete(d.flights, victim)
		}
		f = &flight{done: make(chan struct{}), effect: req.Effect}
		d.flights[key] = f
	}
	d.order++
	f.order = d.order
	d.mu.Unlock()
	if !exists {
		// Completion always closes done, including a panic in the callback.
		func() {
			defer func() {
				if recover() != nil {
					f.err = ErrBranchAborted
				}
				d.mu.Lock()
				f.completed = true
				f.expires = d.now().Add(d.ttl)
				close(f.done)
				d.mu.Unlock()
			}()
			out, execErr := execute(ctx)
			if execErr != nil {
				f.err = errors.Join(ErrBranchAborted, execErr)
				return
			}
			if err := ctx.Err(); err != nil {
				f.err = errors.Join(ErrBranchAborted, err)
				return
			}
			f.receipt, f.result, f.terminal, f.err = d.verify(key, req.Effect, out)
		}()
	}
	select {
	case <-ctx.Done():
		return BranchResult{}, ctx.Err()
	case <-f.done:
		if f.err != nil {
			return BranchResult{}, f.err
		}
		receipt, err := decodeReceipt(f.receipt)
		if err != nil {
			return BranchResult{}, ErrUnverifiedResult
		}
		return BranchResult{receipt, append([]byte(nil), f.result...)}, nil
	}
}

func decodeReceipt(raw []byte) (*protocol.ExecutionReceiptBundle, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	// Signed event details may contain integers outside float64's exact range.
	dec.UseNumber()
	var r protocol.ExecutionReceiptBundle
	if err := dec.Decode(&r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (d *BranchDeduplicator) verify(key CacheKey, effect protocol.EffectClass, out BranchResult) ([]byte, []byte, bool, error) {
	if out.Receipt == nil || len(out.Result) > 1<<20 {
		return nil, nil, false, ErrUnverifiedResult
	}
	// Freeze nested maps/slices as well as the receipt pointer before verification.
	raw, err := json.Marshal(out.Receipt)
	if err != nil || len(raw) > 4<<20 {
		return nil, nil, false, ErrUnverifiedResult
	}
	r, err := decodeReceipt(raw)
	if err != nil {
		return nil, nil, false, ErrUnverifiedResult
	}
	result := append([]byte(nil), out.Result...)
	vr, err := protocol.VerifyReceipt(r, protocol.VerifyOptions{TrustedKeys: d.keys})
	if err != nil || vr.DescriptorHash != key.DescriptorHash || r.EffectClass != effect || r.Context.SessionID != key.SessionID || r.Context.Epoch != key.Epoch {
		return nil, nil, false, ErrUnverifiedResult
	}
	if r.Run.State == "UNCERTAIN" {
		return nil, nil, false, ErrUncertain
	}
	if !vr.Terminal || (r.Run.State != "VERIFIED" && r.Run.State != "REPORTED_SUCCESS") {
		return nil, nil, vr.Terminal, ErrBranchAborted
	}
	sum := sha256.Sum256(result)
	bound := false
	for _, ev := range r.Events {
		if digest, ok := ev.Details[ResultHashDetail].(string); ok && digest == hex.EncodeToString(sum[:]) && ev.Details[PrincipalDetail] == key.Principal {
			bound = true
			break
		}
	}
	if !bound {
		return nil, nil, false, ErrUnverifiedResult
	}
	return raw, result, true, nil
}
