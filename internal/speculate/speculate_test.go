package speculate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
)

func cacheKey() CacheKey {
	return CacheKey{Principal: "principal-a", DescriptorHash: strings.Repeat("a", 64), SessionID: "session", Epoch: 2, Tenant: "t", ToolVersion: "v1"}
}

func TestCacheIsolationTTLAndCopies(t *testing.T) {
	now := time.Unix(100, 0)
	c := NewCache(CacheOptions{TTL: time.Second, MaxEntries: 2, Now: func() time.Time { return now }})
	k := cacheKey()
	value := []byte("read result")
	if err := c.Put(k, protocol.EffectReadOnly, value); err != nil {
		t.Fatal(err)
	}
	value[0] = 'X'
	got, ok := c.Get(k)
	if !ok || string(got) != "read result" {
		t.Fatal(string(got), ok)
	}
	got[0] = 'X'
	got, ok = c.Get(k)
	if !ok || string(got) != "read result" {
		t.Fatal("shared cache bytes")
	}
	for _, change := range []func(*CacheKey){func(k *CacheKey) { k.Principal = "other" }, func(k *CacheKey) { k.DescriptorHash = strings.Repeat("b", 64) }, func(k *CacheKey) { k.SessionID = "other" }, func(k *CacheKey) { k.Epoch++ }} {
		other := k
		change(&other)
		if _, ok = c.Get(other); ok {
			t.Fatal("cache scope leak")
		}
	}
	now = now.Add(time.Second)
	if _, ok = c.Get(k); ok {
		t.Fatal("TTL boundary must expire")
	}
	if err := c.Put(k, protocol.EffectReadOnly, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok = c.Get(k); !ok {
		t.Fatal("nil read result is a cache hit")
	}
}

func TestCacheMutationRejectionAndBounds(t *testing.T) {
	c := NewCache(CacheOptions{MaxEntries: 2, MaxValueBytes: 3})
	k := cacheKey()
	for _, effect := range []protocol.EffectClass{protocol.EffectIdempotent, protocol.EffectCompensatable, protocol.EffectIrreversible, protocol.EffectUnknown, "", "invented"} {
		if err := c.Put(k, effect, []byte("x")); !errors.Is(err, ErrMutationNotCacheable) {
			t.Fatal(effect, err)
		}
	}
	if err := c.Put(k, protocol.EffectReadOnly, []byte("long")); !errors.Is(err, ErrValueTooLarge) {
		t.Fatal(err)
	}
	bad := k
	bad.DescriptorHash = "invalid"
	if err := c.Put(bad, protocol.EffectReadOnly, nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		next := k
		next.Epoch += uint64(i)
		if err := c.Put(next, protocol.EffectReadOnly, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := c.Get(k); ok {
		t.Fatal("oldest entry not evicted")
	}
	k.Epoch++
	if _, ok := c.Get(k); !ok {
		t.Fatal("wrong eviction")
	}
}

func TestCacheInvalidationFencesLateFills(t *testing.T) {
	c := NewCache(CacheOptions{})
	k := cacheKey()
	other := k
	other.SessionID = "other"
	for _, key := range []CacheKey{k, other} {
		if err := c.Put(key, protocol.EffectReadOnly, []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	c.InvalidateEpoch(k.SessionID, k.Epoch)
	if _, ok := c.Get(k); ok {
		t.Fatal("invalid epoch still cached")
	}
	if err := c.Put(k, protocol.EffectReadOnly, nil); !errors.Is(err, ErrInvalidated) {
		t.Fatal("late fill", err)
	}
	if _, ok := c.Get(other); !ok {
		t.Fatal("unrelated session invalidated")
	}
	k.Epoch++
	if err := c.Put(k, protocol.EffectReadOnly, []byte("new")); err != nil {
		t.Fatal(err)
	}
	c.InvalidateEpoch(k.SessionID, 1) // never regress a fence.
	c.InvalidateSession(k.SessionID)
	if _, ok := c.Get(k); ok {
		t.Fatal("retired session still cached")
	}
	k.Epoch++
	if err := c.Put(k, protocol.EffectReadOnly, nil); !errors.Is(err, ErrInvalidated) {
		t.Fatal(err)
	}
}

func TestCacheConcurrentInvalidation(t *testing.T) {
	c := NewCache(CacheOptions{})
	k := cacheKey()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 30; j++ {
				err := c.Put(k, protocol.EffectReadOnly, []byte("x"))
				if err != nil && !errors.Is(err, ErrInvalidated) {
					t.Error(err)
				}
				c.Get(k)
			}
		}()
	}
	c.InvalidateEpoch(k.SessionID, k.Epoch)
	wg.Wait()
	if _, ok := c.Get(k); ok {
		t.Fatal("late cache fill survived invalidation")
	}
}

func TestWaitHeaders(t *testing.T) {
	for _, tc := range []struct {
		state  string
		effect protocol.EffectClass
		class  WaitClass
	}{
		{"PENDING", protocol.EffectReadOnly, WaitFastFenced},
		{"DISPATCHED", protocol.EffectIdempotent, WaitFastFenced},
		{"UNCERTAIN", protocol.EffectReadOnly, WaitReconciling},
		{"COMPENSATION_UNCERTAIN", protocol.EffectCompensatable, WaitReconciling},
		{"AWAITING_APPROVAL", protocol.EffectReadOnly, WaitHumanApprovalLong},
		{"PENDING", protocol.EffectIrreversible, WaitHumanApprovalLong},
		{"unrecognized", protocol.EffectReadOnly, WaitHumanApprovalLong},
		{"VERIFIED", protocol.EffectIrreversible, WaitFastFenced},
	} {
		hint := ClassifyWait(tc.state, tc.effect, 1200)
		if hint.Class != tc.class {
			t.Fatal(tc, hint)
		}
		h := http.Header{HeaderWaitClass: []string{"old", "older"}}
		ApplyWaitHeaders(h, hint)
		if h.Get(HeaderWaitClass) != string(tc.class) || h.Get(HeaderEstWaitMs) != "1200" || len(h.Values(HeaderWaitClass)) != 1 {
			t.Fatal(h)
		}
	}
	h := http.Header{}
	ApplyWaitHeaders(h, WaitHint{WaitClass("bad\r\nheader"), -1})
	if h.Get(HeaderWaitClass) != "human_approval_long" || h.Get(HeaderEstWaitMs) != "0" {
		t.Fatal(h)
	}
	ApplyWaitHeaders(nil, WaitHint{})
	if ClassifyWait("UNCERTAIN", protocol.EffectReadOnly, -1).EstWaitMs != 0 {
		t.Fatal("negative estimate")
	}
}

func identity(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func request() BranchRequest {
	return BranchRequest{Principal: "principal-a", SessionID: "session", Epoch: 2, Descriptor: map[string]any{"tool": "mutate", "arguments": map[string]any{"n": 1}}, Effect: protocol.EffectIrreversible}
}

func branchResult(t *testing.T, id *proof.Identity, req BranchRequest, state string) BranchResult {
	t.Helper()
	result := []byte(`{"operation":"recorded"}`)
	sum := sha256.Sum256(result)
	ev, err := id.SignEvent(proof.Event{Seq: 1, RunID: "run", ActionName: "mutate", IdempotencyKey: "key", EventType: proof.EventTargetReported, Summary: "target reported result", TimestampUTC: "2026-01-01T00:00:00Z", Details: map[string]any{ResultHashDetail: hex.EncodeToString(sum[:]), PrincipalDetail: req.Principal, "large_number": json.Number("9007199254740993")}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := protocol.ExportReceipt(id, protocol.ReceiptInput{Run: proof.RunSummary{RunID: "run", ActionName: "mutate", IdempotencyKey: "key", State: state}, Context: protocol.ReceiptContext{SessionID: req.SessionID, Epoch: req.Epoch, BranchID: "winner"}, Descriptor: req.Descriptor, EffectClass: req.Effect, Events: []proof.Event{ev}})
	if err != nil {
		t.Fatal(err)
	}
	return BranchResult{r, result}
}

func TestBranchDeduplicationAndImmutableSharedResult(t *testing.T) {
	id := identity(t)
	req := request()
	out := branchResult(t, id, req, "REPORTED_SUCCESS")
	d := NewBranchDeduplicator(id, 10)
	var calls atomic.Int32
	start := make(chan struct{})
	release := make(chan struct{})
	execute := func(context.Context) (BranchResult, error) { calls.Add(1); close(start); <-release; return out, nil }
	const branches = 32
	results := make(chan BranchResult, branches)
	errs := make(chan error, branches)
	var wg sync.WaitGroup
	for i := 0; i < branches; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := req
			if i%2 == 1 {
				r.Descriptor = map[string]any{"arguments": map[string]any{"n": 1.0}, "tool": "mutate"}
			}
			result, err := d.Do(context.Background(), r, execute)
			if err != nil {
				errs <- err
				return
			}
			results <- result
		}(i)
	}
	<-start
	close(release)
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("mutation executed %d times", calls.Load())
	}
	count := 0
	for got := range results {
		count++
		if got.Receipt.ReceiptHash != out.Receipt.ReceiptHash || !bytes.Equal(got.Result, out.Result) || got.Receipt.Context.BranchID != "winner" {
			t.Fatal("branches did not share exact receipt/result")
		}
		if number, ok := got.Receipt.Events[0].Details["large_number"].(json.Number); !ok || number.String() != "9007199254740993" {
			t.Fatal("signed integer changed during sharing")
		}
		got.Receipt.Events[0].Details[PrincipalDetail] = "changed"
		got.Receipt.Run.State = "FAILED"
		got.Result[0] = 'X'
	}
	if count != branches {
		t.Fatalf("results: %d", count)
	}
	out.Result[0] = 'X'
	out.Receipt.Events[0].Summary = "changed"
	got, err := d.Do(context.Background(), req, execute)
	if err != nil || got.Result[0] == 'X' || got.Receipt.Events[0].Summary == "changed" {
		t.Fatal("shared mutable result", err)
	}
}

func TestBranchAbortAndUncertaintyNeverReplay(t *testing.T) {
	id := identity(t)
	req := request()
	for _, state := range []string{"UNCERTAIN", "FAILED", "DISPATCHED", "RECONCILED"} {
		t.Run(state, func(t *testing.T) {
			d := NewBranchDeduplicator(id, 10)
			out := branchResult(t, id, req, state)
			calls := 0
			execute := func(context.Context) (BranchResult, error) { calls++; return out, nil }
			want := ErrBranchAborted
			if state == "UNCERTAIN" {
				want = ErrUncertain
			}
			for i := 0; i < 3; i++ {
				if _, err := d.Do(context.Background(), req, execute); !errors.Is(err, want) {
					t.Fatal(err)
				}
			}
			if calls != 1 {
				t.Fatal("aborted mutation replayed", calls)
			}
		})
	}
	for _, panicWinner := range []bool{false, true} {
		d := NewBranchDeduplicator(id, 10)
		calls := 0
		execute := func(context.Context) (BranchResult, error) {
			calls++
			if panicWinner {
				panic("failure")
			}
			return BranchResult{}, fmt.Errorf("target failed")
		}
		for i := 0; i < 2; i++ {
			if _, err := d.Do(context.Background(), req, execute); !errors.Is(err, ErrBranchAborted) {
				t.Fatal(err)
			}
		}
		if calls != 1 {
			t.Fatal(calls)
		}
	}
}

func TestBranchReceiptBinding(t *testing.T) {
	id := identity(t)
	req := request()
	otherID := identity(t)
	for _, tc := range []struct {
		name   string
		change func(*BranchResult)
	}{
		{"unsigned result", func(out *BranchResult) { out.Result = []byte("fabricated") }},
		{"wrong descriptor", func(out *BranchResult) { out.Receipt.DescriptorHash = strings.Repeat("a", 64) }},
		{"tampered chain", func(out *BranchResult) { out.Receipt.Events[0].Summary = "forged" }},
		{"foreign key", func(out *BranchResult) { *out = branchResult(t, otherID, req, "VERIFIED") }},
		{"wrong session", func(out *BranchResult) { r := req; r.SessionID = "other"; *out = branchResult(t, id, r, "VERIFIED") }},
		{"wrong principal", func(out *BranchResult) { r := req; r.Principal = "other"; *out = branchResult(t, id, r, "VERIFIED") }},
		{"wrong epoch", func(out *BranchResult) { r := req; r.Epoch++; *out = branchResult(t, id, r, "VERIFIED") }},
		{"wrong effect", func(out *BranchResult) {
			r := req
			r.Effect = protocol.EffectIdempotent
			*out = branchResult(t, id, r, "VERIFIED")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewBranchDeduplicator(id, 10)
			out := branchResult(t, id, req, "VERIFIED")
			tc.change(&out)
			calls := 0
			for i := 0; i < 2; i++ {
				if _, err := d.Do(context.Background(), req, func(context.Context) (BranchResult, error) { calls++; return out, nil }); !errors.Is(err, ErrUnverifiedResult) {
					t.Fatal(err)
				}
			}
			if calls != 1 {
				t.Fatal("unverified mutation replayed")
			}
		})
	}
}

func TestBranchCancellationAndCapacity(t *testing.T) {
	id := identity(t)
	req := request()
	out := branchResult(t, id, req, "VERIFIED")
	d := NewBranchDeduplicator(id, 1)
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := d.Do(context.Background(), req, func(context.Context) (BranchResult, error) { close(started); <-release; return out, nil })
		done <- err
	}()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.Do(ctx, req, func(context.Context) (BranchResult, error) { t.Error("canceled waiter elected"); return out, nil }); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	other := req
	other.Epoch++
	if _, err := d.Do(context.Background(), other, func(context.Context) (BranchResult, error) { t.Error("capacity ignored"); return out, nil }); !errors.Is(err, ErrDedupCapacity) {
		t.Fatal(err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	changed := req
	changed.Effect = protocol.EffectIdempotent
	if _, err := d.Do(context.Background(), changed, func(context.Context) (BranchResult, error) { t.Error("effect mismatch replayed"); return out, nil }); !errors.Is(err, ErrEffectMismatch) {
		t.Fatal(err)
	}
	// Canceling a winner retains the failure instead of re-electing another branch.
	d = NewBranchDeduplicator(id, 1)
	ctx, cancel = context.WithCancel(context.Background())
	calls := 0
	_, err := d.Do(ctx, req, func(context.Context) (BranchResult, error) { calls++; cancel(); return out, nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	_, err = d.Do(context.Background(), req, func(context.Context) (BranchResult, error) { calls++; return out, nil })
	if !errors.Is(err, ErrBranchAborted) || calls != 1 {
		t.Fatal(err, calls)
	}
}

func TestBranchNoTrustAnchorDoesNotExecute(t *testing.T) {
	d := NewBranchDeduplicator(nil, 1)
	if _, err := d.Do(context.Background(), request(), func(context.Context) (BranchResult, error) {
		t.Error("executed without trust anchor")
		return BranchResult{}, nil
	}); !errors.Is(err, ErrUnverifiedResult) {
		t.Fatal(err)
	}
}

func TestWaitingBranchCancellationDoesNotCancelWinner(t *testing.T) {
	id := identity(t)
	req := request()
	out := branchResult(t, id, req, "VERIFIED")
	d := NewBranchDeduplicator(id, 1)
	started, release := make(chan struct{}), make(chan struct{})
	winner := make(chan error, 1)
	go func() {
		_, err := d.Do(context.Background(), req, func(ctx context.Context) (BranchResult, error) {
			close(started)
			<-release
			if err := ctx.Err(); err != nil {
				return BranchResult{}, err
			}
			return out, nil
		})
		winner <- err
	}()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	waiter := make(chan error, 1)
	go func() {
		_, err := d.Do(ctx, req, func(context.Context) (BranchResult, error) {
			t.Error("waiter was elected while a winner existed")
			return BranchResult{}, nil
		})
		waiter <- err
	}()
	cancel()
	if err := <-waiter; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	if err := <-winner; err != nil {
		t.Fatal("waiter canceled winner", err)
	}
}

func TestParallelBranchesShareUncertainty(t *testing.T) {
	id := identity(t)
	req := request()
	out := branchResult(t, id, req, "UNCERTAIN")
	d := NewBranchDeduplicator(id, 1)
	var calls atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := d.Do(context.Background(), req, func(context.Context) (BranchResult, error) {
				calls.Add(1)
				return out, nil
			})
			if !errors.Is(err, ErrUncertain) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("uncertain mutation replayed", calls.Load())
	}
}

func TestCachePrincipalScopedInvalidation(t *testing.T) {
	c := NewCache(CacheOptions{})
	a := cacheKey()
	b := a
	b.Principal = "principal-b"
	for _, k := range []CacheKey{a, b} {
		if err := c.Put(k, protocol.EffectReadOnly, []byte("result")); err != nil {
			t.Fatal(err)
		}
	}
	c.InvalidatePrincipalEpoch("", a.SessionID, a.Epoch)
	c.InvalidatePrincipalSession("", a.SessionID)
	if _, ok := c.Get(a); !ok {
		t.Fatal("empty principal invalidated another principal")
	}
	c.InvalidatePrincipalEpoch(a.Principal, a.SessionID, a.Epoch)
	if _, ok := c.Get(a); ok {
		t.Fatal("principal epoch still cached")
	}
	if _, ok := c.Get(b); !ok {
		t.Fatal("another principal's cache evicted")
	}
	if err := c.Put(a, protocol.EffectReadOnly, nil); !errors.Is(err, ErrInvalidated) {
		t.Fatal(err)
	}
	if err := c.Put(b, protocol.EffectReadOnly, nil); err != nil {
		t.Fatal(err)
	}
	a.Epoch++
	if err := c.Put(a, protocol.EffectReadOnly, nil); err != nil {
		t.Fatal(err)
	}
	c.InvalidatePrincipalSession(a.Principal, a.SessionID)
	if _, ok := c.Get(a); ok {
		t.Fatal("principal session still cached")
	}
	if _, ok := c.Get(b); !ok {
		t.Fatal("another principal's session evicted")
	}
	if err := c.Put(b, protocol.EffectReadOnly, nil); err != nil {
		t.Fatal(err)
	}
	a.Epoch++
	if err := c.Put(a, protocol.EffectReadOnly, nil); !errors.Is(err, ErrInvalidated) {
		t.Fatal(err)
	}
}

func TestBranchDeduplicatorEvictsTerminalLRUAndExpiresUncertainty(t *testing.T) {
	id := identity(t)
	now := time.Unix(100, 0)
	d := NewBranchDeduplicatorWithOptions(id, BranchDeduplicatorOptions{MaxEntries: 2, TTL: time.Minute, Now: func() time.Time { return now }})
	run := func(ep uint64, state string) error {
		req := request()
		req.Epoch = ep
		out := branchResult(t, id, req, state)
		_, err := d.Do(context.Background(), req, func(context.Context) (BranchResult, error) { return out, nil })
		return err
	}
	if err := run(1, "VERIFIED"); err != nil {
		t.Fatal(err)
	}
	if err := run(2, "VERIFIED"); err != nil {
		t.Fatal(err)
	}
	if err := run(1, "VERIFIED"); err != nil {
		t.Fatal(err)
	} // refresh LRU
	if err := run(3, "VERIFIED"); err != nil {
		t.Fatal(err)
	}
	for key := range d.flights {
		if key.Epoch == 2 {
			t.Fatal("least recently used terminal entry retained")
		}
	}
	for ep := uint64(4); ep < 270; ep++ {
		if err := run(ep, "VERIFIED"); err != nil {
			t.Fatalf("coordinator permanently filled: %v", err)
		}
	}
	if len(d.flights) != 2 {
		t.Fatal("unbounded flights")
	}
	d = NewBranchDeduplicatorWithOptions(id, BranchDeduplicatorOptions{MaxEntries: 1, TTL: time.Minute, Now: func() time.Time { return now }})
	if err := run(1, "UNCERTAIN"); !errors.Is(err, ErrUncertain) {
		t.Fatal(err)
	}
	now = now.Add(time.Minute - time.Nanosecond)
	if err := run(2, "VERIFIED"); !errors.Is(err, ErrDedupCapacity) {
		t.Fatal("unexpired uncertainty evicted", err)
	}
	now = now.Add(time.Nanosecond)
	if err := run(2, "VERIFIED"); err != nil {
		t.Fatal("expired uncertainty blocked new work", err)
	}
}

func TestBranchDeduplicatorTTLProtectsActiveFlight(t *testing.T) {
	id := identity(t)
	req := request()
	out := branchResult(t, id, req, "VERIFIED")
	var tick atomic.Int64
	d := NewBranchDeduplicatorWithOptions(id, BranchDeduplicatorOptions{MaxEntries: 1, TTL: time.Second, Now: func() time.Time { return time.Unix(tick.Load(), 0) }})
	started, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := d.Do(context.Background(), req, func(context.Context) (BranchResult, error) { close(started); <-release; return out, nil })
		done <- err
	}()
	<-started
	tick.Store(100)
	other := req
	other.Epoch++
	_, err := d.Do(context.Background(), other, func(context.Context) (BranchResult, error) {
		t.Error("active flight evicted")
		return BranchResult{}, nil
	})
	close(release)
	if !errors.Is(err, ErrDedupCapacity) {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
