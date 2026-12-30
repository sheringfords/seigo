package store_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

var answers = map[string]string{
	"text":              `{"ok":true}`,
	"none":              "",
	"text with letters": "sch\u00f6n \U0001F600\n",
	"looks like base64": "aGVsbG8=",
	"NUL":               "a\x00b",
	"NUL alone":         "\x00",
	"gzip":              "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff",
	"PDF":               "%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj",
	"half a letter":     "sch\xc3",
	"every byte": string(func() (all []byte) {
		for i := range 256 {
			all = append(all, byte(i))
		}
		return bytes.Repeat(all, 100)
	}()),
}

func signer(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func event(id, kind, summary string) proof.Event {
	return proof.Event{RunID: id, ActionName: "pay", IdempotencyKey: "key-" + id, EventType: kind, Actor: "test", Summary: summary,
		TimestampUTC: time.Now().UTC().Format(time.RFC3339Nano), Details: map[string]any{"said": summary, "list": []any{summary, 1}}}
}

func use(run store.RunRecord, at time.Time) store.DispatchUse {
	return store.DispatchUse{RunID: run.ID, Owner: run.DispatchOwner, Generation: run.DispatchGeneration, Operation: run.ActionName, Resource: run.InputHash, Now: at}
}

// What a target answers is stored byte by byte, on each path that stores it, and what
// quotes it cannot keep it from being stored.
func TestAnswerOfAnyBytes(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), signer(t)
		n := 0
		for name, answer := range answers {
			n++
			settled := limited(t, be, "settled-"+string(rune('a'+n)), time.Now(), 0, time.Minute)
			settled.State, settled.TargetOutput, settled.VerifyOutput, settled.ErrorSummary = store.StateReported, answer, answer, answer
			if err := be.CompleteWithEvents(ctx, id, "one", 1, settled, event(settled.ID, proof.EventTargetReported, answer)); err != nil {
				t.Fatalf("%s: %v", name, err)
			}

			late := limited(t, be, "late-"+string(rune('a'+n)), time.Now(), 0, time.Minute)
			if ok, err := be.TransitionWithEvent(ctx, id, late.ID, store.StateDispatched, store.StateUncertain, answer, late.UpdatedAt, event(late.ID, proof.EventUncertain, answer)); err != nil || !ok {
				t.Fatalf("%s: %v %v", name, ok, err)
			}
			code := 200
			late.ExitCode, late.TargetOutput = &code, answer
			late.ReconciliationDisposition, late.ReconciliationReason, late.ReconciliationActor, late.ReconciledAt = store.DispositionSucceeded, "came late", "seigo", late.UpdatedAt
			if ok, err := be.AutoReconcile(ctx, id, late, event(late.ID, proof.EventTargetReported, answer), event(late.ID, proof.EventReconciled, answer)); err != nil || !ok {
				t.Fatalf("%s: %v %v", name, ok, err)
			}

			for _, runID := range []string{settled.ID, late.ID} {
				got := stored(t, be, runID)
				if got.TargetOutput != answer || got.Malformed != nil || got.TargetOutputEncoding != "" {
					t.Errorf("%s: %s holds %q", name, runID, got.TargetOutput)
				}
				if strings.ContainsRune(got.ErrorSummary+got.VerifyOutput, 0) {
					t.Errorf("%s: a NUL in a text for people", name)
				}
				events, err := be.ListEvents(ctx, runID)
				if err != nil {
					t.Fatal(err)
				}
				b := proof.Bundle{SchemaVersion: proof.SchemaVersion, KeyID: id.KeyID, RootHash: events[len(events)-1].EventHash, Events: events}
				b.Run.RunID, b.Run.ActionName, b.Run.IdempotencyKey = runID, got.ActionName, got.IdempotencyKey
				if _, err := proof.VerifyBundleWithKeys(b, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}); err != nil {
					t.Errorf("%s: the evidence does not verify: %v", name, err)
				}
			}
			if got := stored(t, be, late.ID); got.ExitCode == nil || *got.ExitCode != 200 || got.State != store.StateReconciled {
				t.Errorf("%s: %+v", name, got)
			}
		}
		runs, err := be.ListRuns(ctx, 100)
		if err != nil || len(runs) != 2*len(answers) {
			t.Fatalf("%d runs, %v", len(runs), err)
		}
		for _, r := range runs {
			if r.Malformed != nil {
				t.Errorf("%s: %v", r.ID, r.Malformed)
			}
		}
	})
}

func TestOutputEncoding(t *testing.T) {
	for name, answer := range answers {
		text, encoding := store.EncodeOutput(answer)
		if raw, err := json.Marshal(text); err != nil || strings.Contains(text, "\x00") {
			t.Errorf("%s: no text: %v", name, err)
		} else {
			var again string
			if err := json.Unmarshal(raw, &again); err != nil || again != text {
				t.Errorf("%s does not survive JSON", name)
			}
		}
		if (encoding == "") != (text == answer) {
			t.Errorf("%s has the encoding %q", name, encoding)
		}
		if got, err := store.DecodeOutput(text, encoding); err != nil || got != answer {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for _, bad := range [][2]string{{"%", store.OutputBase64}, {"x", "rot13"}} {
		if _, err := store.DecodeOutput(bad[0], bad[1]); !errors.Is(err, store.ErrMalformedRun) {
			t.Errorf("%v: %v", bad, err)
		}
	}
}

// The lease begins and ends by the clock of PostgreSQL. A server whose own clock is an
// hour behind or ahead gives the same lease, cannot send after its end, and cannot take
// one that lasts. With SQLite there is one machine and so one clock, the caller's.
func TestLeaseHasTheClockOfTheDatabase(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), signer(t)
		_, one := be.(*store.Store)
		for _, skew := range []time.Duration{-time.Hour, 0, time.Hour} {
			clock := func() time.Time { return time.Now().Add(skew) }
			suffix := skew.String()
			run := limited(t, be, "skewed"+suffix, clock(), 0, 30*time.Second)
			want := 30 * time.Second
			if one {
				want += skew
			}
			if got := time.Until(expiry(t, run)); !near(got, want) {
				t.Errorf("clock %s off: the lease lasts %s, want %s", skew, got, want)
			}

			// Another server whose clock is an hour ahead does not end it.
			ahead := store.Recovery{RunID: run.ID, Owner: "one", Generation: 1, Now: clock(), UpdatedAt: run.UpdatedAt,
				Sent:   store.Verdict{State: store.StateUncertain, Why: "sent", Event: event(run.ID, proof.EventUncertain, "sent")},
				Unsent: store.Verdict{State: store.StateFailed, Why: "unsent", Event: event(run.ID, proof.EventFailed, "unsent")}}
			if !one {
				ahead.Now = clock().Add(time.Hour)
			}
			if _, ok, err := be.RecoverDispatch(ctx, id, ahead); ok || err != nil {
				t.Errorf("clock %s off: a lease that lasts was ended: %v", skew, err)
			}

			store.AgeClaim(t, be, run.ID, 31*time.Second)
			behind := clock()
			if !one {
				behind = behind.Add(-time.Hour)
			}
			if _, ok, err := be.RenewDispatchLease(ctx, store.Renew{RunID: run.ID, Owner: "one", Generation: 1, For: time.Minute, Now: behind}); ok || err != nil {
				t.Errorf("clock %s off: a lease that is over was renewed: %v", skew, err)
			}
			if _, err := be.RecordHeartbeat(ctx, store.Heartbeat{RunID: run.ID, Owner: "one", Generation: 1, Now: behind}); !errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("clock %s off: a heartbeat after the lease: %v", skew, err)
			}
			err := be.UseDispatch(ctx, id, use(run, behind), event(run.ID, proof.EventDispatched, "sent"))
			if !errors.Is(err, store.ErrLeaseOver) || errors.Is(err, store.ErrLeaseLost) {
				t.Errorf("clock %s off: the claim is used after its lease: %v", skew, err)
			}
			if v, ok, err := be.RecoverDispatch(ctx, id, ahead); !ok || err != nil || v.State != store.StateFailed {
				t.Errorf("clock %s off: the claim stays: %+v %v", skew, v, err)
			}
		}
	})
}

// A claim that was never used sent nothing. The store decides that under the lock of
// the run, whatever the caller has read before.
func TestRecoveryAsksWhetherTheClaimWasUsed(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, id := context.Background(), open(), signer(t)
		for name, c := range map[string]struct {
			used, over, gone bool
			owner            string
			want             string
		}{
			"unused":              {over: true, owner: "one", want: store.StateFailed},
			"used":                {used: true, over: true, owner: "one", want: store.StateUncertain},
			"gone-unused":         {gone: true, owner: "one", want: store.StateFailed},
			"gone-used":           {used: true, gone: true, owner: "one", want: store.StateUncertain},
			"held":                {owner: "one", want: store.StateDispatched},
			"held-used":           {used: true, owner: "one", want: store.StateDispatched},
			"claimed-by-somebody": {over: true, owner: "two", want: store.StateDispatched},
		} {
			run := limited(t, be, name, time.Now(), 0, 30*time.Second)
			if c.used {
				if err := be.UseDispatch(ctx, id, use(run, time.Now()), event(name, proof.EventDispatched, "sent")); err != nil {
					t.Fatal(err)
				}
			}
			if c.over {
				store.AgeClaim(t, be, name, time.Minute)
			}
			v, ok, err := be.RecoverDispatch(ctx, id, store.Recovery{RunID: name, Owner: c.owner, Generation: 1, Gone: c.gone, Now: time.Now(), UpdatedAt: run.UpdatedAt,
				Sent:   store.Verdict{State: store.StateUncertain, Why: "sent", Event: event(name, proof.EventUncertain, "sent")},
				Unsent: store.Verdict{State: store.StateFailed, Why: "unsent", Event: event(name, proof.EventFailed, "unsent")}})
			got := stored(t, be, name)
			if err != nil || got.State != c.want || ok != (c.want != store.StateDispatched) || ok && v.State != c.want {
				t.Errorf("%s: %s, %+v %v %v, want %s", name, got.State, v, ok, err, c.want)
			}
			events, err := be.ListEvents(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			last := map[string]string{store.StateFailed: "unsent", store.StateUncertain: "sent"}[c.want]
			if last != "" && (got.ErrorSummary != last || got.DispatchOwner != "" || got.LeaseExpiresAt != "" || events[len(events)-1].Summary != last) {
				t.Errorf("%s: %+v with %+v", name, got, events)
			}
		}
	})
}

// A process that recovers and the holder that wakes up race for the claim. Either the
// call is sent and the run says so, or it is not sent and has failed.
func TestUseAndRecoveryExcludeEachOther(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		ctx, be, other, id := context.Background(), open(), open(), signer(t)
		for i := range 20 {
			name := "race-" + string(rune('a'+i))
			run := limited(t, be, name, time.Now(), 0, time.Minute)
			used := make(chan error, 1)
			go func() {
				used <- be.UseDispatch(ctx, id, use(run, time.Now()), event(name, proof.EventDispatched, "sent"))
			}()
			v, ok, err := other.RecoverDispatch(ctx, id, store.Recovery{RunID: name, Owner: "one", Generation: 1, Gone: true, Now: time.Now(), UpdatedAt: run.UpdatedAt,
				Sent:   store.Verdict{State: store.StateUncertain, Why: "sent", Event: event(name, proof.EventUncertain, "sent")},
				Unsent: store.Verdict{State: store.StateFailed, Why: "unsent", Event: event(name, proof.EventFailed, "unsent")}})
			if err != nil || !ok {
				t.Fatalf("%v %v", ok, err)
			}
			if sent := <-used == nil; sent != (v.State == store.StateUncertain) {
				t.Fatalf("the call was sent: %v, and the run is %s", sent, v.State)
			}
		}
	})
}

// Where a claim was made is stored with its PID, because that alone means nothing in
// another container.
func TestClaimSaysWhoseProcessItIs(t *testing.T) {
	if store.ProcessSpace() == "" {
		t.Error("this machine has no name for its processes")
	}
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		run := limited(t, open(), "r", time.Now(), 0, time.Minute)
		if run.DispatchPID != os.Getpid() || run.DispatchHost != store.ProcessSpace() {
			t.Errorf("pid %d of %q", run.DispatchPID, run.DispatchHost)
		}
	})
}
