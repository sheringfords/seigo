package admission

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// Approval of a call that the stdio proxy holds.
//
// The proxy cannot send a held call when it is approved: the client that asked
// is gone or waits for nothing. So the approval is a signed event on the run,
// and the next identical call finds it, passes every other check again and is
// sent once. Whoever may write the state directory can approve. This is a
// decision of the local user and no separation of duties: for that, run seigo
// serve, where the approver authenticates.

// ErrNotLocallyApprovable: the run is not a held call of the stdio proxy.
var ErrNotLocallyApprovable = errors.New("only a call that seigo proxy holds can be approved here")

// approvedEvent returns the approval of run, or nil. The event chain must
// verify with this installation's key, and the approval must name the input that
// the run has now.
func approvedEvent(ctx context.Context, be store.Backend, id *proof.Identity, run store.RunRecord) (*proof.Event, error) {
	events, err := be.ListEvents(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	var found *proof.Event
	for i, ev := range events {
		if h, _ := ev.Details["input_hash"].(string); ev.EventType == proof.EventApproved && h == run.InputHash && h != "" {
			found = &events[i]
		}
	}
	if found == nil {
		return nil, nil
	}
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, KeyID: id.KeyID, RootHash: events[len(events)-1].EventHash, Events: events}
	b.Run.RunID, b.Run.ActionName, b.Run.IdempotencyKey = run.ID, run.ActionName, run.IdempotencyKey
	if _, err := proof.VerifyBundleWithKeys(b, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}); err != nil {
		return nil, fmt.Errorf("the events of run %s do not verify: %w", run.ID, err)
	}
	return found, nil
}

// LocallyApproved reports whether a person approved the held run.
func LocallyApproved(ctx context.Context, be store.Backend, id *proof.Identity, run store.RunRecord) (bool, error) {
	ev, err := approvedEvent(ctx, be, id, run)
	return ev != nil, err
}

// HeldLocally returns the run if it is a call that the stdio proxy holds.
func HeldLocally(ctx context.Context, be store.Backend, runID string) (store.RunRecord, error) {
	run, err := be.GetRunByID(ctx, runID)
	if err != nil {
		return store.RunRecord{}, err
	}
	if !strings.HasPrefix(run.ActionName, "mcp:") || run.Inputs["tool"] == "" {
		return *run, ErrNotLocallyApprovable
	}
	if run.State != store.StateAwaitingApproval {
		return *run, fmt.Errorf("run %s is in state %s, not %s", run.ID, run.State, store.StateAwaitingApproval)
	}
	return *run, nil
}

// DenyLocal ends a call that the stdio proxy holds. It is final: the same call
// is refused from then on.
func DenyLocal(ctx context.Context, be store.Backend, id *proof.Identity, runID, actor, reason string) (store.RunRecord, error) {
	run, err := HeldLocally(ctx, be, runID)
	if err != nil {
		return run, err
	}
	if actor = strings.TrimSpace(actor); actor == "" {
		actor = "local-operator"
	}
	summary := "Denied by " + actor
	if reason = strings.TrimSpace(reason); reason != "" {
		summary += ": " + proof.RedactTextSecrets(reason)
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	ok, err := be.TransitionWithEvent(ctx, id, run.ID, store.StateAwaitingApproval, store.StateFailed, "approval denied", now, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventFailed, TimestampUTC: now, Actor: actor, Summary: summary,
	})
	if err == nil && !ok {
		err = fmt.Errorf("run %s no longer waits for approval", run.ID)
	}
	return run, err
}

// ApproveLocal records the approval of a call that the stdio proxy holds. It
// sends nothing. Approving twice changes nothing.
func ApproveLocal(ctx context.Context, be store.Backend, id *proof.Identity, runID, actor string) (store.RunRecord, error) {
	run, err := HeldLocally(ctx, be, runID)
	if err != nil {
		return run, err
	}
	if ev, err := approvedEvent(ctx, be, id, run); err != nil || ev != nil {
		return run, err
	}
	if actor = strings.TrimSpace(actor); actor == "" {
		actor = "local-operator"
	}
	_, err = be.AppendEvent(ctx, id, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventApproved, TimestampUTC: time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), Actor: actor,
		Summary: "Approved by " + actor + "; the next identical call is sent",
		Details: map[string]any{"input_hash": run.InputHash},
	})
	return run, err
}
