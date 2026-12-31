package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// BuildProof constructs the self-contained, offline-verifiable Proof Bundle for a Run.
func (e *Engine) BuildProof(ctx context.Context, runID string) (*proof.Bundle, error) {
	run, err := e.GetRun(ctx, runID)
	if err != nil {
		return nil, err
	}
	events, err := e.Store.ListEvents(ctx, run.ID)
	if err != nil {
		return nil, err
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("run %s has no signed events", run.ID)
	}

	bundle := BundleOf(*run, events)
	bundle.GeneratedAt, bundle.KeyID, bundle.PublicKeyPEM = e.nowUTC(), e.Identity.KeyID, e.Identity.PublicPEM
	return &bundle, nil
}

// BundleOf puts a run and its events, of which there is at least one, into a bundle. It
// does not say who signed it, and when it was made.
func BundleOf(run store.RunRecord, events []proof.Event) proof.Bundle {
	return proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		Run: proof.RunSummary{
			RunID:                     run.ID,
			ActionName:                proof.RedactTextSecrets(run.ActionName),
			IdempotencyKey:            run.IdempotencyKey,
			State:                     run.State,
			InputHash:                 run.InputHash,
			RedactedInputs:            proof.RedactInputs(run.Inputs),
			ExitCode:                  run.ExitCode,
			ReconciliationDisposition: run.ReconciliationDisposition,
			ReconciliationReason:      proof.RedactTextSecrets(run.ReconciliationReason),
			ReconciliationActor:       run.ReconciliationActor,
			ReconciledAt:              run.ReconciledAt,
			CreatedAt:                 run.CreatedAt,
			UpdatedAt:                 run.UpdatedAt,
		},
		RootHash: events[len(events)-1].EventHash,
		Claims:   buildClaims(run, events),
		Events:   events,
	}
}

func buildClaims(run store.RunRecord, events []proof.Event) proof.ClaimBoundary {
	c := proof.ClaimBoundary{
		Authorized:            "Not recorded",
		Dispatched:            "Not dispatched",
		TargetReported:        "No target report recorded",
		IndependentlyVerified: "No independent verification check ran",
		Uncertain:             "None",
		Reconciled:            "Not required",
		ExternalWorldNotice:   "Ed25519 signatures and hash links establish integrity and provenance of Seigo-observed events; they do not cryptographically prove external-world correctness or exactly-once side effects.",
	}
	for _, ev := range events {
		switch ev.EventType {
		case proof.EventAuthorized:
			c.Authorized = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventApproved:
			c.Authorized = fmt.Sprintf("%s; %s (%s)", c.Authorized, ev.Summary, ev.TimestampUTC)
		case proof.EventDispatched:
			c.Dispatched = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventTargetReported:
			c.TargetReported = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventIndependentlyVerified:
			c.IndependentlyVerified = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventVerificationFailed:
			c.IndependentlyVerified = fmt.Sprintf("FAILED: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventUncertain:
			c.Uncertain = fmt.Sprintf("%s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventProbeConfirmedCommitted:
			c.IndependentlyVerified = fmt.Sprintf("PROBE COMMITTED: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventProbeConfirmedAbsent:
			c.IndependentlyVerified = fmt.Sprintf("PROBE ABSENT: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventProbeInconclusive:
			c.IndependentlyVerified = fmt.Sprintf("PROBE INCONCLUSIVE: %s (%s)", ev.Summary, ev.TimestampUTC)
		case proof.EventReconciled:
			if strings.HasPrefix(run.ReconciliationActor, "caller:") {
				c.Reconciled = fmt.Sprintf("Settled as %q by %s at %s: %s (assertion of the caller that carried it out)",
					run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciledAt, run.ReconciliationReason)
			} else if strings.HasPrefix(run.ReconciliationActor, "seigo-auto:") {
				c.Reconciled = fmt.Sprintf("Auto-reconciled disposition=%q by %s at %s: %s",
					run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciledAt, run.ReconciliationReason)
			} else {
				c.Reconciled = fmt.Sprintf("Human disposition=%q by %s at %s: %s (operator assertion, not cryptographic proof of external state)",
					run.ReconciliationDisposition, run.ReconciliationActor, run.ReconciledAt, run.ReconciliationReason)
			}
		}
	}
	if run.State == StateUncertain {
		c.Reconciled = "REQUIRED: the run is UNCERTAIN and blind replay is blocked until human reconciliation"
	}
	return c
}
