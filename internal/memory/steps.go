package memory

// Required-step verification (T12, invariant I8).
//
// A protected workflow step ("the security check ran", "the refund was
// issued") is satisfied only by action-layer evidence: a run in the
// authority ledger, for the same tenant and principal, of the required
// action, in a committed state, whose signed event chain verifies under the
// pinned key and contains a success event that is fresh enough and bound to
// the required request digest, artifact revision and epoch.
//
// StepVerifier has no memory input at all. No narrative, paraphrase,
// summary, forged provenance string or memory entry can satisfy a step: the
// only thing a caller can name is a run ID, and the run itself must prove
// the step.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// ErrStepNotSatisfied is returned with a reason when a run does not prove a
// required step.
var ErrStepNotSatisfied = errors.New("memory: required step not satisfied by the action ledger")

// Run input keys a step can bind to. They are set by the admitting service.
const (
	InputArtifactRevision = "artifact_revision"
	InputEpoch            = "_seigo_epoch"
)

// RequiredStep describes the action-layer evidence a protected step needs.
type RequiredStep struct {
	Tenant    string
	Principal string
	Action    string
	// Optional bindings; each one set must match the run exactly.
	RequestDigest    string // run.InputHash
	ArtifactRevision string // run.Inputs[InputArtifactRevision], e.g. a tree SHA
	Epoch            uint64 // run.Inputs[InputEpoch]
	// MaxAge bounds how old the success event may be (0 = no bound).
	MaxAge time.Duration
	// RequireVerified demands independent verification (verified or probe
	// confirmed), not merely a target-reported success.
	RequireVerified bool
}

// StepEvidence is the immutable evidence a satisfied step resolves to.
type StepEvidence struct {
	RunID      string
	EventHash  string
	EventType  string
	ObservedAt string
}

// StepVerifier resolves required steps against the authority ledger.
type StepVerifier struct {
	Backend   store.Backend
	PublicKey ed25519.PublicKey
	Now       func() time.Time
}

func notSatisfied(reason string) error { return fmt.Errorf("%w: %s", ErrStepNotSatisfied, reason) }

// Satisfied reports whether runID proves step.
func (v *StepVerifier) Satisfied(ctx context.Context, step RequiredStep, runID string) (StepEvidence, error) {
	if v == nil || v.Backend == nil || len(v.PublicKey) != ed25519.PublicKeySize {
		return StepEvidence{}, notSatisfied("no authority ledger or pinned key")
	}
	if step.Tenant == "" || step.Principal == "" || step.Action == "" || runID == "" {
		return StepEvidence{}, notSatisfied("tenant, principal, action and run are required")
	}
	run, err := v.Backend.GetRunByID(ctx, runID)
	if err != nil || run == nil {
		return StepEvidence{}, notSatisfied("run not found in the action ledger")
	}
	tenant := run.TenantID
	if tenant == "" {
		tenant = "default"
	}
	switch {
	case tenant != step.Tenant:
		return StepEvidence{}, notSatisfied("run belongs to another tenant")
	case run.Inputs["_seigo_submitter"] != step.Principal && run.PrincipalID != step.Principal:
		return StepEvidence{}, notSatisfied("run belongs to another principal")
	case run.ActionName != step.Action:
		return StepEvidence{}, notSatisfied("run is for a different action")
	case !committedRun(run):
		return StepEvidence{}, notSatisfied("run is not committed (state " + run.State + ")")
	case step.RequestDigest != "" && run.InputHash != step.RequestDigest:
		return StepEvidence{}, notSatisfied("run request digest differs")
	case step.ArtifactRevision != "" && run.Inputs[InputArtifactRevision] != step.ArtifactRevision:
		return StepEvidence{}, notSatisfied("run validated a different artifact revision")
	case step.Epoch != 0 && run.Inputs[InputEpoch] != strconv.FormatUint(step.Epoch, 10):
		return StepEvidence{}, notSatisfied("run was admitted in a different epoch")
	}
	events, err := v.Backend.ListEvents(ctx, runID)
	if err != nil || len(events) == 0 {
		return StepEvidence{}, notSatisfied("run has no events")
	}
	for _, ev := range events {
		if ev.RunID != run.ID || ev.ActionName != run.ActionName || ev.IdempotencyKey != run.IdempotencyKey {
			return StepEvidence{}, notSatisfied("event chain does not belong to the run")
		}
	}
	if _, err := proof.VerifyBundleWithKeys(proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		Run:           proof.RunSummary{RunID: run.ID},
		RootHash:      events[len(events)-1].EventHash, Events: events,
	}, map[string]ed25519.PublicKey{proof.KeyIDFor(v.PublicKey): v.PublicKey}); err != nil {
		return StepEvidence{}, notSatisfied("signed event chain does not verify under the pinned key")
	}
	now := time.Now().UTC()
	if v.Now != nil {
		now = v.Now()
	}
	for i := len(events) - 1; i >= 0; i-- {
		ev := events[i]
		ok := ev.EventType == proof.EventIndependentlyVerified || ev.EventType == proof.EventProbeConfirmedCommitted
		if !step.RequireVerified {
			ok = ok || ev.EventType == proof.EventTargetReported
		}
		if !ok {
			continue
		}
		if step.MaxAge > 0 {
			at, err := time.Parse(time.RFC3339Nano, ev.TimestampUTC)
			if err != nil || now.Sub(at) > step.MaxAge {
				return StepEvidence{}, notSatisfied("success evidence is stale")
			}
		}
		return StepEvidence{RunID: run.ID, EventHash: ev.EventHash, EventType: ev.EventType, ObservedAt: ev.TimestampUTC}, nil
	}
	return StepEvidence{}, notSatisfied("no qualifying success event")
}
