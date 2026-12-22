package epoch

// Epoch abandonment that preserves the world's changed state (T12, I2/I8).
//
// Abandoning a memory epoch is one authority transaction per session: the
// abandoned epoch's pre-egress intents are cancelled, every egress-admitted
// but unsettled intent is recorded as outstanding (a paused actor may still
// send it), unconsumed approvals bound to the abandoned epoch are
// invalidated, consumed approvals stay consumed, and the successor epoch is
// activated. Egress admission checks the same record in its own transaction,
// so the race between abandonment and egress always has exactly one recorded
// outcome per intent. Receipts and attempt history live in the action ledger
// and are never touched here.
//
// Only a principal listed in Authorities may abandon an epoch; a memory
// writer cannot grant itself that authority.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// KV is the transactional key-value subset of store.Backend.
type KV interface {
	GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error)
	UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error
}

// AbandonNamespace is the kv_state namespace of abandonment ledgers.
const AbandonNamespace = "epoch_abandonment"

var (
	ErrNoEpochAuthority = errors.New("epoch: principal lacks epoch authority")
	ErrEpochAbandoned   = errors.New("epoch: intent's epoch was abandoned before egress admission; not dispatched")
	ErrNotCurrentEpoch  = errors.New("epoch: not the session's current epoch")
	ErrIntentPhase      = errors.New("epoch: intent is not in the required phase")
	ErrApprovalUnusable = errors.New("epoch: approval is consumed, invalidated or bound to another epoch")
)

// IntentPhase is the lifecycle of one admitted business intent attempt.
type IntentPhase string

const (
	PhasePending        IntentPhase = "pending"         // admitted, not yet handed to egress
	PhaseEgressAdmitted IntentPhase = "egress_admitted" // may be in flight
	PhaseCancelled      IntentPhase = "cancelled"       // abandoned before egress; never sent
	PhaseSettled        IntentPhase = "settled"         // observed or reconciled
)

// IntentRecord is the ledger entry for one intent.
type IntentRecord struct {
	ID         string      `json:"id"`
	Epoch      uint64      `json:"epoch"`
	ApprovalID string      `json:"approval_id,omitempty"`
	Phase      IntentPhase `json:"phase"`
	// Order is the ledger sequence of the last phase change.
	Order uint64 `json:"order"`
}

// ApprovalRecord tracks one epoch-bound approval.
type ApprovalRecord struct {
	ID          string `json:"id"`
	Epoch       uint64 `json:"epoch"`
	Consumed    bool   `json:"consumed"`
	ConsumedBy  string `json:"consumed_by,omitempty"`
	Invalidated bool   `json:"invalidated"`
}

// Abandonment is the durable record of one abandonment.
type Abandonment struct {
	Abandoned            uint64   `json:"abandoned"`
	Successor            uint64   `json:"successor"`
	Checkpoint           string   `json:"checkpoint"`
	Actor                string   `json:"actor"`
	Reason               string   `json:"reason"`
	CancelledIntents     []string `json:"cancelled_intents"`
	Outstanding          []string `json:"outstanding"`
	InvalidatedApprovals []string `json:"invalidated_approvals"`
	PreservedConsumed    []string `json:"preserved_consumed_approvals"`
	Order                uint64   `json:"order"`
	At                   string   `json:"at"`
}

// SessionLedger is the per-session authority record.
type SessionLedger struct {
	Current      uint64                     `json:"current"`
	Abandoned    []uint64                   `json:"abandoned"`
	Intents      map[string]*IntentRecord   `json:"intents"`
	Approvals    map[string]*ApprovalRecord `json:"approvals"`
	Abandonments []Abandonment              `json:"abandonments"`
	Seq          uint64                     `json:"seq"`
}

// Coordinator owns abandonment ledgers.
type Coordinator struct {
	KV          KV
	Authorities []string
	Now         func() time.Time
}

func (c *Coordinator) now() string {
	if c.Now != nil {
		return c.Now().UTC().Format(time.RFC3339Nano)
	}
	return time.Now().UTC().Format(time.RFC3339Nano)
}

func (c *Coordinator) mutate(ctx context.Context, session string, fn func(*SessionLedger) error) error {
	if strings.TrimSpace(session) == "" || c.KV == nil {
		return errors.New("epoch: session and backend required")
	}
	return c.KV.UpdateKV(ctx, AbandonNamespace, session, func(cur []byte, exists bool) ([]byte, error) {
		l := &SessionLedger{Intents: map[string]*IntentRecord{}, Approvals: map[string]*ApprovalRecord{}}
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, l); err != nil {
				return nil, err
			}
			if l.Intents == nil {
				l.Intents = map[string]*IntentRecord{}
			}
			if l.Approvals == nil {
				l.Approvals = map[string]*ApprovalRecord{}
			}
		}
		if err := fn(l); err != nil {
			return nil, err
		}
		return json.Marshal(l)
	})
}

// Ledger returns a snapshot of the session ledger.
func (c *Coordinator) Ledger(ctx context.Context, session string) (SessionLedger, error) {
	raw, ok, err := c.KV.GetKV(ctx, AbandonNamespace, session)
	if err != nil || !ok {
		return SessionLedger{Intents: map[string]*IntentRecord{}, Approvals: map[string]*ApprovalRecord{}}, err
	}
	var l SessionLedger
	err = json.Unmarshal(raw, &l)
	return l, err
}

// Activate sets the first current epoch of a session.
func (c *Coordinator) Activate(ctx context.Context, session string, epoch uint64) error {
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		if epoch == 0 || (l.Current != 0 && l.Current != epoch) {
			return ErrNotCurrentEpoch
		}
		l.Current = epoch
		return nil
	})
}

// RecordApproval binds an approval to an epoch.
func (c *Coordinator) RecordApproval(ctx context.Context, session, approvalID string, epoch uint64) error {
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		if epoch != l.Current {
			return ErrNotCurrentEpoch
		}
		if _, ok := l.Approvals[approvalID]; ok {
			return fmt.Errorf("epoch: approval %q already recorded", approvalID)
		}
		l.Approvals[approvalID] = &ApprovalRecord{ID: approvalID, Epoch: epoch}
		return nil
	})
}

// RegisterIntent records an admitted, pre-egress intent in the current epoch.
func (c *Coordinator) RegisterIntent(ctx context.Context, session, intentID string, epoch uint64, approvalID string) error {
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		if epoch != l.Current || slices.Contains(l.Abandoned, epoch) {
			return ErrNotCurrentEpoch
		}
		if _, ok := l.Intents[intentID]; ok {
			return fmt.Errorf("epoch: intent %q already registered", intentID)
		}
		l.Seq++
		l.Intents[intentID] = &IntentRecord{ID: intentID, Epoch: epoch, ApprovalID: approvalID, Phase: PhasePending, Order: l.Seq}
		return nil
	})
}

// AdmitEgress hands a pending intent to the sole egress actor. It fails with
// ErrEpochAbandoned (and records nothing new) when abandonment won the race;
// otherwise it consumes the intent's approval and records egress admission.
func (c *Coordinator) AdmitEgress(ctx context.Context, session, intentID string) error {
	var outcome error
	err := c.mutate(ctx, session, func(l *SessionLedger) error {
		in, ok := l.Intents[intentID]
		if !ok {
			return fmt.Errorf("%w: unknown intent %q", ErrIntentPhase, intentID)
		}
		if in.Phase == PhaseCancelled || slices.Contains(l.Abandoned, in.Epoch) {
			outcome = ErrEpochAbandoned
			return nil
		}
		if in.Phase != PhasePending {
			return fmt.Errorf("%w: %s", ErrIntentPhase, in.Phase)
		}
		if in.ApprovalID != "" {
			a, ok := l.Approvals[in.ApprovalID]
			if !ok || a.Consumed || a.Invalidated || a.Epoch != in.Epoch {
				return ErrApprovalUnusable
			}
			a.Consumed, a.ConsumedBy = true, intentID
		}
		l.Seq++
		in.Phase, in.Order = PhaseEgressAdmitted, l.Seq
		return nil
	})
	if err != nil {
		return err
	}
	return outcome
}

// ReleaseEgress undoes AdmitEgress for an intent whose bytes were never sent:
// the intent is pending again and its approval unused. If the epoch was
// abandoned meanwhile, the intent is cancelled and the approval invalidated,
// as the abandonment would have done.
func (c *Coordinator) ReleaseEgress(ctx context.Context, session, intentID string) error {
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		in, ok := l.Intents[intentID]
		if !ok || in.Phase != PhaseEgressAdmitted {
			return ErrIntentPhase
		}
		abandoned := slices.Contains(l.Abandoned, in.Epoch)
		if a, ok := l.Approvals[in.ApprovalID]; ok && a.Consumed && a.ConsumedBy == intentID {
			a.Consumed, a.ConsumedBy, a.Invalidated = false, "", abandoned
		}
		l.Seq++
		in.Phase, in.Order = PhasePending, l.Seq
		if abandoned {
			in.Phase = PhaseCancelled
		}
		return nil
	})
}

// Settle records that an egress-admitted intent was observed or reconciled.
func (c *Coordinator) Settle(ctx context.Context, session, intentID string) error {
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		in, ok := l.Intents[intentID]
		if !ok || in.Phase != PhaseEgressAdmitted {
			return ErrIntentPhase
		}
		l.Seq++
		in.Phase, in.Order = PhaseSettled, l.Seq
		return nil
	})
}

// Abandon abandons the current epoch and activates successor, atomically.
func (c *Coordinator) Abandon(ctx context.Context, actor, session string, abandoned, successor uint64, checkpoint, reason string) (Abandonment, error) {
	if !slices.Contains(c.Authorities, strings.TrimSpace(actor)) || strings.TrimSpace(actor) == "" {
		return Abandonment{}, ErrNoEpochAuthority
	}
	if strings.TrimSpace(reason) == "" || strings.TrimSpace(checkpoint) == "" {
		return Abandonment{}, errors.New("epoch: checkpoint and audit reason are required")
	}
	var rec Abandonment
	err := c.mutate(ctx, session, func(l *SessionLedger) error {
		if abandoned != l.Current || successor <= abandoned {
			return ErrNotCurrentEpoch
		}
		rec = Abandonment{Abandoned: abandoned, Successor: successor, Checkpoint: checkpoint, Actor: actor, Reason: reason, At: c.now()}
		ids := make([]string, 0, len(l.Intents))
		for id := range l.Intents {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			in := l.Intents[id]
			switch in.Phase {
			case PhasePending:
				if in.Epoch == abandoned {
					l.Seq++
					in.Phase, in.Order = PhaseCancelled, l.Seq
					rec.CancelledIntents = append(rec.CancelledIntents, id)
				}
			case PhaseEgressAdmitted:
				rec.Outstanding = append(rec.Outstanding, id)
			}
		}
		apIDs := make([]string, 0, len(l.Approvals))
		for id := range l.Approvals {
			apIDs = append(apIDs, id)
		}
		sort.Strings(apIDs)
		for _, id := range apIDs {
			a := l.Approvals[id]
			switch {
			case a.Consumed:
				rec.PreservedConsumed = append(rec.PreservedConsumed, id)
			case a.Epoch == abandoned && !a.Invalidated:
				a.Invalidated = true
				rec.InvalidatedApprovals = append(rec.InvalidatedApprovals, id)
			}
		}
		l.Seq++
		rec.Order = l.Seq
		l.Abandoned = append(l.Abandoned, abandoned)
		l.Current = successor
		l.Abandonments = append(l.Abandonments, rec)
		return nil
	})
	return rec, err
}

// EnsureCurrent creates the session ledger at epoch when the session has
// none yet (sessions started before the coordinator was wired). An existing
// ledger is left unchanged.
func (c *Coordinator) EnsureCurrent(ctx context.Context, session string, epoch uint64) error {
	if epoch == 0 {
		return ErrNotCurrentEpoch
	}
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		if l.Current == 0 {
			l.Current = epoch
		}
		return nil
	})
}

// Advance moves the current epoch from `from` to `to` without abandoning
// `from`: its admitted intents remain valid. It is the ledger side of a
// checkpoint advance.
func (c *Coordinator) Advance(ctx context.Context, session string, from, to uint64) error {
	return c.mutate(ctx, session, func(l *SessionLedger) error {
		if l.Current == 0 {
			l.Current = from
		}
		if l.Current != from || to <= from {
			return ErrNotCurrentEpoch
		}
		l.Current = to
		return nil
	})
}
