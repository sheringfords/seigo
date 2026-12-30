// Package change shows calls, shadow sessions and transactions as one list.
//
// A Change is only a view. The three kinds keep their own records, IDs and
// rules, and what each of them promises differs. So a Change says what it is
// and what is known about it, and never just that it is safe.
package change

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
	"github.com/sheringfords/seigo/internal/tx"
)

// Kinds of a Change.
const (
	KindCall        = "call"
	KindSession     = "session"
	KindTransaction = "transaction"
)

// Statuses that wait for a person come first in a list, in this order.
const (
	StatusUnknown  = "outcome unknown"
	StatusApproval = "needs approval"
	StatusPromote  = "ready to promote"
	StatusStuck    = "promotion unfinished"
	StatusOpen     = "open"
	StatusRunning  = "running"
	StatusDone     = "done"
	StatusFailed   = "failed"
)

var order = []string{StatusUnknown, StatusStuck, StatusApproval, StatusPromote}

// What a person can do. Whether this person may do it is for the server.
const (
	ActApprove   = "approve"
	ActDeny      = "deny"
	ActProbe     = "probe"
	ActReconcile = "reconcile"
	ActVerify    = "verify"
	ActPromote   = "promote"
	ActDiscard   = "discard"
)

// Change is one line of the list.
type Change struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Status string `json:"status"`
	State  string `json:"state"` // the record's own state
	// Waits is true when nothing happens until a person decides.
	Waits  bool   `json:"waits"`
	Agent  string `json:"agent,omitempty"`
	Tenant string `json:"tenant,omitempty"`
	Reason string `json:"reason,omitempty"`
	// Promise says what is known about effects in this state.
	Promise   string   `json:"promise"`
	Actions   []string `json:"actions"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

// List is a page of changes. Truncated says that a store holds more than were
// asked for, so nobody takes a short list for a complete one.
type List struct {
	Changes   []Change `json:"changes"`
	Waiting   int      `json:"waiting"`
	Truncated bool     `json:"truncated"`
}

var sessionID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// IsSessionID reports whether id has the form of a shadow session's ID.
func IsSessionID(id string) bool { return sessionID.MatchString(id) }

// FromRun describes one call. events may be nil.
func FromRun(r store.RunRecord, events []proof.Event) Change {
	c := Change{ID: r.ID, Kind: KindCall, State: r.State, Agent: r.PrincipalID, Tenant: r.TenantID, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
		Title: proof.RedactTextSecrets(title(r)), Reason: proof.RedactTextSecrets(r.ErrorSummary)}
	switch r.State {
	case store.StateAwaitingApproval:
		c.Status, c.Waits, c.Actions = StatusApproval, true, []string{ActApprove, ActDeny}
		c.Promise = "nothing was sent"
		for _, ev := range events {
			switch ev.EventType {
			case proof.EventApprovalRequested:
				c.Reason = proof.RedactTextSecrets(ev.Summary)
			case proof.EventApproved: // a call that the stdio proxy holds
				c.Status, c.Waits, c.Actions = StatusOpen, false, []string{ActDeny}
				c.Reason = "approved; the agent's next identical call sends it"
			}
		}
	case store.StateUncertain:
		c.Status, c.Waits, c.Actions = StatusUnknown, true, []string{ActProbe, ActReconcile}
		c.Promise = "it was sent and may have taken effect; it is not sent again blindly"
	case store.StatePending, store.StateRetryableConflict:
		c.Status, c.Promise = StatusOpen, "nothing was sent"
	case store.StateDispatched:
		c.Status, c.Promise = StatusRunning, "it was sent and the answer is not recorded yet"
	case store.StateReported:
		c.Status, c.Promise = StatusDone, "the target answered with success; no independent check was made"
	case store.StateVerified:
		c.Status, c.Promise = StatusDone, "an independent check confirmed it"
	case store.StateReconciled:
		c.Status, c.Promise = StatusDone, "settled as "+r.ReconciliationDisposition+" by "+r.ReconciliationActor
		if r.ReconciliationDisposition != "succeeded" {
			c.Status = StatusFailed
		}
		c.Reason = proof.RedactTextSecrets(r.ReconciliationReason)
	default:
		c.Status, c.Promise = StatusFailed, "it was refused or the target reported a failure"
	}
	if c.Actions == nil {
		c.Actions = []string{}
	}
	return c
}

func title(r store.RunRecord) string {
	in := r.Inputs
	target := in["_seigo_target"]
	switch {
	case in["_seigo_is_mcp"] == "true":
		return target + ": " + in["tool"]
	case in["_http_method"] != "":
		return target + ": " + in["_http_method"] + " " + in["_http_path"]
	case in["tool"] != "" && in["scope"] != "":
		return in["scope"] + ": " + in["tool"]
	}
	return r.ActionName
}

// FromSession describes one shadow session.
func FromSession(s *shadow.Session) Change {
	c := Change{ID: s.ID, Kind: KindSession, State: s.State, Agent: s.CreatedBy, Tenant: s.Tenant, CreatedAt: s.CreatedAt, UpdatedAt: s.UpdatedAt, Title: "shadow of " + s.App, Actions: []string{}}
	var parts []string
	for _, p := range []struct {
		on   bool
		name string
	}{{s.Surfaces.Code, "code"}, {s.Surfaces.Database, "database"}, {s.Surfaces.API, "API"}} {
		if p.on {
			parts = append(parts, p.name)
		}
	}
	if len(parts) > 0 {
		c.Title += " (" + strings.Join(parts, ", ") + ")"
	}
	const untouched = "it ran on copies; production is unchanged"
	switch s.State {
	case shadow.StateVerified:
		c.Status, c.Waits, c.Promise, c.Actions = StatusPromote, true, untouched, []string{ActPromote, ActDiscard}
		c.Reason = "verification passed; a steward decides"
	case shadow.StatePromoting:
		c.Status, c.Waits, c.Promise, c.Actions = StatusStuck, true, "parts of it may be in production", []string{ActPromote}
		c.Reason = "it runs now or was interrupted; promoting again resumes it"
	case shadow.StatePromoted:
		c.Status, c.Promise = StatusDone, "promoted once, with a signed receipt"
	case shadow.StatePartial:
		c.Status, c.Promise = StatusFailed, "promoted, but an API call failed; the signed receipt says which"
	case shadow.StateDiscarded:
		c.Status, c.Promise = StatusFailed, "discarded; production is unchanged"
	case shadow.StateCreating, shadow.StateVerifying:
		c.Status, c.Promise = StatusRunning, untouched
	default:
		c.Status, c.Promise, c.Actions = StatusOpen, untouched, []string{ActVerify, ActDiscard}
	}
	if r := s.Report; r != nil && !r.Passed && s.State == shadow.StateOpen {
		c.Reason = "verification failed"
		if len(r.Failures) > 0 {
			c.Reason += ": " + proof.RedactTextSecrets(r.Failures[0])
		}
	}
	return c
}

// FromSaga describes one transaction. Its steps are decided one by one with
// seigo tx, so it offers nothing here.
func FromSaga(s *tx.Saga) Change {
	c := Change{
		ID:        s.TxID,
		Kind:      KindTransaction,
		State:     s.State,
		CreatedAt: s.CreatedAt,
		UpdatedAt: s.UpdatedAt,
		Actions:   []string{},
		Title:     fmt.Sprintf("transaction of %d steps", len(s.Steps)),
	}
	if tenant, _, ok := tenancy.Split(s.TxID); ok && tenant != tenancy.Default {
		c.Tenant = tenant
	}
	var (
		hasPivot         bool
		pivotCommitted   bool
		committedCount   int
		compensatedCount int
		uncertainCount   int
		failedCompCount  int
		failedStepCount  int
		pendingCount     int
	)
	for _, st := range s.Steps {
		if st == nil {
			continue
		}
		if strings.EqualFold(st.Effect, "pivot") {
			hasPivot = true
			if st.State == tx.StepCommitted {
				pivotCommitted = true
			}
		}
		switch st.State {
		case tx.StepCommitted:
			committedCount++
		case tx.StepCompensated:
			compensatedCount++
		case tx.StepCompensating, tx.StepCompensationUncertain:
			uncertainCount++
		case tx.StepCompensationFailed:
			failedCompCount++
		case tx.StepFailed:
			failedStepCount++
		default:
			pendingCount++
		}
	}
	switch s.State {
	case tx.StateOpen:
		c.Status = StatusOpen
		switch {
		case uncertainCount > 0:
			c.Status = StatusUnknown
			c.Waits = true
			c.Reason = "an inverse action has no known outcome; use seigo tx resolve"
			c.Promise = fmt.Sprintf("open transaction with %d uncertain inverse action(s) (%d committed, %d compensated, %d failed compensation, %d pending); unresolved and committed effects may persist",
				uncertainCount, committedCount, compensatedCount, failedCompCount, pendingCount)
		case failedCompCount > 0:
			c.Reason = "a step inverse action was rejected; inspect with seigo tx status or retry with seigo tx repair"
			c.Promise = fmt.Sprintf("open transaction with %d failed compensation(s) (%d committed, %d compensated, %d pending); uncompensated effects persist",
				failedCompCount, committedCount, compensatedCount, pendingCount)
		case pivotCommitted:
			c.Promise = "passed an irreversible pivot step; backward compensation is not available and only forward recovery is allowed"
		case hasPivot:
			if committedCount > 0 || compensatedCount > 0 {
				c.Promise = fmt.Sprintf("open transaction with an irreversible pivot step (%d committed, %d compensated, %d pending); compensation is refused once the pivot has started or may have acted",
					committedCount, compensatedCount, pendingCount)
			} else {
				c.Promise = "open transaction with an irreversible pivot step; compensation is refused once the pivot has started or may have acted"
			}
		case committedCount > 0 && compensatedCount > 0:
			c.Promise = fmt.Sprintf("open transaction with %d committed step(s) and %d compensated step(s); remaining committed effects persist unless compensated", committedCount, compensatedCount)
		case committedCount > 0:
			c.Promise = fmt.Sprintf("open transaction with %d committed step(s); committed effects persist unless compensated", committedCount)
		case compensatedCount > 0:
			c.Promise = fmt.Sprintf("open transaction with %d compensated step(s) and %d pending step(s); compensated steps were undone by their inverse actions", compensatedCount, pendingCount)
		case failedStepCount > 0:
			c.Promise = fmt.Sprintf("open transaction with %d failed step(s) and %d pending step(s); no step is currently committed", failedStepCount, pendingCount)
		default:
			c.Promise = "open transaction; no step has committed yet"
		}
	case tx.StateCompensating:
		c.Status = StatusOpen
		c.Promise = fmt.Sprintf("compensation is in progress (%d step(s) compensated so far); remaining committed effects persist until undone", compensatedCount)
	case tx.StateCompensated:
		c.Status = StatusFailed
		if compensatedCount > 0 {
			c.Promise = fmt.Sprintf("compensation completed for %d committed step(s) via their inverse actions", compensatedCount)
		} else {
			c.Promise = "transaction ended without committed steps to compensate"
		}
	case tx.StateCompensationUncertain:
		c.Status = StatusUnknown
		c.Waits = true
		if uncertainCount > 0 {
			c.Reason = "an inverse action has no known outcome; use seigo tx repair or seigo tx resolve"
			if compensatedCount > 0 {
				c.Promise = fmt.Sprintf("compensation outcome is uncertain (%d step(s) compensated, %d inverse action(s) unresolved; unresolved and any remaining committed effects may persist)", compensatedCount, uncertainCount)
			} else {
				c.Promise = fmt.Sprintf("compensation outcome is uncertain (%d inverse action(s) unresolved; unresolved and committed effects may persist)", uncertainCount)
			}
		} else {
			c.Reason = "step inverse outcomes have been resolved; inspect with seigo tx status or resume with seigo tx compensate"
			c.Promise = fmt.Sprintf("saga remains in compensation-uncertain state after step resolution (%d compensated, %d failed compensation, %d still committed); inspect remaining steps",
				compensatedCount, failedCompCount, committedCount)
		}
	case tx.StateAborted, "COMPENSATION_ABORTED":
		c.Status = StatusFailed
		c.Reason = "compensation aborted; inspect step receipts with seigo tx status, reconcile any uncertain steps, or resume with seigo tx compensate"
		if failedCompCount > 0 || committedCount > 0 {
			c.Promise = fmt.Sprintf("compensation aborted (%d step(s) compensated, %d failed compensation, %d still committed); uncompensated effects persist", compensatedCount, failedCompCount, committedCount)
		} else {
			c.Promise = "compensation aborted; uncompensated effects may persist"
		}
	case tx.StateCommitted:
		c.Status = StatusDone
		allCommitted := compensatedCount == 0 && failedStepCount == 0 && pendingCount == 0 && failedCompCount == 0 && uncertainCount == 0
		switch {
		case allCommitted && pivotCommitted:
			c.Promise = "all steps committed, including an irreversible pivot step; committed effects persist"
		case allCommitted:
			c.Promise = "all steps committed; each step is a call of its own and its effects persist"
		case committedCount == 0:
			c.Promise = fmt.Sprintf("transaction committed after repair (0 committed, %d compensated, %d failed); compensated steps were undone by their inverse actions",
				compensatedCount, failedStepCount)
		case pivotCommitted:
			c.Promise = fmt.Sprintf("transaction committed after repair (%d committed, %d compensated, %d failed); %d committed step(s) persist (includes an irreversible pivot step) and %d step(s) were undone",
				committedCount, compensatedCount, failedStepCount, committedCount, compensatedCount)
		default:
			c.Promise = fmt.Sprintf("transaction committed after repair (%d committed, %d compensated, %d failed); %d committed step(s) persist and %d step(s) were undone",
				committedCount, compensatedCount, failedStepCount, committedCount, compensatedCount)
		}
	default:
		c.Status = StatusFailed
		c.Promise = "transaction state is unrecognized; inspect steps with seigo tx status"
	}
	return c
}

// Sort puts what waits for a person first, and then the newest.
func Sort(cs []Change) {
	rank := func(c Change) int {
		if i := slices.Index(order, c.Status); i >= 0 && c.Waits {
			return i
		}
		return len(order)
	}
	slices.SortStableFunc(cs, func(a, b Change) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(b.CreatedAt, a.CreatedAt)
	})
}

// Runs reads the calls of a tenant ("" for all): every one that waits for a
// person, up to max, and the most recent others.
func Runs(ctx context.Context, be store.Backend, tenant string, max, recent int) (cs []Change, truncated bool, err error) {
	seen := map[string]bool{}
	for _, state := range []string{store.StateAwaitingApproval, store.StateUncertain} {
		runs, err := be.ListRunsInState(ctx, tenant, state, max+1)
		if err != nil {
			return nil, false, err
		}
		if len(runs) > max {
			runs, truncated = runs[:max], true
		}
		for _, r := range runs {
			var events []proof.Event
			if state == store.StateAwaitingApproval {
				if events, err = be.ListEvents(ctx, r.ID); err != nil {
					return nil, false, err
				}
			}
			seen[r.ID] = true
			cs = append(cs, FromRun(r, events))
		}
	}
	if recent <= 0 {
		return cs, truncated, nil
	}
	var runs []store.RunRecord
	if tenant == "" {
		runs, err = be.ListRuns(ctx, recent)
	} else {
		runs, err = be.ListTenantRuns(ctx, tenant, recent)
	}
	if err != nil {
		return nil, false, err
	}
	for _, r := range runs {
		if !seen[r.ID] && r.State != store.StateAwaitingApproval && r.State != store.StateUncertain {
			cs = append(cs, FromRun(r, nil))
		}
	}
	return cs, truncated, nil
}

// MaxWaiting is how many calls of one state a list holds.
const MaxWaiting = 200

// Local lists what a state directory or a database holds, for its owner.
func Local(ctx context.Context, be store.Backend, recent int) (*List, error) {
	cs, truncated, err := Runs(ctx, be, "", MaxWaiting, recent)
	if err != nil {
		return nil, err
	}
	sessions, err := shadow.StoredAll(ctx, be)
	if err != nil {
		return nil, err
	}
	for _, s := range sessions {
		cs = append(cs, FromSession(s))
	}
	sagas, err := tx.NewCoordinatorWithBackend(nil, be).List(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range sagas {
		cs = append(cs, FromSaga(s))
	}
	return NewList(cs, truncated, recent), nil
}

// NewList sorts cs and keeps everything that waits and the newest recent
// others.
func NewList(cs []Change, truncated bool, recent int) *List {
	Sort(cs)
	l := &List{Changes: []Change{}, Truncated: truncated}
	for _, c := range cs {
		if c.Waits {
			l.Waiting++
		} else if recent--; recent < 0 {
			continue
		}
		l.Changes = append(l.Changes, c)
	}
	return l
}

// Detail is one change with the record behind it.
type Detail struct {
	Change      Change           `json:"change"`
	Run         *store.RunRecord `json:"run,omitempty"`
	Events      []proof.Event    `json:"events,omitempty"`
	Session     *shadow.Session  `json:"session,omitempty"`
	Transaction *tx.Saga         `json:"transaction,omitempty"`
}

// ErrNotFound: no call, session or transaction has the ID.
var ErrNotFound = errors.New("no call, shadow session or transaction has this ID")

// Find reads one change from a state directory or a database, for its owner.
func Find(ctx context.Context, be store.Backend, id string) (*Detail, error) {
	run, err := be.GetRunByID(ctx, id)
	if err == nil {
		events, err := be.ListEvents(ctx, id)
		if err != nil {
			return nil, err
		}
		run.Inputs = proof.RedactInputs(run.Inputs)
		return &Detail{Change: FromRun(*run, events), Run: run, Events: events}, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	s, err := shadow.Stored(ctx, be, id)
	if err == nil {
		s.Op, s.Lease = nil, nil // Seigo's own bookkeeping, as in the server's answer
		return &Detail{Change: FromSession(s), Session: s}, nil
	}
	if !errors.Is(err, shadow.ErrNotFound) {
		return nil, err
	}
	saga, err := tx.NewCoordinatorWithBackend(nil, be).Get(ctx, id)
	if errors.Is(err, tx.ErrTxNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &Detail{Change: FromSaga(saga), Transaction: saga}, nil
}

// Text writes a value that an agent chose so that it cannot draw on a terminal.
func Text(s string) string {
	quoted := strconv.QuoteToASCII(s)
	return strings.ReplaceAll(quoted[1:len(quoted)-1], `\"`, `"`)
}
