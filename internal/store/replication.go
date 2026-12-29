package store

import (
	"context"

	"github.com/sheringfords/seigo/internal/proof"
)

// eventReader reads the event log of a store in its one order.
type eventReader interface {
	// LatestEvent is the cursor of the last event that a reader can have.
	LatestEvent(ctx context.Context) (EventCursor, error)
	// ListEventsSince returns the events after a cursor. None is skipped,
	// however late its transaction commits.
	ListEventsSince(ctx context.Context, after EventCursor, limit int) ([]StoredEvent, error)
}

// Replicator is what a follower in another place needs of a store, and all that it
// gets: the event log and the signed epochs over it. A follower that keeps both can
// show what the store said, and finds out when the store says something else later
// (proof.Keyring.VerifyAnchorLog). It cannot take over: runs, leases and keys are
// not in it.
type Replicator interface {
	eventReader
	// AnchoredEpochs returns the signed epochs after a number, in their order.
	AnchoredEpochs(ctx context.Context, after uint64, limit int) ([]proof.AnchorRecord, error)
}

// replicator hides the Backend, which can write.
type replicator struct{ be Backend }

// NewReplicator returns the read-only side of a store. The Backend cannot be got out
// of it again.
func NewReplicator(be Backend) Replicator { return replicator{be} }

func (r replicator) LatestEvent(ctx context.Context) (EventCursor, error) {
	return r.be.LatestEvent(ctx)
}

func (r replicator) ListEventsSince(ctx context.Context, after EventCursor, limit int) ([]StoredEvent, error) {
	return r.be.ListEventsSince(ctx, after, limit)
}

func (r replicator) AnchoredEpochs(ctx context.Context, after uint64, limit int) ([]proof.AnchorRecord, error) {
	return AnchoredEpochs(ctx, r.be, after, limit)
}
