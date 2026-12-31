// Package archive moves runs that are over out of a store: first into signed epoch
// bundles (proof.EpochBundle), and then, when a bundle has been read back and compared
// with the anchor log, out of the database.
package archive

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

const (
	// DefaultMinAge is for how long a run stays after its end.
	DefaultMinAge = 30 * 24 * time.Hour
	// A bundle has at most this many runs, and is full with this many events.
	maxRuns   = 1000
	maxEvents = 20000
)

// ErrNotAnchored refuses what the anchor log does not vouch for.
var ErrNotAnchored = errors.New("the anchor log is not that of this store")

// Archive is a store and what its evidence is checked with.
type Archive struct {
	Store store.Backend
	Keys  *proof.Keyring
	// Log is the verified anchor log, read from where the anchor keeps it.
	Log *proof.AnchorLog
	// MinAge is for how long a run must have been over.
	MinAge time.Duration
	Now    func() time.Time
}

// Exported says what an export looked at and left out.
type Exported struct {
	Runs, Events int
	// Kept counts the runs that stay, by reason.
	Kept map[string]int
}

func (a *Archive) pruner() (store.Pruner, error) {
	p, ok := a.Store.(store.Pruner)
	if !ok {
		return nil, errors.New("this store cannot prune runs")
	}
	return p, nil
}

// scope returns the name of the event log of the store, if the store has the last epoch
// of the anchor log.
func (a *Archive) scope(ctx context.Context) (string, error) {
	head := a.Log.Head()
	rec, scope, err := store.CheckEpoch(ctx, a.Store, head.Epoch)
	if err != nil {
		return "", err
	}
	if scope != head.Scope || !a.Log.Has(rec.Root) {
		return "", fmt.Errorf("%w: it has the log %q, and the store has %q", ErrNotAnchored, head.Scope, scope)
	}
	return scope, nil
}

func (a *Archive) request(scope, bundle string, dry bool) store.PruneRequest {
	return store.PruneRequest{Scope: scope, Bundle: bundle, MinAge: a.MinAge, Holds: []store.PruneHold{tx.PruneHold()}, Now: a.Now(), DryRun: dry}
}

// Export gives write signed bundles of all runs that could be pruned now. It changes
// nothing in the store.
func (a *Archive) Export(ctx context.Context, id *proof.Identity, write func(proof.EpochBundle, *proof.VerifiedEpochBundle) error) (Exported, error) {
	out := Exported{Kept: map[string]int{}}
	db, err := a.pruner()
	if err != nil {
		return out, err
	}
	scope, err := a.scope(ctx)
	if err != nil {
		return out, err
	}
	epochs := map[uint64]proof.BundledEpoch{}
	in := map[string]uint64{}
	for n := uint64(1); n <= a.Log.Head().Epoch; n++ {
		e, err := store.ReadEpoch(ctx, a.Store, scope, n)
		if err != nil {
			return out, err
		}
		epochs[n] = e
		for _, h := range e.Leaves {
			in[h] = n
		}
	}
	var runs []proof.Bundle
	events := 0
	flush := func() error {
		if len(runs) == 0 {
			return nil
		}
		b := proof.EpochBundle{Scope: scope, CreatedAt: a.Now().UTC().Format(time.RFC3339Nano), Runs: runs}
		used := map[uint64]bool{}
		for _, r := range runs {
			for _, ev := range r.Events {
				used[in[ev.EventHash]] = true
			}
		}
		for n := uint64(1); n <= a.Log.Head().Epoch; n++ {
			if used[n] {
				b.Epochs = append(b.Epochs, epochs[n])
			}
		}
		b, err := id.SignEpochBundle(b)
		if err != nil {
			return err
		}
		v, err := a.Keys.VerifyEpochBundle(b, a.Log)
		if err != nil {
			return err
		}
		if err := write(b, v); err != nil {
			return err
		}
		out.Runs, out.Events = out.Runs+v.Runs, out.Events+v.Events
		runs, events = nil, 0
		return nil
	}
	after := ""
	for {
		page, err := db.ListEndedRuns(ctx, a.Now().Add(-a.MinAge), after, 200)
		if err != nil || len(page) == 0 {
			if err == nil {
				err = flush()
			}
			return out, err
		}
		after = page[len(page)-1].ID
		var ready []proof.Bundle
		look := a.request(scope, noBundle, true)
		for _, run := range page {
			if run.Malformed != nil {
				out.Kept["it cannot be read"]++
				continue
			}
			evs, err := a.Store.ListEvents(ctx, run.ID)
			if err != nil {
				return out, err
			}
			if why := unanchored(evs, in); why != "" {
				out.Kept[why]++
				continue
			}
			b := engine.BundleOf(run, evs)
			b.GeneratedAt, b.KeyID = run.UpdatedAt, evs[len(evs)-1].KeyID
			ready = append(ready, b)
			look.Runs = append(look.Runs, store.PruneRun{ID: run.ID, Events: len(evs), Root: b.RootHash})
		}
		res, err := db.PruneRuns(ctx, look)
		if err != nil {
			return out, err
		}
		for _, b := range ready {
			if why := res.Kept[b.Run.RunID]; why != "" {
				out.Kept[why]++
				continue
			}
			if runs = append(runs, b); len(runs) >= maxRuns || events+len(b.Events) >= maxEvents {
				if err := flush(); err != nil {
					return out, err
				}
				continue
			}
			events += len(b.Events)
		}
	}
}

// noBundle stands for the digest in a look that deletes nothing.
const noBundle = "0000000000000000000000000000000000000000000000000000000000000000"

func unanchored(events []proof.Event, in map[string]uint64) string {
	if len(events) == 0 {
		return "it has no events"
	}
	for _, ev := range events {
		if in[ev.EventHash] == 0 {
			return "the anchor does not have all of its events"
		}
	}
	return ""
}

// Prune deletes the runs of a bundle from the store. The bundle has to verify against the
// anchor log first, and every run in it is looked at again by the store.
func (a *Archive) Prune(ctx context.Context, b proof.EpochBundle, dry bool) (store.PruneResult, error) {
	db, err := a.pruner()
	if err != nil {
		return store.PruneResult{}, err
	}
	if a.Log == nil {
		return store.PruneResult{}, fmt.Errorf("%w: there is none", ErrNotAnchored)
	}
	v, err := a.Keys.VerifyEpochBundle(b, a.Log)
	if err != nil {
		return store.PruneResult{}, err
	}
	scope, err := a.scope(ctx)
	if err != nil {
		return store.PruneResult{}, err
	}
	r := a.request(b.Scope, v.Digest, dry)
	if b.Scope != scope {
		return store.PruneResult{}, fmt.Errorf("%w: the bundle is from the log %q", ErrNotAnchored, b.Scope)
	}
	r.Ends = map[string]bool{}
	for _, e := range b.Epochs {
		r.Ends[e.Leaves[len(e.Leaves)-1]] = true
	}
	for _, run := range b.Runs {
		r.Runs = append(r.Runs, store.PruneRun{ID: run.Run.RunID, Events: len(run.Events), Root: run.RootHash})
	}
	return db.PruneRuns(ctx, r)
}
