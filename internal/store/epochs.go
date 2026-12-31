package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// The events of all runs, in the order of their cursors, are cut into epochs, and
// each epoch gets a signed root (proof.EpochRoot). The roots go to an anchor outside
// of the server (package notify). An epoch is stored before anybody sees it, so
// that a retry sends the same root and never a second one with the same number.

const (
	epochNamespace = "anchor_epoch"
	epochStateKey  = "log"
)

var (
	// ErrEpochLog: the store is not the one that the epochs were cut from. That is
	// so after a backup was restored, and after somebody changed the database.
	ErrEpochLog = errors.New("the event log does not go on where its last epoch ended; if you restored a backup, start a new log with seigo anchor publish --new-log")
	// ErrRegressed: the store has less than what was anchored outside of it.
	ErrRegressed = errors.New("the database is behind its anchor: commits were lost, or a backup was restored. Find out what is missing at the targets before anything is sent again; then start a new log with seigo anchor publish --new-log and a new file")
	// ErrNotInEpoch: an event is not in an epoch yet.
	ErrNotInEpoch = errors.New("the event is not in an epoch yet")
)

// epochState names the log of a store. Epoch is a hint: later epochs can exist.
type epochState struct {
	Scope string `json:"scope"`
	Epoch uint64 `json:"epoch"`
}

type storedEpoch struct {
	Record proof.AnchorRecord `json:"record"`
	Leaves []byte             `json:"leaves"` // the event hashes, 32 bytes each
	XID    uint64             `json:"xid"`    // cursor of the last event
	ID     int64              `json:"id"`
}

func (e storedEpoch) leaves() [][]byte { return slices.Collect(slices.Chunk(e.Leaves, 32)) }

func epochKey(scope string, n uint64) string { return fmt.Sprintf("%s/%020d", scope, n) }

func getEpoch(ctx context.Context, be Backend, scope string, n uint64) (*storedEpoch, error) {
	raw, ok, err := be.GetKV(ctx, epochNamespace, epochKey(scope, n))
	if err != nil || !ok {
		return nil, err
	}
	var e storedEpoch
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("epoch %d: %w", n, err)
	}
	return &e, nil
}

// epochLog returns the state of the store's log and its last epoch, which is nil
// if there is none. fresh starts a new log.
func epochLog(ctx context.Context, be Backend, create, fresh bool) (epochState, *storedEpoch, error) {
	var st epochState
	raw, ok, err := be.GetKV(ctx, epochNamespace, epochStateKey)
	if err != nil {
		return st, nil, err
	}
	if ok {
		if err := json.Unmarshal(raw, &st); err != nil {
			return st, nil, err
		}
	}
	if !ok && !create {
		return st, nil, nil
	}
	if !ok || fresh {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return st, nil, err
		}
		next := epochState{Scope: "store:" + hex.EncodeToString(b[:])}
		err := be.UpdateKV(ctx, epochNamespace, epochStateKey, func(cur []byte, exists bool) ([]byte, error) {
			if exists && !bytes.Equal(cur, raw) { // another process was faster
				next = epochState{}
				return cur, json.Unmarshal(cur, &next)
			}
			return json.Marshal(next)
		})
		if err != nil {
			return st, nil, err
		}
		st = next
	}
	var last *storedEpoch
	if st.Epoch > 0 {
		if last, err = getEpoch(ctx, be, st.Scope, st.Epoch); err == nil && last == nil {
			err = fmt.Errorf("%w (epoch %d is gone)", ErrEpochLog, st.Epoch)
		}
		if err != nil {
			return st, nil, err
		}
	}
	for {
		next, err := getEpoch(ctx, be, st.Scope, st.Epoch+1)
		if err != nil || next == nil {
			return st, last, err
		}
		st.Epoch, last = st.Epoch+1, next
	}
}

// ReadEpoch returns a stored epoch with the hashes of its events.
func ReadEpoch(ctx context.Context, be Backend, scope string, n uint64) (proof.BundledEpoch, error) {
	e, err := getEpoch(ctx, be, scope, n)
	if err == nil && e == nil {
		err = fmt.Errorf("%w (epoch %d is gone)", ErrEpochLog, n)
	}
	if err != nil {
		return proof.BundledEpoch{}, err
	}
	out := proof.BundledEpoch{Record: e.Record}
	for _, h := range e.leaves() {
		out.Leaves = append(out.Leaves, hex.EncodeToString(h))
	}
	return out, nil
}

// NewEpochLog starts a new log, from the first event. The old one ends.
func NewEpochLog(ctx context.Context, be Backend) error {
	_, _, err := epochLog(ctx, be, true, true)
	return err
}

// CutEpochs puts every event that is in no epoch yet into one, and returns the
// scope and the last epoch. Several servers of one store can call it at once.
func CutEpochs(ctx context.Context, be Backend, id *proof.Identity, now time.Time) (scope string, last uint64, err error) {
	st, prev, err := epochLog(ctx, be, true, false)
	if err != nil {
		return "", 0, err
	}
	var after EventCursor
	if prev != nil {
		after = EventCursor{prev.XID, prev.ID}
		if err := checkCursor(ctx, be, after, hex.EncodeToString(prev.Leaves[len(prev.Leaves)-32:])); err != nil {
			return "", 0, err
		}
	}
	for {
		events, err := be.ListEventsSince(ctx, after, proof.MaxMerkleBatch)
		if err != nil {
			return "", 0, err
		}
		if len(events) == 0 {
			break
		}
		next := &storedEpoch{}
		for _, ev := range events {
			h, err := hex.DecodeString(ev.Event.EventHash)
			if err != nil || len(h) != 32 {
				return "", 0, fmt.Errorf("event %s has a malformed hash", ev.Cursor)
			}
			next.Leaves = append(next.Leaves, h...)
			next.XID, next.ID = ev.Cursor.XID, ev.Cursor.ID
		}
		var prevRoot *proof.EpochRoot
		if prev != nil {
			prevRoot = &prev.Record.Root
		}
		root, err := proof.NextEpochRoot(id, st.Scope, prevRoot, next.leaves())
		if err != nil {
			return "", 0, err
		}
		next.Record = proof.AnchorRecord{Schema: proof.AnchorSchema, Root: root, AnchoredAt: now.UTC().Format(time.RFC3339Nano)}
		err = be.UpdateKV(ctx, epochNamespace, epochKey(st.Scope, root.Epoch), func(cur []byte, exists bool) ([]byte, error) {
			if exists { // another server was faster, and its epoch counts
				next = &storedEpoch{}
				return cur, json.Unmarshal(cur, next)
			}
			return json.Marshal(next)
		})
		if err != nil {
			return "", 0, err
		}
		prev, st.Epoch, after = next, root.Epoch, EventCursor{next.XID, next.ID}
	}
	err = be.UpdateKV(ctx, epochNamespace, epochStateKey, func(cur []byte, _ bool) ([]byte, error) {
		var now epochState
		if err := json.Unmarshal(cur, &now); err != nil || now.Scope != st.Scope || now.Epoch >= st.Epoch {
			return cur, err
		}
		return json.Marshal(st)
	})
	return st.Scope, st.Epoch, err
}

// CheckEpoch returns the record of epoch n and the scope of the log, if the store
// still has both that epoch and its last event. Otherwise it fails with ErrRegressed.
func CheckEpoch(ctx context.Context, be Backend, n uint64) (rec proof.AnchorRecord, scope string, err error) {
	st, _, err := epochLog(ctx, be, false, false)
	if errors.Is(err, ErrEpochLog) || err == nil && st.Epoch < n {
		return rec, st.Scope, fmt.Errorf("%w (it has epochs up to %d)", ErrRegressed, st.Epoch)
	}
	if err != nil {
		return rec, "", err
	}
	e, err := getEpoch(ctx, be, st.Scope, n)
	if err != nil {
		return rec, "", err
	}
	if e == nil || len(e.Leaves) < 32 {
		return rec, st.Scope, fmt.Errorf("%w (epoch %d is gone)", ErrRegressed, n)
	}
	err = checkCursor(ctx, be, EventCursor{e.XID, e.ID}, hex.EncodeToString(e.Leaves[len(e.Leaves)-32:]))
	if errors.Is(err, ErrEpochLog) {
		err = fmt.Errorf("%w (the last event of epoch %d is gone)", ErrRegressed, n)
	}
	return e.Record, st.Scope, err
}

// checkCursor checks that the event at c is still the one with this hash, or that it was
// pruned.
func checkCursor(ctx context.Context, be Backend, c EventCursor, hash string) error {
	at, err := be.ListEventsSince(ctx, EventCursor{c.XID, c.ID - 1}, 1)
	if err != nil {
		return err
	}
	if len(at) > 0 && at[0].Cursor == c {
		if at[0].Event.EventHash != hash {
			return ErrEpochLog
		}
		return nil
	}
	_, pruned, err := be.GetKV(ctx, prunedEnds, hash)
	if err == nil && !pruned {
		err = ErrEpochLog
	}
	return err
}

// AnchoredEpochs returns the epochs after a number, in their order.
func AnchoredEpochs(ctx context.Context, be Backend, after uint64, limit int) ([]proof.AnchorRecord, error) {
	st, _, err := epochLog(ctx, be, false, false)
	if err != nil {
		return nil, err
	}
	var out []proof.AnchorRecord
	for n := after + 1; n <= st.Epoch && len(out) < limit; n++ {
		e, err := getEpoch(ctx, be, st.Scope, n)
		if err != nil {
			return nil, err
		}
		if e == nil {
			return nil, fmt.Errorf("%w (epoch %d is gone)", ErrEpochLog, n)
		}
		out = append(out, e.Record)
	}
	return out, nil
}

// ProveAnchored returns the proof that these events are in epochs. It looks at the
// newest epochs first.
func ProveAnchored(ctx context.Context, be Backend, eventHashes []string) (proof.AnchorProof, error) {
	st, last, err := epochLog(ctx, be, false, false)
	if err != nil {
		return proof.AnchorProof{}, err
	}
	out := proof.AnchorProof{Schema: proof.AnchorProofSchema, Scope: st.Scope, Inclusions: []proof.AnchorInclusion{}}
	left := map[string]bool{}
	for _, h := range eventHashes {
		left[h] = true
	}
	for n := st.Epoch; n > 0 && len(left) > 0; n-- {
		if last == nil {
			if last, err = getEpoch(ctx, be, st.Scope, n); err != nil {
				return proof.AnchorProof{}, err
			}
			if last == nil {
				return proof.AnchorProof{}, fmt.Errorf("%w (epoch %d is gone)", ErrEpochLog, n)
			}
		}
		leaves := last.leaves()
		for i, leaf := range leaves {
			h := hex.EncodeToString(leaf)
			if !left[h] {
				continue
			}
			inc, err := proof.ProveAnchored(n, leaves, i)
			if err != nil {
				return proof.AnchorProof{}, err
			}
			out.Inclusions = append(out.Inclusions, inc)
			delete(left, h)
		}
		last = nil
	}
	for h := range left {
		return proof.AnchorProof{}, fmt.Errorf("%w: %s", ErrNotInEpoch, h)
	}
	return out, nil
}
