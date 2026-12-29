package store

import (
	"context"
	"encoding/json"
	"errors"
)

const sinkNamespace = "audit_sink"

// sinkBatch bounds one call of an AuditSink.
const sinkBatch = 200

// AuditSink takes a copy of the event log somewhere else, such as a SIEM. The events
// are as they were signed, with the summaries and details that the API redacts, so
// a sink is as sensitive as the database.
type AuditSink interface {
	// WriteAudit stores events, which come in the order of the log. If it returns
	// nil they are durable. After an error, or a crash, the same events come
	// again: Cursor or the event hash tells them apart.
	WriteAudit(ctx context.Context, events []StoredEvent) error
}

type sinkState struct {
	XID  uint64 `json:"xid"`
	ID   int64  `json:"id"`
	Hash string `json:"hash"` // of the event at the cursor
}

// PumpAudit gives sink all events that it has not acknowledged yet, and returns how
// many. name is that of the sink, and stays the same for good. Call it again when
// there may be more. It fails with ErrEpochLog if the store went back in time.
func PumpAudit(ctx context.Context, be Backend, name string, sink AuditSink) (int, error) {
	if name == "" || sink == nil {
		return 0, errors.New("an audit sink needs a name")
	}
	raw, ok, err := be.GetKV(ctx, sinkNamespace, name)
	if err != nil {
		return 0, err
	}
	var st sinkState
	if ok {
		if err := json.Unmarshal(raw, &st); err != nil {
			return 0, err
		}
		if err := checkCursor(ctx, be, EventCursor{st.XID, st.ID}, st.Hash); err != nil {
			return 0, err
		}
	}
	n := 0
	for {
		events, err := be.ListEventsSince(ctx, EventCursor{st.XID, st.ID}, sinkBatch)
		if err != nil || len(events) == 0 {
			return n, err
		}
		if err := sink.WriteAudit(ctx, events); err != nil {
			return n, err
		}
		last := events[len(events)-1]
		st = sinkState{last.Cursor.XID, last.Cursor.ID, last.Event.EventHash}
		err = be.UpdateKV(ctx, sinkNamespace, name, func(cur []byte, exists bool) ([]byte, error) {
			var now sinkState
			if exists {
				if err := json.Unmarshal(cur, &now); err != nil {
					return nil, err
				}
			}
			if last.Cursor.Before(EventCursor{now.XID, now.ID}) {
				return cur, nil // another server is ahead
			}
			return json.Marshal(st)
		})
		if err != nil {
			return n, err
		}
		n += len(events)
	}
}
