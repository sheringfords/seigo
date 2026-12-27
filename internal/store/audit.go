package store

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// The count of audit events that could not be written, in the key-value table.
const (
	auditNamespace = "audit"
	auditGapsKey   = "gaps"
)

// AuditGaps says how many events are missing from the signed log because they
// could not be written, and which one was the last.
type AuditGaps struct {
	Count     int64  `json:"count"`
	RunID     string `json:"last_run_id,omitempty"`
	EventType string `json:"last_event_type,omitempty"`
	At        string `json:"last_at,omitempty"`
}

func (g AuditGaps) plus(o AuditGaps) AuditGaps {
	if o.Count == 0 {
		return g
	}
	o.Count += g.Count
	return o
}

// auditState holds the gaps that are not in the store yet, by backend: a store
// that refuses an event often refuses the count as well.
var auditState = struct {
	sync.Mutex
	pending  map[Backend]AuditGaps
	warnings io.Writer
}{pending: map[Backend]AuditGaps{}, warnings: os.Stderr}

// RecordAudit appends an event that no state change depends on, such as the
// reason of a refusal. The refusal stands when the event cannot be written, but
// the gap does not stay silent: it is reported on standard error and counted, in
// the store as soon as that accepts it (ReadAuditGaps, /v1/health?deep=1).
//
// An event that goes with a state change belongs in the transaction of that
// change, and one that must precede a dispatch has to stop it: use AppendEvent
// there and return its error. ctx may be cancelled; the event is written anyway.
func RecordAudit(ctx context.Context, be Backend, id *proof.Identity, ev proof.Event) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err := be.AppendEvent(ctx, id, ev)
	if err != nil {
		keepAuditGaps(be, AuditGaps{Count: 1, RunID: ev.RunID, EventType: ev.EventType, At: ev.TimestampUTC})
		auditWarnf("event %s of run %s was not written: %v", ev.EventType, ev.RunID, err)
	}
	auditState.Lock()
	gaps, ok := auditState.pending[be]
	delete(auditState.pending, be)
	auditState.Unlock()
	if !ok {
		return
	}
	if err := be.UpdateKV(ctx, auditNamespace, auditGapsKey, func(cur []byte, exists bool) ([]byte, error) {
		var stored AuditGaps
		if exists {
			if err := json.Unmarshal(cur, &stored); err != nil {
				return nil, err
			}
		}
		return json.Marshal(stored.plus(gaps))
	}); err != nil {
		keepAuditGaps(be, gaps)
		auditWarnf("the count of missing events (%d) is only in memory so far: %v", gaps.Count, err)
	}
}

func keepAuditGaps(be Backend, gaps AuditGaps) {
	auditState.Lock()
	defer auditState.Unlock()
	auditState.pending[be] = auditState.pending[be].plus(gaps)
}

func auditWarnf(format string, args ...any) {
	auditState.Lock()
	defer auditState.Unlock()
	fmt.Fprintln(auditState.warnings, "seigo: audit gap: "+proof.RedactTextSecrets(fmt.Sprintf(format, args...)))
}

// ReadAuditGaps returns the gaps on record and those that are only known to this
// process so far.
func ReadAuditGaps(ctx context.Context, be Backend) (AuditGaps, error) {
	auditState.Lock()
	pending := auditState.pending[be]
	auditState.Unlock()
	raw, exists, err := be.GetKV(ctx, auditNamespace, auditGapsKey)
	if err != nil {
		return pending, err
	}
	var stored AuditGaps
	if exists {
		if err := json.Unmarshal(raw, &stored); err != nil {
			return pending, err
		}
	}
	return stored.plus(pending), nil
}
