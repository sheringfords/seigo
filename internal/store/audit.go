package store

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"reflect"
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

// plus adds the gaps of o. The last event is the later one of the two; o is
// taken as later if their times do not say.
func (g AuditGaps) plus(o AuditGaps) AuditGaps {
	if o.Count == 0 {
		return g
	}
	last := o
	if g.Count > 0 {
		a, aErr := time.Parse(time.RFC3339Nano, g.At)
		b, bErr := time.Parse(time.RFC3339Nano, o.At)
		if aErr == nil && bErr == nil && a.After(b) {
			last = g
		}
	}
	last.Count = g.Count + o.Count
	return last
}

// memoryGaps are the gaps of one backend that are not known to be in its store.
type memoryGaps struct {
	waiting  AuditGaps
	inFlight AuditGaps // being written now, by one flush at a time
}

// auditState holds the gaps that are not in the store yet, by backend: a store
// that refuses an event often refuses the count as well.
var auditState = struct {
	sync.Mutex
	gaps     map[any]memoryGaps
	flushes  int64 // successful ones, of all backends
	warnings io.Writer
}{gaps: map[any]memoryGaps{}, warnings: os.Stderr}

// auditKey is the key of be in auditState. A backend that cannot be a map key
// shares the entry of its type.
func auditKey(be Backend) any {
	if reflect.ValueOf(be).Comparable() {
		return be
	}
	return reflect.TypeOf(be)
}

// RecordAudit appends an event that no state change depends on, such as the
// reason of a refusal. The refusal stands when the event cannot be written, but
// the gap does not stay silent: it is reported (SetAuditWarnings) and counted, in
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
	for flushAuditGaps(ctx, be) {
	}
}

// flushAuditGaps writes the waiting gaps of be into its store, and reports
// whether it did. While another flush of be runs it leaves them to that one,
// which looks again when it is done.
func flushAuditGaps(ctx context.Context, be Backend) (written bool) {
	key := auditKey(be)
	auditState.Lock()
	g := auditState.gaps[key]
	if g.inFlight.Count > 0 || g.waiting.Count == 0 {
		auditState.Unlock()
		return false
	}
	gaps := g.waiting
	auditState.gaps[key] = memoryGaps{inFlight: gaps}
	auditState.Unlock()

	defer func() { // also if the store panics
		auditState.Lock()
		defer auditState.Unlock()
		g := auditState.gaps[key]
		g.inFlight = AuditGaps{}
		if written {
			auditState.flushes++
		} else {
			g.waiting = gaps.plus(g.waiting)
		}
		if g.waiting.Count == 0 {
			delete(auditState.gaps, key)
		} else {
			auditState.gaps[key] = g
		}
	}()
	if err := be.UpdateKV(ctx, auditNamespace, auditGapsKey, func(cur []byte, exists bool) ([]byte, error) {
		var stored AuditGaps
		if exists {
			if err := json.Unmarshal(cur, &stored); err != nil {
				return nil, err
			}
		}
		return json.Marshal(stored.plus(gaps))
	}); err != nil {
		auditWarnf("the count of missing events (%d) is only in memory so far: %v", gaps.Count, err)
		return false
	}
	return true
}

func keepAuditGaps(be Backend, gaps AuditGaps) {
	auditState.Lock()
	defer auditState.Unlock()
	key := auditKey(be)
	g := auditState.gaps[key]
	g.waiting = g.waiting.plus(gaps)
	auditState.gaps[key] = g
}

// SetAuditWarnings sends the warnings about missing events of this process to w. They
// go to standard error before that.
func SetAuditWarnings(w io.Writer) {
	auditState.Lock()
	defer auditState.Unlock()
	auditState.warnings = w
}

func auditWarnf(format string, args ...any) {
	auditState.Lock()
	defer auditState.Unlock()
	fmt.Fprintln(auditState.warnings, "seigo: audit gap: "+proof.RedactTextSecrets(fmt.Sprintf(format, args...)))
}

// ReadAuditGaps returns the gaps on record and those that are only known to this
// process so far. It leaves none out. Gaps that are being written this moment
// can count twice.
func ReadAuditGaps(ctx context.Context, be Backend) (AuditGaps, error) {
	for try := 0; ; try++ {
		auditState.Lock()
		g, before := auditState.gaps[auditKey(be)], auditState.flushes
		auditState.Unlock()
		memory := g.inFlight.plus(g.waiting)
		raw, exists, err := be.GetKV(ctx, auditNamespace, auditGapsKey)
		if err != nil {
			return memory, err
		}
		var stored AuditGaps
		if exists {
			if err := json.Unmarshal(raw, &stored); err != nil {
				return memory, err
			}
		}
		auditState.Lock()
		same := auditState.flushes == before
		auditState.Unlock()
		// After a flush in between, what was in memory can be in stored as well.
		if same || memory.Count == 0 || try == 3 {
			return stored.plus(memory), nil
		}
	}
}
