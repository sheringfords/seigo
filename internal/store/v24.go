package store

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/proof"
)

// Migration v24: answers that are no text, and where a claim was made.
//
// A target can answer with a PDF, with gzip or with protobuf. PostgreSQL refuses a
// NUL byte and invalid UTF-8 in a TEXT column, so the outcome of a call that
// succeeded could not be stored. Such an answer is stored in base64, and
// target_output_encoding says so. Rows of an older version have no encoding and are
// read as they are.
//
// dispatch_host says in whose list of processes dispatch_pid is to be looked up.

// V24MigrationsSQL returns the statements of migration v24, the same for both
// databases.
func V24MigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN target_output_encoding TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runs ADD COLUMN dispatch_host TEXT NOT NULL DEFAULT ''`,
	}
}

// OutputBase64 is the encoding of an answer that is no text.
const OutputBase64 = "base64"

func isText(s string) bool { return utf8.ValidString(s) && strings.IndexByte(s, 0) < 0 }

// EncodeOutput returns output in a form that every column and every JSON document can
// hold, and its encoding: "" for text, which stays as it is, or OutputBase64.
func EncodeOutput(output string) (text, encoding string) {
	if isText(output) {
		return output, ""
	}
	return base64.StdEncoding.EncodeToString([]byte(output)), OutputBase64
}

// DecodeOutput is the inverse of EncodeOutput.
func DecodeOutput(text, encoding string) (string, error) {
	switch encoding {
	case "":
		return text, nil
	case OutputBase64:
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return "", fmt.Errorf("%w: target_output: %w", ErrMalformedRun, err)
		}
		return string(b), nil
	}
	return "", fmt.Errorf("%w: target_output has the unknown encoding %q", ErrMalformedRun, encoding)
}

// printable is s for a column that people read. It can quote what a target said, and
// that must not keep the outcome from being stored.
func printable(s string) string {
	if isText(s) {
		return s
	}
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
}

// printableEvent does the same for an event, before it is signed.
func printableEvent(ev proof.Event) proof.Event {
	ev.Summary, ev.Actor = printable(ev.Summary), printable(ev.Actor)
	if ev.Details != nil {
		ev.Details, _ = printableAny(ev.Details).(map[string]any)
	}
	return ev
}

func printableAny(v any) any {
	switch v := v.(type) {
	case string:
		return printable(v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for name, x := range v {
			out[printable(name)] = printableAny(x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = printableAny(x)
		}
		return out
	}
	return v
}

// ProcessSpace names the list of processes that this process is in: the boot of the
// machine and, on Linux, the PID namespace. Two containers on one machine have the
// same files and other lists, and a PID of one means nothing in the other. "" means
// that it is not known.
var ProcessSpace = sync.OnceValue(func() string {
	if runtime.GOOS != "linux" {
		name, err := os.Hostname()
		if err != nil {
			return ""
		}
		return runtime.GOOS + ":" + name
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	space, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(boot)) + ":" + space
})

// Grant is a claim as the store recorded it.
type Grant struct {
	Generation int64
	// ExpiresAt and DeadlineAt are when the lease and the attempt end by the clock of
	// the store.
	ExpiresAt, DeadlineAt string
}

// Verdict is what becomes of a claim that nobody holds any more.
type Verdict struct {
	State string
	Why   string
	Event proof.Event
}

// Recovery ends a claim whose holder is gone.
type Recovery struct {
	RunID      string
	Owner      string
	Generation int64
	// Gone says that the process of the holder is known to have ended. Without it the
	// lease must be over.
	Gone bool
	// Now is the clock of the caller. Only SQLite uses it.
	Now       time.Time
	UpdatedAt string
	// Unsent is for a claim that was never used, so that nothing was sent under it,
	// and Sent for every other one.
	Unsent, Sent Verdict
}

// recoverDispatch decides and writes in one transaction. A use, a renewal or a
// settlement of the same claim comes before it, and then counts, or after it, and
// then finds that the claim is gone.
func recoverDispatch(ctx context.Context, tx eventTx, lock string, id *proof.Identity, r Recovery) (v Verdict, ok bool, err error) {
	l, held, err := readLease(ctx, tx, lock, r.RunID, r.Owner, r.Generation)
	if err != nil || !held {
		return v, false, err
	}
	now, err := tx.now(ctx, r.Now)
	if err != nil {
		return v, false, err
	}
	if !r.Gone && before(now, l.expiresAt) {
		return v, false, nil
	}
	v = r.Sent
	if l.spent < l.generation {
		v = r.Unsent
	}
	if err := ValidateRunTransition(StateDispatched, v.State); err != nil {
		return v, false, err
	}
	if err := checkTransitionEvents(r.RunID, []proof.Event{v.Event}); err != nil {
		return v, false, err
	}
	if _, err := tx.exec(ctx, `UPDATE runs SET state = $1, dispatch_pid = 0, dispatch_owner = '', lease_expires_at = '', error_summary = $2, updated_at = $3 WHERE id = $4`,
		v.State, printable(v.Why), r.UpdatedAt, r.RunID); err != nil {
		return v, false, err
	}
	return v, true, tx.append(ctx, id, v.Event)
}

// RecoverDispatch implements Backend.
func (s *Store) RecoverDispatch(ctx context.Context, id *proof.Identity, r Recovery) (v Verdict, ok bool, err error) {
	err = s.eventWrite(ctx, func(tx eventTx) error {
		v, ok, err = recoverDispatch(ctx, tx, "", id, r)
		return err
	})
	return v, ok && err == nil, err
}

// RecoverDispatch implements Backend on PostgreSQL.
func (p *PostgresStore) RecoverDispatch(ctx context.Context, id *proof.Identity, r Recovery) (v Verdict, ok bool, err error) {
	err = p.eventWrite(ctx, func(tx eventTx) error {
		v, ok, err = recoverDispatch(ctx, tx, forUpdate, id, r)
		return err
	})
	return v, ok && err == nil, err
}
