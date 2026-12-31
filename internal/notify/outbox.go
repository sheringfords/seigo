package notify

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	DefaultOutboxMaxAttempts = 8
	DefaultOutboxConcurrency = 4
	outboxBaseBackoff        = 2 * time.Second
	outboxMaxBackoff         = 5 * time.Minute

	// outboxClaimBatch bounds the rows of one drain. A claim holds as many
	// rows as are sent at once, so no row waits for a turn while its claim
	// runs out.
	outboxClaimBatch = 64
	// outboxClaimFor outlasts one delivery (outboxSendFor) with room for the
	// record of its outcome.
	outboxClaimFor  = 45 * time.Second
	outboxSendFor   = 15 * time.Second
	outboxRecordFor = 10 * time.Second
)

// EnqueueOutbox persists an outbound webhook notification into the durable
// relational webhook_outbox table (falling back to KV if backend is a mock).
// Calling EnqueueOutbox never performs blocking network I/O on the request path.
func EnqueueOutbox(ctx context.Context, backend store.Backend, id, targetURL string, format Format, chatID string, event Event, now time.Time) error {
	if format == "" {
		format = Generic
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	nowUTC := now.UTC().Format(time.RFC3339Nano)
	expUTC := event.ExpiresAt.UTC().Format(time.RFC3339Nano)
	if rel, ok := backend.(store.RelationalStore); ok {
		return rel.EnqueueWebhookOutbox(ctx, store.OutboxRow{
			ID:            id,
			EventID:       event.ID,
			Kind:          event.Kind,
			URL:           targetURL,
			Format:        string(format),
			ChatID:        chatID,
			EventJSON:     string(raw),
			Status:        "pending",
			Attempts:      0,
			MaxAttempts:   DefaultOutboxMaxAttempts,
			NextAttemptAt: nowUTC,
			ExpiresAt:     expUTC,
			CreatedAt:     nowUTC,
			UpdatedAt:     nowUTC,
		})
	}
	return backend.UpdateKV(ctx, "server_notify_outbox", id, func(current []byte, exists bool) ([]byte, error) {
		if exists {
			return current, nil
		}
		return json.Marshal(struct {
			Event     Event `json:"event"`
			Delivered bool  `json:"delivered"`
		}{Event: event})
	})
}

// Failure is an attempt to deliver that did not work, or a message that ended without
// one. Err never has a URL, because the path of a chat webhook is its password.
type Failure struct {
	Callback bool // to the URL of a caller, not to that of the operator
	ID       string
	EventID  string
	Kind     string
	Attempt  int
	Dropped  bool // no other attempt follows
	Err      error
}

// Report is told about each Failure. A nil Report writes to the standard log.
type Report func(Failure)

func (r Report) tell(row store.OutboxRow, dropped bool, err error) {
	f := Failure{Callback: row.Format == store.CallbackFormat, ID: row.ID, EventID: row.EventID, Kind: row.Kind, Attempt: row.Attempts + 1, Dropped: dropped, Err: err}
	if r == nil {
		r = func(f Failure) { f.Log(logging.Or(nil)) }
	}
	r(f)
}

// Log writes f as one record.
func (f Failure) Log(l *slog.Logger) {
	what, level := "a notification was not delivered", slog.LevelWarn
	if f.Callback {
		what = "a callback was not delivered"
	}
	next := "it is sent again later"
	if f.Dropped {
		level, next = slog.LevelError, "it is not sent again"
	}
	l.Log(context.Background(), level, what, "id", f.ID, "event_id", f.EventID, "kind", f.Kind, "attempt", f.Attempt, "next", next, "error", f.Err)
}

// pruneOutbox deletes what is past its expiry, and reports what nobody received.
func pruneOutbox(ctx context.Context, rel store.RelationalStore, nowUTC string, report Report) error {
	_, lost, err := rel.PruneWebhookOutbox(ctx, nowUTC)
	if err != nil {
		return fmt.Errorf("delete what is expired from the webhook outbox: %w", err)
	}
	for _, row := range lost {
		row.Attempts-- // no attempt was made now
		report.tell(row, true, errors.New("it expired, and no delivery is on record"))
	}
	return nil
}

// DrainOutbox delivers due pending rows from webhook_outbox concurrently with
// bounded concurrency, exponential backoff on failure, max-retry dead-lettering,
// and TTL pruning. Designed to run inside the HA LeaderLoop sweep.
//
// Overlapping drains are safe: each row belongs to one drain from its claim to
// its recorded outcome. Delivery is at least once, not exactly once. A drain
// that stops between the send and the record leaves the row to the next one,
// and the receiver tells the repeat by the event ID.
func DrainOutbox(ctx context.Context, backend store.Backend, webhook *Webhook, maxConcurrency int, now time.Time, report Report) (int, error) {
	if backend == nil || webhook == nil {
		return 0, nil
	}
	rel, ok := backend.(store.RelationalStore)
	if !ok {
		return 0, nil
	}
	if maxConcurrency <= 0 {
		maxConcurrency = DefaultOutboxConcurrency
	}
	nowUTC := now.UTC().Format(time.RFC3339Nano)
	// What is due is sent even if this fails.
	pruned := pruneOutbox(ctx, rel, nowUTC, report)

	n, err := outboxDrain{claim: rel.ClaimDueWebhookOutbox, most: outboxClaimBatch, atOnce: maxConcurrency, sendFor: outboxSendFor, now: now, report: report,
		send: func(ctx context.Context, r store.OutboxRow) error {
			var ev Event
			if err := json.Unmarshal([]byte(r.EventJSON), &ev); err != nil {
				return errUndeliverable{errors.New("invalid event payload")}
			}
			format := Format(r.Format)
			if format == "" {
				format = Generic
			}
			return webhook.Deliver(ctx, r.URL, format, r.ChatID, ev)
		}}.run(ctx, rel)
	return n, errors.Join(pruned, err)
}

const (
	// callbackBatch and callbackDrainFor bound what the callbacks of one sweep cost.
	// Callers choose where they go, so some receivers are slow or gone.
	callbackBatch       = 256
	callbackConcurrency = 16
	callbackSendFor     = 5 * time.Second
	callbackDrainFor    = 10 * time.Second
)

// DrainCallbacks sends the callbacks that are due, in the way of DrainOutbox: at least
// once each, and with the same ID each time. It reads and writes the outbox only. No
// run is looked at or changed, whatever a receiver answers.
func DrainCallbacks(ctx context.Context, rel store.RelationalStore, c *Callbacks, now time.Time, report Report) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, callbackDrainFor)
	defer cancel()
	if err := pruneOutbox(ctx, rel, now.UTC().Format(time.RFC3339Nano), report); err != nil {
		return 0, err
	}
	return outboxDrain{claim: rel.ClaimDueCallbacks, most: callbackBatch, atOnce: callbackConcurrency, sendFor: callbackSendFor, now: now, report: report,
		send: func(ctx context.Context, r store.OutboxRow) error {
			return c.Send(ctx, r.URL, r.ID, []byte(r.EventJSON))
		}}.run(ctx, rel)
}

// errUndeliverable is a failure that no other attempt can mend.
type errUndeliverable struct{ error }

func (e errUndeliverable) Unwrap() error { return e.error }

// outboxDrain sends the due rows of one kind.
type outboxDrain struct {
	claim   func(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]store.OutboxRow, error)
	send    func(ctx context.Context, r store.OutboxRow) error
	most    int // rows in all
	atOnce  int
	sendFor time.Duration
	now     time.Time
	report  Report
}

func (d outboxDrain) run(ctx context.Context, rel store.RelationalStore) (int, error) {
	claimToken := make([]byte, 16)
	if _, err := rand.Read(claimToken); err != nil {
		return 0, err
	}
	token := hex.EncodeToString(claimToken)
	nowUTC := d.now.UTC().Format(time.RFC3339Nano)

	delivered := 0
	for claimed := 0; claimed < d.most && ctx.Err() == nil; {
		claimedAt := time.Now()
		rows, err := d.claim(ctx, nowUTC, token, outboxClaimFor, min(d.atOnce, d.most-claimed))
		if err != nil {
			return delivered, err
		}
		if len(rows) == 0 {
			break
		}
		claimed += len(rows)
		// A claim that took long to arrive leaves less time to send.
		sendCtx, cancel := context.WithDeadline(ctx, claimedAt.Add(d.sendFor))
		var ok atomic.Int64
		var wg sync.WaitGroup
		for _, row := range rows {
			wg.Go(func() {
				if d.deliver(sendCtx, rel, row, token) {
					ok.Add(1)
				}
			})
		}
		wg.Wait()
		cancel()
		delivered += int(ok.Load())
	}
	return delivered, nil
}

// deliver sends one claimed row and records the outcome. A sweep that is stopped
// meanwhile still records it: a delivery that is not written down would be repeated.
// The claim token protects the row then, not the leadership.
func (d outboxDrain) deliver(ctx context.Context, rel store.RelationalStore, r store.OutboxRow, token string) bool {
	nowUTC := d.now.UTC().Format(time.RFC3339Nano)
	record := func(write func(context.Context) error) error {
		recordCtx, cancel := context.WithTimeout(store.WithoutLeadership(context.WithoutCancel(ctx)), outboxRecordFor)
		defer cancel()
		var err error
		for try := range 3 {
			if err = write(recordCtx); err == nil || errors.Is(err, store.ErrOutboxClaimLost) {
				return err
			}
			select {
			case <-recordCtx.Done():
				return err
			case <-time.After(time.Duration(try+1) * 50 * time.Millisecond):
			}
		}
		return err
	}
	if err := d.send(ctx, r); err != nil {
		attempt := r.Attempts + 1
		never := errors.As(err, new(errUndeliverable))
		dead := never || attempt >= r.MaxAttempts && r.MaxAttempts > 0
		nextAt := d.now.UTC().Add(outboxBackoff(attempt)).Format(time.RFC3339Nano)
		lost := record(func(ctx context.Context) error {
			return rel.RecordWebhookOutboxFailure(ctx, r.ID, token, nextAt, err.Error(), nowUTC, dead)
		})
		if lost != nil { // the row is still pending, so the next sweep takes it
			dead, err = false, errors.Join(err, fmt.Errorf("the failure is not on record: %w", lost))
		}
		d.report.tell(r, dead, err)
		return false
	}
	if err := record(func(ctx context.Context) error {
		return rel.MarkWebhookOutboxDelivered(ctx, r.ID, token, nowUTC)
	}); err != nil {
		d.report.tell(r, false, fmt.Errorf("the receiver has it, but that is not on record: %w", err))
		return false
	}
	return true
}

func outboxBackoff(attempt int) time.Duration {
	if attempt <= 1 {
		return outboxBaseBackoff
	}
	shift := attempt - 1
	if shift > 10 {
		shift = 10
	}
	d := outboxBaseBackoff * time.Duration(1<<shift)
	if d > outboxMaxBackoff {
		return outboxMaxBackoff
	}
	return d
}
