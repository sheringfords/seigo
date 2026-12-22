package notify

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

const (
	DefaultOutboxMaxAttempts = 8
	DefaultOutboxConcurrency = 4
	outboxBaseBackoff        = 2 * time.Second
	outboxMaxBackoff         = 5 * time.Minute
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

// DrainOutbox delivers due pending rows from webhook_outbox concurrently with
// bounded concurrency, exponential backoff on failure, max-retry dead-lettering,
// and TTL pruning. Designed to run inside the HA LeaderLoop sweep.
func DrainOutbox(ctx context.Context, backend store.Backend, webhook *Webhook, maxConcurrency int, now time.Time) (int, error) {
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
	_, _ = rel.PruneWebhookOutbox(ctx, nowUTC)

	due, err := rel.ListDueWebhookOutbox(ctx, nowUTC, 64)
	if err != nil {
		return 0, err
	}
	if len(due) == 0 {
		return 0, nil
	}

	sem := make(chan struct{}, maxConcurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	delivered := 0

	for _, row := range due {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(r store.OutboxRow) {
			defer wg.Done()
			defer func() { <-sem }()
			var ev Event
			if err := json.Unmarshal([]byte(r.EventJSON), &ev); err != nil {
				_ = rel.RecordWebhookOutboxFailure(ctx, r.ID, nowUTC, "invalid event payload", nowUTC, true)
				return
			}
			format := Format(r.Format)
			if format == "" {
				format = Generic
			}
			if err := webhook.Deliver(ctx, r.URL, format, r.ChatID, ev); err != nil {
				nextAttempt := r.Attempts + 1
				dead := nextAttempt >= r.MaxAttempts && r.MaxAttempts > 0
				backoff := outboxBackoff(nextAttempt)
				nextAt := now.UTC().Add(backoff).Format(time.RFC3339Nano)
				_ = rel.RecordWebhookOutboxFailure(ctx, r.ID, nextAt, err.Error(), nowUTC, dead)
				return
			}
			if err := rel.MarkWebhookOutboxDelivered(ctx, r.ID, nowUTC); err == nil {
				mu.Lock()
				delivered++
				mu.Unlock()
			}
		}(row)
	}
	wg.Wait()
	return delivered, nil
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
