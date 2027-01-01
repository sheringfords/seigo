package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
)

const (
	DefaultTimeout = 3 * time.Second
	// DefaultMaxInFlight bounds concurrent webhook delivery goroutines.
	DefaultMaxInFlight = 64
)

// Payload is the JSON body POSTed to a configured webhook URL when a Run enters
// UNCERTAIN or blocks a blind replay, and when the disk of the state directory is
// almost full. No run belongs to that last one.
type Payload struct {
	Event          string `json:"event"`
	RunID          string `json:"run_id"`
	ActionName     string `json:"action_name"`
	IdempotencyKey string `json:"idempotency_key"`
	State          string `json:"state"`
	Detail         string `json:"detail,omitempty"`
	TimestampUTC   string `json:"timestamp_utc"`
}

// Notifier dispatches non-blocking, timeout-bounded JSON POST webhook alerts. Each
// alert has one attempt. One that does not arrive is logged and counted.
type Notifier struct {
	URL         string
	Timeout     time.Duration
	Client      *http.Client
	Log         *slog.Logger      // nil: standard error
	Metrics     *metrics.Registry // nil: not counted
	MaxInFlight int               // 0 uses DefaultMaxInFlight

	wg      sync.WaitGroup
	mu      sync.Mutex
	pending map[*Payload]bool // on their way; whoever takes one out says what became of it
}

// New resolves the webhook URL from explicitFlag or SEIGO_WEBHOOK_URL.
// Returns nil if neither is set.
func New(explicitFlag string) *Notifier {
	u := strings.TrimSpace(explicitFlag)
	if u == "" {
		u = strings.TrimSpace(os.Getenv("SEIGO_WEBHOOK_URL"))
	}
	if u == "" {
		return nil
	}
	return &Notifier{
		URL:     u,
		Timeout: DefaultTimeout,
		Client:  &http.Client{Timeout: DefaultTimeout, CheckRedirect: keepPost},
	}
}

// keepPost follows a redirect only while the alert is still in it. After a 301, 302 or
// 303 net/http asks for the new place with GET, so its 200 says nothing about the alert.
func keepPost(r *http.Request, via []*http.Request) error {
	if r.Method != http.MethodPost {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// Emit sends p asynchronously without blocking the caller or failing execution.
func (n *Notifier) Emit(p Payload) {
	if n == nil || strings.TrimSpace(n.URL) == "" {
		return
	}
	if p.TimestampUTC == "" {
		p.TimestampUTC = time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	body, err := json.Marshal(p)
	if err != nil {
		n.failed(p, errors.New("the alert cannot be written as JSON"))
		return
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: timeout, CheckRedirect: keepPost}
	}

	limit := n.MaxInFlight
	if limit <= 0 {
		limit = DefaultMaxInFlight
	}
	n.mu.Lock()
	if len(n.pending) >= limit {
		n.mu.Unlock()
		n.failed(p, errors.New("too many alerts are in flight"))
		return
	}
	if n.pending == nil {
		n.pending = map[*Payload]bool{}
	}
	n.pending[&p] = true
	n.mu.Unlock()
	n.wg.Go(func() {
		n.done(&p, n.send(client, timeout, body))
	})
}

func (n *Notifier) send(client *http.Client, timeout time.Duration, body []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewReader(body))
	if err != nil {
		return errors.New("the webhook URL cannot be used")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "seigo-webhook")
	resp, err := client.Do(req)
	if err != nil {
		return reason(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("the webhook answered with status %d", resp.StatusCode)
	}
	return nil
}

// done ends an alert once. Flush can have given it up before its answer came.
func (n *Notifier) done(p *Payload, err error) {
	n.mu.Lock()
	mine := n.pending[p]
	delete(n.pending, p)
	n.mu.Unlock()
	if mine && err != nil {
		n.failed(*p, err)
	}
}

func (n *Notifier) failed(p Payload, err error) {
	n.Metrics.AlertFailed(metrics.Webhook, true)
	logging.Or(n.Log).Error("an alert was not delivered", "event", p.Event, "run_id", p.RunID, "action", p.ActionName, "state", p.State, "error", err)
}

// reason says why a request failed, without the text of net/http: it has the URL, and
// the path of a chat webhook is its password.
func reason(err error) error {
	var timeout interface{ Timeout() bool }
	switch {
	case errors.As(err, &timeout) && timeout.Timeout():
		return errors.New("the webhook did not answer in time")
	case errors.As(err, new(*net.DNSError)):
		return errors.New("the host of the webhook was not found")
	}
	if no := syscall.Errno(0); errors.As(err, &no) {
		return fmt.Errorf("the webhook was not reached: %w", no)
	}
	return errors.New("the request to the webhook failed")
}

// Flush waits up to maxWait for in-flight asynchronous alerts to finish before process exit.
// Those that did not finish count as lost.
func (n *Notifier) Flush(maxWait time.Duration) {
	if n == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		n.wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		// The process ends, and nobody else sends them.
		n.mu.Lock()
		left := slices.Collect(maps.Keys(n.pending))
		n.mu.Unlock()
		for _, p := range left {
			n.done(p, errors.New("the process ended before the webhook answered"))
		}
	}
}
