package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const DefaultTimeout = 3 * time.Second

// Payload is the JSON body POSTed to a configured webhook URL when a Run enters
// UNCERTAIN or blocks a blind replay.
type Payload struct {
	Event          string `json:"event"`
	RunID          string `json:"run_id"`
	ActionName     string `json:"action_name"`
	IdempotencyKey string `json:"idempotency_key"`
	State          string `json:"state"`
	Detail         string `json:"detail,omitempty"`
	TimestampUTC   string `json:"timestamp_utc"`
}

// Notifier dispatches non-blocking, timeout-bounded JSON POST webhook alerts.
type Notifier struct {
	URL     string
	Timeout time.Duration
	Client  *http.Client

	wg sync.WaitGroup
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
		Client:  &http.Client{Timeout: DefaultTimeout},
	}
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
		return
	}
	timeout := n.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	client := n.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.URL, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "seigo-webhook")
		resp, err := client.Do(req)
		if err != nil {
			return
		}
		_ = resp.Body.Close()
	}()
}

// Flush waits up to maxWait for in-flight asynchronous alerts to finish before process exit.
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
	}
}
