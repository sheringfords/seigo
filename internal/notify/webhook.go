// Package notify provides authenticated asynchronous approval notifications.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

var (
	ErrSignature = errors.New("invalid webhook signature or timestamp")
	ErrCallback  = errors.New("invalid, expired, or consumed approval callback")
)

const (
	ApprovalPending    = "approval.pending"
	AirlockQuarantined = "airlock.quarantined"
	MaxWebhookBody     = 64 * 1024
)

type Format string

const (
	Generic  Format = "generic"
	Slack    Format = "slack"
	Telegram Format = "telegram"
	Discord  Format = "discord"
)

// Event deliberately omits run inputs, credentials, and arbitrary target output.
// Summary must be a redacted, operator-safe description supplied by the caller.
type Event struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	Nonce     string    `json:"nonce"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Callback struct {
	Kind     string `json:"kind"`
	EventID  string `json:"event_id"`
	Nonce    string `json:"nonce"`
	Decision string `json:"decision"` // approve | deny
	Approver string `json:"approver"` // identity vouched for by the authenticated bridge
}

type callbackRecord struct {
	EventID   string    `json:"event_id"`
	Kind      string    `json:"kind"`
	ExpiresAt time.Time `json:"expires_at"`
	Consumed  bool      `json:"consumed"`
	Callback  *Callback `json:"callback,omitempty"`
}

// Webhook uses separate directional keys to prevent reflecting a signed outbound
// message into an approval callback. Construct a distinct instance per integration.
// All replicas of that integration must share Backend and the inbound key.
type Webhook struct {
	backend     store.Backend
	namespace   string
	outboundKey []byte
	inboundKey  []byte
	now         func() time.Time
	window      time.Duration
	client      *http.Client
}

func NewWebhook(backend store.Backend, outboundKey, inboundKey []byte) (*Webhook, error) {
	if backend == nil || len(outboundKey) < 32 || len(inboundKey) < 32 || hmac.Equal(outboundKey, inboundKey) {
		return nil, errors.New("durable backend and distinct inbound/outbound keys of at least 32 bytes required")
	}
	return &Webhook{backend: backend, namespace: "mesh_webhook_nonces:" + nonceKey(string(inboundKey)), outboundKey: bytes.Clone(outboundKey), inboundKey: bytes.Clone(inboundKey), now: time.Now, window: 5 * time.Minute, client: &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Prepare persists a one-use callback nonce before any delivery. Retain the event
// for retries; do not create a new approval when a delivery outcome is ambiguous.
func (w *Webhook) Prepare(ctx context.Context, id, kind, summary string, ttl time.Duration) (Event, error) {
	if id == "" || len(id) > 256 || (kind != ApprovalPending && kind != AirlockQuarantined) || len(summary) > 8192 || ttl <= 0 || ttl > 24*time.Hour {
		return Event{}, ErrCallback
	}
	if err := w.prune(ctx); err != nil {
		return Event{}, err
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Event{}, err
	}
	event := Event{ID: id, Kind: kind, Summary: summary, Nonce: hex.EncodeToString(nonce[:]), ExpiresAt: w.now().Add(ttl)}
	err := w.backend.UpdateKV(ctx, w.namespace, nonceKey(event.Nonce), func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, ErrCallback
		}
		return json.Marshal(callbackRecord{EventID: id, Kind: kind, ExpiresAt: event.ExpiresAt})
	})
	if err != nil {
		return Event{}, err
	}
	return event, nil
}

func nonceKey(nonce string) string {
	sum := sha256.Sum256([]byte(nonce))
	return hex.EncodeToString(sum[:])
}

// FormatEvent returns provider-specific JSON. A trusted bridge must transform
// native chat interactions into the signed Callback format; provider request
// authentication and operator authorization remain mandatory at that bridge.
func FormatEvent(format Format, event Event, chatID string) ([]byte, error) {
	text := event.Kind + ": " + event.Summary + "\nEvent: " + event.ID + "\nNonce: " + event.Nonce
	var payload any
	switch format {
	case Generic:
		payload = event
	case Slack:
		payload = map[string]any{"blocks": []any{map[string]any{"type": "section", "text": map[string]any{"type": "plain_text", "text": text}}}}
	case Telegram:
		if chatID == "" {
			return nil, errors.New("Telegram chat ID required")
		}
		payload = map[string]any{"chat_id": chatID, "text": text, "link_preview_options": map[string]any{"is_disabled": true}}
	case Discord:
		// Discord caps content at 2000 characters. Fail explicitly rather than losing
		// the approval reference or nonce through truncation.
		if len([]rune(text)) > 2000 {
			return nil, errors.New("Discord notification exceeds 2000 characters")
		}
		payload = map[string]any{"content": text, "allowed_mentions": map[string]any{"parse": []string{}}}
	default:
		return nil, errors.New("unsupported webhook format")
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if len(body) > MaxWebhookBody {
		return nil, errors.New("webhook body too large")
	}
	return body, nil
}

// SignWebhook signs exactly decimal timestamp + '.' + raw body. Keys must have
// at least 32 random bytes. Verification uses a distinct inbound key.
func SignWebhook(key, body []byte, now time.Time) (string, error) {
	if len(key) < 32 || len(body) > MaxWebhookBody {
		return "", ErrSignature
	}
	timestamp := strconv.FormatInt(now.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(timestamp + "."))
	_, _ = mac.Write(body)
	return "t=" + timestamp + ",v1=" + hex.EncodeToString(mac.Sum(nil)), nil
}

func VerifySignature(key []byte, signature string, body []byte, now time.Time, window time.Duration) error {
	if len(key) < 32 || len(body) > MaxWebhookBody || window <= 0 || window > time.Hour || len(signature) > 128 {
		return ErrSignature
	}
	parts := strings.Split(signature, ",")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "t=") || !strings.HasPrefix(parts[1], "v1=") {
		return ErrSignature
	}
	rawTimestamp := strings.TrimPrefix(parts[0], "t=")
	timestamp, err := strconv.ParseInt(rawTimestamp, 10, 64)
	if err != nil || strconv.FormatInt(timestamp, 10) != rawTimestamp || timestamp <= 0 {
		return ErrSignature
	}
	issued := time.Unix(timestamp, 0)
	if issued.Before(now.Add(-window)) || issued.After(now.Add(window)) {
		return ErrSignature
	}
	supplied, err := hex.DecodeString(strings.TrimPrefix(parts[1], "v1="))
	if err != nil || len(supplied) != sha256.Size {
		return ErrSignature
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(rawTimestamp + "."))
	_, _ = mac.Write(body)
	if !hmac.Equal(supplied, mac.Sum(nil)) {
		return ErrSignature
	}
	return nil
}

// Deliver only accepts an operator-configured HTTPS destination. Never feed an
// agent-supplied URL into this method. Redirects are refused and response bodies
// are neither logged nor included in errors (chat URLs can contain credentials).
// Delivery is at-least-once; receivers deduplicate by nonce/event ID.
func (w *Webhook) Deliver(ctx context.Context, endpoint string, format Format, chatID string, event Event) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return errors.New("configured HTTPS webhook endpoint required")
	}
	body, err := FormatEvent(format, event, chatID)
	if err != nil {
		return err
	}
	signature, err := SignWebhook(w.outboundKey, body, w.now())
	if err != nil {
		return err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid webhook endpoint")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Seigo-Signature", signature)
	response, err := w.client.Do(request)
	if err != nil {
		return errors.New("webhook delivery failed or outcome unknown")
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("webhook endpoint did not acknowledge delivery: status %d", response.StatusCode)
	}
	return nil
}

// VerifyCallback authenticates the bridge and atomically consumes a nonce only
// after schema, timestamp, event binding, and decision validation. The accepted
// decision is persisted in the SAME transaction as consumption for crash recovery.
// This does not execute an approval: the coordinator must authorize Approver,
// check event ownership/current status, and idempotently apply the saved decision.
func (w *Webhook) VerifyCallback(ctx context.Context, signature string, body []byte) (Callback, error) {
	return w.VerifyCallbackAuthorized(ctx, signature, body, nil)
}

// VerifyCallbackAuthorized validates signature, schema, and pending nonce state,
// runs authorize before consuming the nonce, and only marks the nonce consumed
// when authorization succeeds. Rejected callbacks leave the nonce available for
// an authorized operator.
func (w *Webhook) VerifyCallbackAuthorized(ctx context.Context, signature string, body []byte, authorize func(Callback) error) (Callback, error) {
	if err := VerifySignature(w.inboundKey, signature, body, w.now(), w.window); err != nil {
		return Callback{}, err
	}
	if !uniqueCallbackJSON(body) {
		return Callback{}, ErrCallback
	}
	var callback Callback
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&callback); err != nil {
		return Callback{}, ErrCallback
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return Callback{}, ErrCallback
	}
	if (callback.Kind != ApprovalPending && callback.Kind != AirlockQuarantined) || callback.EventID == "" || len(callback.EventID) > 256 || len(callback.Nonce) != 64 || len(callback.Approver) > 256 || strings.TrimSpace(callback.Approver) == "" || (callback.Decision != "approve" && callback.Decision != "deny") {
		return Callback{}, ErrCallback
	}
	if err := w.prune(ctx); err != nil {
		return Callback{}, err
	}
	decoded, err := hex.DecodeString(callback.Nonce)
	if err != nil || len(decoded) != 32 {
		return Callback{}, ErrCallback
	}
	if authorize != nil {
		raw, exists, err := w.backend.GetKV(ctx, w.namespace, nonceKey(callback.Nonce))
		if err != nil {
			return Callback{}, err
		}
		var record callbackRecord
		if !exists || json.Unmarshal(raw, &record) != nil || record.Consumed || record.EventID != callback.EventID || record.Kind != callback.Kind || !record.ExpiresAt.After(w.now()) {
			return Callback{}, ErrCallback
		}
		if err := authorize(callback); err != nil {
			return Callback{}, err
		}
	}
	err = w.backend.UpdateKV(ctx, w.namespace, nonceKey(callback.Nonce), func(raw []byte, exists bool) ([]byte, error) {
		var record callbackRecord
		if !exists || json.Unmarshal(raw, &record) != nil || record.Consumed || record.EventID != callback.EventID || record.Kind != callback.Kind || !record.ExpiresAt.After(w.now()) {
			return nil, ErrCallback
		}
		record.Consumed = true
		record.Callback = &callback
		return json.Marshal(record)
	})
	if err != nil {
		return Callback{}, err
	}
	return callback, nil
}

// Expired callbacks can no longer authorize a decision. Accepted decision recovery
// is retained until the same expiry; consumers must drain it within that window.
func (w *Webhook) prune(ctx context.Context) error {
	now := w.now()
	rows, err := w.backend.ListKV(ctx, w.namespace)
	if err != nil {
		return err
	}
	for key, raw := range rows {
		var record callbackRecord
		if json.Unmarshal(raw, &record) != nil {
			return ErrCallback
		}
		if record.ExpiresAt.After(now) {
			continue
		}
		if err := w.backend.UpdateKV(ctx, w.namespace, key, func(current []byte, exists bool) ([]byte, error) {
			if !exists {
				return nil, nil
			}
			var record callbackRecord
			if json.Unmarshal(current, &record) != nil {
				return nil, ErrCallback
			}
			if !record.ExpiresAt.After(now) {
				return nil, nil
			}
			return current, nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// AcceptedCallbacks is a durable recovery source. Consumers must apply decisions
// idempotently by nonce and verify application permissions before changing state.
// Recovery records expire with the prepared event and must be drained before then.
func (w *Webhook) AcceptedCallbacks(ctx context.Context) (callbacks []Callback, unreadable []string, err error) {
	rows, err := w.backend.ListKV(ctx, w.namespace)
	if err != nil {
		return nil, nil, err
	}
	callbacks = []Callback{}
	for key, raw := range rows {
		var record callbackRecord
		if json.Unmarshal(raw, &record) != nil {
			unreadable = append(unreadable, key)
			continue
		}
		if record.Consumed && record.Callback != nil {
			callbacks = append(callbacks, *record.Callback)
		}
	}
	return callbacks, unreadable, nil
}

// Callback objects are flat and must not contain duplicate JSON member names.
func uniqueCallbackJSON(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	seen := make(map[string]bool)
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || seen[key] || (key != "kind" && key != "event_id" && key != "nonce" && key != "decision" && key != "approver") {
			return false
		}
		seen[key] = true
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return false
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}
