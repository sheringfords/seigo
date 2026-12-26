package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

func webhookFixture(t *testing.T) (*Webhook, store.Backend, []byte) {
	t.Helper()
	backend, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = backend.Close() })
	inbound := bytes.Repeat([]byte{2}, 32)
	webhook, err := NewWebhook(backend, bytes.Repeat([]byte{1}, 32), inbound)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	webhook.now = func() time.Time { return now }
	return webhook, backend, inbound
}
func callbackBody(t *testing.T, event Event) []byte {
	t.Helper()
	body, err := json.Marshal(Callback{Kind: event.Kind, EventID: event.ID, Nonce: event.Nonce, Decision: "approve", Approver: "operator:test"})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
func TestWebhookSignatureTamperingAndTimestamp(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	now := time.Now().Truncate(time.Second)
	body := []byte(`{"decision":"approve"}`)
	signature, err := SignWebhook(key, body, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(key, signature, body, now, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		signature string
		body      []byte
		now       time.Time
	}{
		{"tampered", signature, []byte(`{"decision":"deny"}`), now},
		{"expired", signature, body, now.Add(6 * time.Minute)},
		{"future", signature, body, now.Add(-6 * time.Minute)},
		{"duplicate", signature + ",v1=00", body, now},
		{"malformed", "t=invalid,v1=00", body, now},
		{"oversized", signature, make([]byte, MaxWebhookBody+1), now},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifySignature(key, tc.signature, tc.body, tc.now, 5*time.Minute); !errors.Is(err, ErrSignature) {
				t.Fatalf("accepted invalid signature: %v", err)
			}
		})
	}
}
func TestWebhookCallbackExactlyOnceAndDurableDecision(t *testing.T) {
	w, backend, key := webhookFixture(t)
	ctx := context.Background()
	event, err := w.Prepare(ctx, "approval-1", ApprovalPending, "Review operation", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body := callbackBody(t, event)
	signature, err := SignWebhook(key, body, w.now())
	if err != nil {
		t.Fatal(err)
	}
	var count atomic.Int32
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := w.VerifyCallback(ctx, signature, body); err == nil {
				count.Add(1)
			} else if !errors.Is(err, ErrCallback) {
				t.Errorf("unexpected callback error: %v", err)
			}
		})
	}
	wg.Wait()
	if count.Load() != 1 {
		t.Fatalf("callback consumed %d times", count.Load())
	}
	restarted, err := NewWebhook(backend, w.outboundKey, key)
	if err != nil {
		t.Fatal(err)
	}
	restarted.now = w.now
	if _, err := restarted.VerifyCallback(ctx, signature, body); !errors.Is(err, ErrCallback) {
		t.Fatalf("replayed across restart: %v", err)
	}
	callbacks, _, err := restarted.AcceptedCallbacks(ctx)
	if err != nil || len(callbacks) != 1 || callbacks[0].Nonce != event.Nonce || callbacks[0].Decision != "approve" {
		t.Fatalf("accepted decision not recoverable: %v, count=%d", err, len(callbacks))
	}
}
func TestWebhookInvalidCallbackDoesNotConsumeNonce(t *testing.T) {
	w, backend, key := webhookFixture(t)
	ctx := context.Background()
	event, err := w.Prepare(ctx, "quarantine-1", AirlockQuarantined, "Review quarantine", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body := callbackBody(t, event)
	wrongKeySignature, _ := SignWebhook(w.outboundKey, body, w.now())
	if _, err := w.VerifyCallback(ctx, wrongKeySignature, body); !errors.Is(err, ErrSignature) {
		t.Fatal("outbound signature accepted inbound")
	}
	var callback Callback
	if err := json.Unmarshal(body, &callback); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Callback){func(c *Callback) { c.EventID = "other" }, func(c *Callback) { c.Decision = "execute" }, func(c *Callback) { c.Approver = "" }, func(c *Callback) { c.Nonce = strings.Repeat("0", 64) }} {
		invalid := callback
		mutate(&invalid)
		raw, _ := json.Marshal(invalid)
		signature, _ := SignWebhook(key, raw, w.now())
		if _, err := w.VerifyCallback(ctx, signature, raw); !errors.Is(err, ErrCallback) {
			t.Fatalf("invalid callback: %v", err)
		}
	}
	otherKey := bytes.Repeat([]byte{3}, 32)
	other, err := NewWebhook(backend, w.outboundKey, otherKey)
	if err != nil {
		t.Fatal(err)
	}
	other.now = w.now
	otherSignature, _ := SignWebhook(otherKey, body, w.now())
	if _, err := other.VerifyCallback(ctx, otherSignature, body); !errors.Is(err, ErrCallback) {
		t.Fatal("cross-integration nonce accepted")
	}
	signature, _ := SignWebhook(key, body, w.now())
	if _, err := w.VerifyCallback(ctx, signature, body); err != nil {
		t.Fatalf("valid callback consumed by earlier invalid request: %v", err)
	}
	expired, err := w.Prepare(ctx, "expired", ApprovalPending, "Review", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	later := w.now().Add(2 * time.Second)
	w.now = func() time.Time { return later }
	raw := callbackBody(t, expired)
	sig, _ := SignWebhook(key, raw, w.now())
	if _, err := w.VerifyCallback(ctx, sig, raw); !errors.Is(err, ErrCallback) {
		t.Fatal("expired nonce accepted")
	}
}
func TestWebhookFormatters(t *testing.T) {
	event := Event{ID: "event-1", Kind: ApprovalPending, Summary: "literal <@everyone> & text", Nonce: strings.Repeat("a", 64)}
	for _, format := range []Format{Generic, Slack, Telegram, Discord} {
		t.Run(string(format), func(t *testing.T) {
			body, err := FormatEvent(format, event, "test-chat")
			if err != nil {
				t.Fatal(err)
			}
			var object map[string]any
			if err := json.Unmarshal(body, &object); err != nil {
				t.Fatal(err)
			}
			if format == Slack {
				if !bytes.Contains(body, []byte("plain_text")) {
					t.Fatal("Slack markup not disabled")
				}
			}
			if format == Discord {
				mentions := object["allowed_mentions"].(map[string]any)["parse"].([]any)
				if len(mentions) != 0 {
					t.Fatal("Discord mentions enabled")
				}
			}
			if format == Telegram {
				if _, exists := object["parse_mode"]; exists {
					t.Fatal("Telegram markup enabled")
				}
			}
		})
	}
	if _, err := FormatEvent(Telegram, event, ""); err == nil {
		t.Fatal("missing chat ID accepted")
	}
	event.Summary = strings.Repeat("a", 2001)
	if _, err := FormatEvent(Discord, event, ""); err == nil {
		t.Fatal("Discord size limit ignored")
	}
}
func TestWebhookHTTPSDeliveryAndRedirectRefusal(t *testing.T) {
	w, _, _ := webhookFixture(t)
	ctx := context.Background()
	event, err := w.Prepare(ctx, "event-1", ApprovalPending, "Review", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var received atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if err := VerifySignature(w.outboundKey, request.Header.Get("X-Seigo-Signature"), body, w.now(), w.window); err != nil {
			t.Error(err)
		}
		received.Add(1)
		response.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	redirectPolicy := w.client.CheckRedirect
	w.client = server.Client()
	w.client.CheckRedirect = redirectPolicy
	if err := w.Deliver(ctx, server.URL, Generic, "", event); err != nil {
		t.Fatal(err)
	}
	if received.Load() != 1 {
		t.Fatal("no outbound webhook")
	}
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		http.Redirect(response, request, server.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	w.client = redirect.Client()
	w.client.CheckRedirect = redirectPolicy
	if err := w.Deliver(ctx, redirect.URL, Generic, "", event); err == nil {
		t.Fatal("redirect accepted")
	}
	if received.Load() != 1 {
		t.Fatal("redirect forwarded webhook")
	}
	if err := w.Deliver(ctx, "http://mesh.test/", Generic, "", event); err == nil {
		t.Fatal("plaintext delivery accepted")
	}
}

func TestWebhookCallbackRejectsAmbiguousJSON(t *testing.T) {
	w, _, key := webhookFixture(t)
	event, err := w.Prepare(context.Background(), "strict-callback", ApprovalPending, "Review", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	body := callbackBody(t, event)
	for _, extra := range []string{`,"decision":"deny"}`, `,"Decision":"deny"}`, `,"extra":"value"}`} {
		invalid := append(bytes.Clone(body[:len(body)-1]), []byte(extra)...)
		signature, err := SignWebhook(key, invalid, w.now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.VerifyCallback(context.Background(), signature, invalid); !errors.Is(err, ErrCallback) {
			t.Fatalf("ambiguous callback accepted: %v", err)
		}
	}
	signature, _ := SignWebhook(key, body, w.now())
	if _, err := w.VerifyCallback(context.Background(), signature, body); err != nil {
		t.Fatalf("rejected schema consumed nonce: %v", err)
	}
}

func TestWebhookPrunesExpiredPendingAndConsumedNonces(t *testing.T) {
	for _, trigger := range []string{"prepare", "verify"} {
		t.Run(trigger, func(t *testing.T) {
			w, backend, key := webhookFixture(t)
			ctx := context.Background()
			var pending, consumed, live Event
			for i, dest := range []*Event{&pending, &consumed, &live} {
				ttl := time.Second
				if i == 2 {
					ttl = time.Hour
				}
				event, err := w.Prepare(ctx, trigger+string(rune('a'+i)), ApprovalPending, "Review", ttl)
				if err != nil {
					t.Fatal(err)
				}
				*dest = event
			}
			body := callbackBody(t, consumed)
			sig, _ := SignWebhook(key, body, w.now())
			if _, err := w.VerifyCallback(ctx, sig, body); err != nil {
				t.Fatal(err)
			}
			later := w.now().Add(time.Second)
			w.now = func() time.Time { return later }
			if trigger == "prepare" {
				if _, err := w.Prepare(ctx, "fresh", ApprovalPending, "Review", time.Hour); err != nil {
					t.Fatal(err)
				}
			} else {
				body = callbackBody(t, live)
				sig, _ = SignWebhook(key, body, w.now())
				if _, err := w.VerifyCallback(ctx, sig, body); err != nil {
					t.Fatal(err)
				}
			}
			for _, event := range []Event{pending, consumed} {
				if _, exists, err := backend.GetKV(ctx, w.namespace, nonceKey(event.Nonce)); err != nil || exists {
					t.Fatal("expired nonce retained", err)
				}
				body = callbackBody(t, event)
				sig, _ = SignWebhook(key, body, w.now())
				if _, err := w.VerifyCallback(ctx, sig, body); !errors.Is(err, ErrCallback) {
					t.Fatal("pruning enabled replay", err)
				}
			}
			if _, exists, err := backend.GetKV(ctx, w.namespace, nonceKey(live.Nonce)); err != nil || !exists {
				t.Fatal("live nonce removed", err)
			}
		})
	}
}
