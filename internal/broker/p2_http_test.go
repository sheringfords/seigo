package broker

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestBrokerRefusesNonLoopbackPlaintextHTTP(t *testing.T) {
	t.Setenv("TEST_BROKER_SECRET", "super-secret-token")
	b := New()
	refs := []config.SecretRef{{Name: "api", Provider: "env", Ref: "TEST_BROKER_SECRET", Header: "Authorization", Format: "Bearer {{secret}}"}}

	// Non-loopback plaintext http:// MUST be refused.
	reqHTTP, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://api.example.com/v1/charge", nil)
	_, err := b.Inject(context.Background(), reqHTTP, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1, PolicyPassed: true, GuardsPassed: true, Approved: true,
		ExpectedOrigin: "http://api.example.com", ExpectedPathPrefix: "/v1",
	})
	if err == nil || !strings.Contains(err.Error(), "plaintext http://") {
		t.Fatalf("expected plaintext http:// refusal for non-loopback host, got %v", err)
	}
	if reqHTTP.Header.Get("Authorization") != "" {
		t.Fatal("secret header was injected despite plaintext http:// refusal")
	}

	// Non-loopback https:// MUST be allowed.
	reqHTTPS, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://api.example.com/v1/charge", nil)
	if _, err := b.Inject(context.Background(), reqHTTPS, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1, PolicyPassed: true, GuardsPassed: true, Approved: true,
		ExpectedOrigin: "https://api.example.com", ExpectedPathPrefix: "/v1",
	}); err != nil {
		t.Fatalf("expected https:// to succeed, got %v", err)
	}

	// Loopback http://127.0.0.1 MUST be allowed.
	reqLoop, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://127.0.0.1:8080/v1/charge", nil)
	if _, err := b.Inject(context.Background(), reqLoop, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1, PolicyPassed: true, GuardsPassed: true, Approved: true,
		ExpectedOrigin: "http://127.0.0.1:8080", ExpectedPathPrefix: "/v1",
	}); err != nil {
		t.Fatalf("expected loopback http:// to succeed, got %v", err)
	}
}
