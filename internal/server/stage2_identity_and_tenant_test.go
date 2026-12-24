package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
)

// T06: Clone resistance with attested workload enrollment & monotonic server
// incarnation counter. Even if an attacker disk-clones the workload's private
// DeviceKey and presents a fresh DPoP proof, advancing the incarnation on the
// legitimate node immediately strips write authority from the clone with an
// RFC 9457 Problem Details response.
func TestStage2_T06_AttestedEnrollmentAndCloneResistance(t *testing.T) {
	s := v07Server(t, Options{
		RequireDPoP: true,
		Auth: AuthConfig{
			MTLS:          true,
			MTLSOperators: map[string]bool{"spiffe://prod/supervisor": true},
		},
	})
	ts, client := v07TLS(t, s)
	s.publicURL = ts.URL

	supervisor := client("", nil, "spiffe://prod/supervisor")
	worker := client("", nil, "spiffe://prod/worker")

	// 1. Legitimate node requests a single-use server enrollment challenge.
	status, _, chBody := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/challenge", "", map[string]any{
		"workload_id": "spiffe://prod/worker",
	}, nil)
	v07Status(t, status, 201)
	var ch struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       string `json:"nonce"`
		Profile     string `json:"profile"`
	}
	if err := json.Unmarshal(chBody, &ch); err != nil || ch.ChallengeID == "" || ch.Profile != lease.ProfileAttestedIncarnation {
		t.Fatalf("unexpected challenge response: %s", string(chBody))
	}

	// 2. Enroll incarnation 1 with signed attestation.
	clonedKey, err := lease.NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	pubB64, sigB64, err := clonedKey.SignEnrollmentAttestation(ch.Nonce, "spiffe://prod/worker", "boot-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	status, _, bindBody := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/bind", "", map[string]any{
		"workload_id":           "spiffe://prod/worker",
		"boot_id":               "boot-1",
		"jkt":                   clonedKey.Thumbprint(),
		"expected_epoch":        0,
		"profile":               lease.ProfileAttestedIncarnation,
		"challenge_id":          ch.ChallengeID,
		"public_key":            pubB64,
		"attestation_signature": sigB64,
	}, nil)
	v07Status(t, status, 201)
	// A device cannot take the place of an enrolled verifier.
	for _, id := range []string{"verifier:verifier-1", " Verifier:x"} {
		if status, _, body := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/bind", "", map[string]any{
			"workload_id": id, "boot_id": "b", "jkt": clonedKey.Thumbprint(), "expected_epoch": 0,
		}, nil); status != 400 || !strings.Contains(string(body), "reserved for verifiers") {
			t.Errorf("%q: %d %s", id, status, body)
		}
	}
	var inc1 struct {
		Token   string              `json:"access_token"`
		Binding lease.DeviceBinding `json:"binding"`
	}
	if err := json.Unmarshal(bindBody, &inc1); err != nil || inc1.Binding.Incarnation != 1 || inc1.Binding.Profile != lease.ProfileAttestedIncarnation {
		t.Fatalf("unexpected inc1 binding: %s", string(bindBody))
	}

	// 3. Incarnation 1 succeeds and emits X-Seigo-Identity-Profile: attested_incarnation.
	path := "/v1/ifc/sessions"
	proof1, _ := clonedKey.Proof("POST", ts.URL+path, inc1.Token, "", time.Now())
	status, hdr, _ := v07Request(t, worker, ts.URL, "POST", path, inc1.Token, nil, map[string]string{"DPoP": proof1})
	v07Status(t, status, 200)
	if hdr.Get("X-Seigo-Identity-Profile") != lease.ProfileAttestedIncarnation {
		t.Fatalf("expected X-Seigo-Identity-Profile=%s, got %q", lease.ProfileAttestedIncarnation, hdr.Get("X-Seigo-Identity-Profile"))
	}

	// 4. Legitimate node re-enrolls (advancing incarnation 1 -> 2) with a fresh key & challenge.
	status, _, chBody2 := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/challenge", "", map[string]any{
		"workload_id": "spiffe://prod/worker",
	}, nil)
	v07Status(t, status, 201)
	var ch2 struct {
		ChallengeID string `json:"challenge_id"`
		Nonce       string `json:"nonce"`
	}
	_ = json.Unmarshal(chBody2, &ch2)

	freshKey, _ := lease.NewDeviceKey()
	pub2, sig2, _ := freshKey.SignEnrollmentAttestation(ch2.Nonce, "spiffe://prod/worker", "boot-2", 1)
	status, _, bindBody2 := v07Request(t, supervisor, ts.URL, "POST", "/v1/devices/bind", "", map[string]any{
		"workload_id":           "spiffe://prod/worker",
		"boot_id":               "boot-2",
		"jkt":                   freshKey.Thumbprint(),
		"expected_epoch":        1,
		"profile":               lease.ProfileAttestedIncarnation,
		"challenge_id":          ch2.ChallengeID,
		"public_key":            pub2,
		"attestation_signature": sig2,
	}, nil)
	v07Status(t, status, 201)
	var inc2 struct {
		Token   string              `json:"access_token"`
		Binding lease.DeviceBinding `json:"binding"`
	}
	_ = json.Unmarshal(bindBody2, &inc2)
	if inc2.Binding.Incarnation != 2 {
		t.Fatalf("expected incarnation 2, got %d", inc2.Binding.Incarnation)
	}

	// 5. Disk clone presents its valid cloned private key + fresh DPoP proof for inc1.Token ->
	// MUST fail closed immediately with 401 RFC 9457 Problem Details (stale_incarnation)!
	cloneProof, _ := clonedKey.Proof("POST", ts.URL+path, inc1.Token, "", time.Now())
	status, hdr, body := v07Request(t, worker, ts.URL, "POST", path, inc1.Token, nil, map[string]string{"DPoP": cloneProof})
	v07Status(t, status, 401)
	if !strings.HasPrefix(hdr.Get("Content-Type"), "application/problem+json") {
		t.Fatalf("expected RFC 9457 application/problem+json, got %q", hdr.Get("Content-Type"))
	}
	var prob map[string]any
	if json.Unmarshal(body, &prob) != nil || prob["type"] != problemTypeStaleIncarnation {
		t.Fatalf("unexpected clone problem details: %s", string(body))
	}

	// 6. Legitimate incarnation 2 succeeds cleanly.
	goodProof, _ := freshKey.Proof("POST", ts.URL+path, inc2.Token, "", time.Now())
	status, _, _ = v07Request(t, worker, ts.URL, "POST", path, inc2.Token, nil, map[string]string{"DPoP": goodProof})
	v07Status(t, status, 200)
}

// T05: Capability lease authority_incarnation enforcement — bumping
// MinAuthorityIncarnation immediately invalidates stale-incarnation leases.
func TestStage2_T05_LeaseAuthorityIncarnationFencing(t *testing.T) {
	s := v07Server(t, Options{})
	s.identity.AuthorityIncarnation = 1
	l, err := s.leases.Issue(lease.Lease{
		AllowedActions: []string{"http:pay:post:/charge"},
		MaxCalls:       5,
		ExpiresAt:      time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano),
	})
	if err != nil {
		t.Fatal(err)
	}
	if l.AuthorityIncarnation != 1 {
		t.Fatalf("expected lease authority_incarnation=1, got %d", l.AuthorityIncarnation)
	}
	if err := s.leases.AuthorizeAndConsume(l, "http:pay:post:/charge", "", 0); err != nil {
		t.Fatalf("expected incarnation 1 lease to succeed: %v", err)
	}
	// Advance authority incarnation fence -> stale lease fails closed!
	s.leases.MinAuthorityIncarnation = 2
	if err := s.leases.AuthorizeAndConsume(l, "http:pay:post:/charge", "", 0); !errors.Is(err, lease.ErrStaleAuthorityIncarnation) {
		t.Fatalf("expected ErrStaleAuthorityIncarnation, got %v", err)
	}
}

// T01 + T07: Tenant-scoped uniqueness, strict RFC 9457 409 (in-flight) vs 422
// (payload mismatch), canonical origin ignoring untrusted X-Forwarded-*, and
// revoked-principal replay denial.
func TestStage2_T01_T07_TenantUniquenessRFC9457AndRevokedReplayDenial(t *testing.T) {
	inFlightGate := make(chan struct{})
	inFlightStarted := make(chan struct{})
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		if r.URL.Path == "/slow" {
			select {
			case <-inFlightStarted:
			default:
				close(inFlightStarted)
			}
			<-inFlightGate
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	s := v07Server(t, Options{
		Config: &config.Config{
			Version: 1,
			Targets: map[string]config.TargetConfig{
				"api": {BaseURL: upstream.URL},
			},
		},
		// Tenancy is bound to the authenticated principal, never chosen by a header.
		Auth: AuthConfig{
			AgentTokens:      map[string]string{"agent-test-token": "worker", "tenant-b-token": "worker-b"},
			OperatorTokens:   map[string]string{"operator-test-token": "supervisor"},
			PrincipalTenants: map[string]string{"worker": "tenant-a", "worker-b": "tenant-b", "supervisor": "default"},
			GlobalOperators:  map[string]bool{"supervisor": true},
		},
	})
	ts := httptest.NewServer(s)
	defer ts.Close()

	// 1. Tenant A and Tenant B use the EXACT SAME Idempotency-Key -> both execute independently with zero collision.
	status, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/api/charge", "agent-test-token", map[string]any{"amount": 10}, map[string]string{
		"X-Seigo-Key":       "order-shared-1",
		"X-Seigo-Tenant-Id": "tenant-a",
	})
	v07Status(t, status, 200)
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/api/charge", "tenant-b-token", map[string]any{"amount": 99}, map[string]string{
		"X-Seigo-Key":       "order-shared-1",
		"X-Seigo-Tenant-Id": "tenant-b",
	})
	v07Status(t, status, 200)
	if upstreamCalls.Load() != 2 {
		t.Fatalf("expected 2 isolated tenant calls, got %d", upstreamCalls.Load())
	}

	// 2. Payload mismatch on Tenant A's existing key -> 422 Unprocessable Entity (RFC 9457).
	status, hdr, body := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/api/charge", "agent-test-token", map[string]any{"amount": 777}, map[string]string{
		"X-Seigo-Key":       "order-shared-1",
		"X-Seigo-Tenant-Id": "tenant-a",
	})
	v07Status(t, status, 422)
	if !strings.HasPrefix(hdr.Get("Content-Type"), "application/problem+json") {
		t.Fatalf("expected application/problem+json on 422, got %q", hdr.Get("Content-Type"))
	}
	var prob422 map[string]any
	if json.Unmarshal(body, &prob422) != nil || prob422["type"] != problemTypeIdempotencyMismatch {
		t.Fatalf("unexpected 422 problem: %s", string(body))
	}

	// 3. In-flight duplicate with matching key & matching payload -> 409 Conflict (RFC 9457).
	doneSlow := make(chan int, 1)
	go func() {
		st, _, _ := v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/api/slow", "agent-test-token", map[string]any{"job": 1}, map[string]string{
			"X-Seigo-Key":       "inflight-k1",
			"X-Seigo-Tenant-Id": "tenant-a",
		})
		doneSlow <- st
	}()
	<-inFlightStarted
	status, hdr, body = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/api/slow", "agent-test-token", map[string]any{"job": 1}, map[string]string{
		"X-Seigo-Key":       "inflight-k1",
		"X-Seigo-Tenant-Id": "tenant-a",
	})
	close(inFlightGate)
	v07Status(t, <-doneSlow, 200)
	v07Status(t, status, 409)
	if !strings.HasPrefix(hdr.Get("Content-Type"), "application/problem+json") {
		t.Fatalf("expected application/problem+json on 409, got %q", hdr.Get("Content-Type"))
	}
	var prob409 map[string]any
	if json.Unmarshal(body, &prob409) != nil || prob409["type"] != problemTypeInFlight {
		t.Fatalf("unexpected 409 problem: %s", string(body))
	}

	// 4. Canonical origin ignores untrusted X-Forwarded-Host / X-Forwarded-Proto when TrustedProxy is false.
	req, _ := http.NewRequest("POST", "https://real.internal:7700/v1/runs", nil)
	req.Host = "real.internal:7700"
	req.Header.Set("X-Forwarded-Host", "evil.attacker.invalid")
	req.Header.Set("X-Forwarded-Proto", "https")
	if got := s.canonicalRequestOrigin(req); got != "http://real.internal:7700" {
		t.Fatalf("untrusted forwarded headers influenced canonical origin: %q", got)
	}
	s.trustedProxy = true
	if got := s.canonicalRequestOrigin(req); got != "https://evil.attacker.invalid" {
		t.Fatalf("trustedProxy did not honor forwarded headers: %q", got)
	}
	s.trustedProxy = false

	// 5. Revoked-principal replay denial (T07): revoking "worker" denies BOTH
	// new writes AND idempotent replay of previously completed keys (403 RFC 9457).
	status, _, _ = v07Request(t, ts.Client(), ts.URL, "POST", "/v1/principals/revoke", "operator-test-token", map[string]any{
		"principal": "worker",
		"reason":    "compromised host",
	}, nil)
	v07Status(t, status, 200)

	status, hdr, body = v07Request(t, ts.Client(), ts.URL, "POST", "/proxy/api/charge", "agent-test-token", map[string]any{"amount": 10}, map[string]string{
		"X-Seigo-Key":       "order-shared-1",
		"X-Seigo-Tenant-Id": "tenant-a",
	})
	v07Status(t, status, 403)
	if !strings.HasPrefix(hdr.Get("Content-Type"), "application/problem+json") {
		t.Fatalf("expected application/problem+json on revoked replay, got %q", hdr.Get("Content-Type"))
	}
	var prob403 map[string]any
	if json.Unmarshal(body, &prob403) != nil || prob403["type"] != problemTypePrincipalRevoked {
		t.Fatalf("unexpected revoked problem: %s", string(body))
	}
}
