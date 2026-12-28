package lease

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

func dpopFixture(t *testing.T) (*DeviceKey, *DPoPVerifier, DPoPRequest, time.Time) {
	t.Helper()
	key, err := NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Second)
	verifier := NewDPoPVerifier(NewDPoPReplayCache(nil))
	verifier.Now = func() time.Time { return now }
	request := DPoPRequest{Method: "POST", URL: "https://mesh.test/resource?ignored=yes", AccessToken: "test-token", JKT: key.Thumbprint(), Nonce: "challenge"}
	return key, verifier, request, now
}
func mustDPoP(t *testing.T, key *DeviceKey, request DPoPRequest, now time.Time) string {
	t.Helper()
	proof, err := key.Proof(request.Method, request.URL, request.AccessToken, request.Nonce, now)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}
func rewriteDPoP(t *testing.T, key *DeviceKey, proof string, header func(map[string]any), claims func(map[string]any)) string {
	t.Helper()
	parts := strings.Split(proof, ".")
	for i, mutate := range []func(map[string]any){header, claims} {
		if mutate != nil {
			raw, err := base64.RawURLEncoding.DecodeString(parts[i])
			if err != nil {
				t.Fatal(err)
			}
			var value map[string]any
			if err := json.Unmarshal(raw, &value); err != nil {
				t.Fatal(err)
			}
			mutate(value)
			raw, err = json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			parts[i] = base64.RawURLEncoding.EncodeToString(raw)
		}
	}
	message := parts[0] + "." + parts[1]
	return message + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key.private, []byte(message)))
}
func TestDPoPValidAndConcurrentReplay(t *testing.T) {
	key, verifier, request, now := dpopFixture(t)
	proof := mustDPoP(t, key, request, now)
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if _, err := verifier.Verify(context.Background(), proof, request); err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrDPoPReplay) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	wg.Wait()
	if successes.Load() != 1 {
		t.Fatalf("accepted %d times", successes.Load())
	}
}
func TestDPoPRejectsInvalidBindingsAndJOSE(t *testing.T) {
	cases := []struct {
		name          string
		modifyRequest func(*DPoPRequest)
		header        func(map[string]any)
		claims        func(map[string]any)
		age           time.Duration
	}{
		{name: "method", modifyRequest: func(r *DPoPRequest) { r.Method = "GET" }},
		{name: "case sensitive method", modifyRequest: func(r *DPoPRequest) { r.Method = "post" }},
		{name: "origin", modifyRequest: func(r *DPoPRequest) { r.URL = "https://other.test/resource" }},
		{name: "path", modifyRequest: func(r *DPoPRequest) { r.URL = "https://mesh.test/other" }},
		{name: "token", modifyRequest: func(r *DPoPRequest) { r.AccessToken = "other-token" }},
		{name: "thumbprint", modifyRequest: func(r *DPoPRequest) { r.JKT = strings.Repeat("x", 43) }},
		{name: "nonce", modifyRequest: func(r *DPoPRequest) { r.Nonce = "other-challenge" }},
		{name: "expired", age: -2 * time.Minute},
		{name: "future", age: time.Minute},
		{name: "typ", header: func(h map[string]any) { h["typ"] = "JWT" }},
		{name: "algorithm", header: func(h map[string]any) { h["alg"] = "none" }},
		{name: "critical", header: func(h map[string]any) { h["crit"] = []string{"unknown"} }},
		{name: "private JWK", header: func(h map[string]any) { h["jwk"].(map[string]any)["d"] = "private" }},
		{name: "case sensitive header", header: func(h map[string]any) { h["Typ"] = h["typ"]; delete(h, "typ") }},
		{name: "case sensitive claim", claims: func(c map[string]any) { c["HTM"] = c["htm"]; delete(c, "htm") }},
		{name: "case alias claim", claims: func(c map[string]any) { c["HTM"] = c["htm"] }},
		{name: "extreme iat", claims: func(c map[string]any) { c["iat"] = int64(9223372036854775807) }},
		{name: "jti", claims: func(c map[string]any) { delete(c, "jti") }},
		{name: "ath", claims: func(c map[string]any) { delete(c, "ath") }},
		{name: "query in htu", claims: func(c map[string]any) { c["htu"] = "https://mesh.test/resource?ignored=yes" }},
		{name: "fragment in htu", claims: func(c map[string]any) { c["htu"] = "https://mesh.test/resource#" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			key, v, request, now := dpopFixture(t)
			proof := mustDPoP(t, key, request, now.Add(tc.age))
			proof = rewriteDPoP(t, key, proof, tc.header, tc.claims)
			if tc.modifyRequest != nil {
				tc.modifyRequest(&request)
			}
			if _, err := v.Verify(context.Background(), proof, request); err == nil {
				t.Fatal("invalid proof accepted")
			}
		})
	}
}
func TestDPoPDurableReplayAndDeviceRotation(t *testing.T) {
	ctx := context.Background()
	backend, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	key, v, request, now := dpopFixture(t)
	v.Replay = NewDPoPReplayCache(backend)
	binding, err := BindDevice(ctx, backend, "spiffe://mesh.test/worker", "boot-1", key.Thumbprint(), 0)
	if err != nil {
		t.Fatal(err)
	}
	proof := mustDPoP(t, key, request, now)
	if _, err := v.VerifyBoundDPoP(ctx, backend, binding, proof, request); err != nil {
		t.Fatal(err)
	}
	restarted := NewDPoPVerifier(NewDPoPReplayCache(backend))
	restarted.Now = v.Now
	if _, err := restarted.Verify(ctx, proof, request); !errors.Is(err, ErrDPoPReplay) {
		t.Fatalf("durable replay: %v", err)
	}
	newKey, err := NewDeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	if newKey.Thumbprint() == key.Thumbprint() {
		t.Fatal("boot key reused")
	}
	next, err := BindDevice(ctx, backend, binding.WorkloadID, "boot-2", newKey.Thumbprint(), binding.Epoch)
	if err != nil || next.Epoch != 2 {
		t.Fatalf("rotation: %v", err)
	}
	if _, err := BindDevice(ctx, backend, binding.WorkloadID, "fork", key.Thumbprint(), binding.Epoch); !errors.Is(err, ErrDeviceFork) {
		t.Fatalf("stale fork enrollment: %v", err)
	}
	if _, err := v.VerifyBoundDPoP(ctx, backend, binding, mustDPoP(t, key, request, now), request); !errors.Is(err, ErrDeviceFork) {
		t.Fatalf("old binding accepted: %v", err)
	}
	request.JKT = newKey.Thumbprint()
	if _, err := v.VerifyBoundDPoP(ctx, backend, next, mustDPoP(t, newKey, request, now), request); err != nil {
		t.Fatal(err)
	}
}
func TestDPoPHTTPHelperAndStrictJSON(t *testing.T) {
	key, v, request, now := dpopFixture(t)
	r := httptest.NewRequest(http.MethodPost, request.URL, nil)
	r.Header.Set("DPoP", mustDPoP(t, key, request, now))
	if _, err := v.VerifyHeader(context.Background(), r.Method, r.Header.Values("DPoP"), request.URL, request.AccessToken, request.JKT); err != nil {
		t.Fatal(err)
	}
	r.Header.Add("DPoP", "second")
	if _, err := v.VerifyHeader(context.Background(), r.Method, r.Header.Values("DPoP"), request.URL, request.AccessToken, request.JKT); err == nil {
		t.Fatal("multiple DPoP headers accepted")
	}
	for _, raw := range []string{`{"jti":"a","jti":"b"}`, `{"jwk":{"x":"a","x":"b"}}`, `{} {}`, `null`} {
		if err := uniqueDPoPJSON([]byte(raw)); err == nil {
			t.Fatalf("ambiguous JSON accepted: %s", raw)
		}
	}
	// RFC 7638 canonical member ordering, independently assembled.
	raw := `{"crv":"Ed25519","kty":"OKP","x":"` + base64.RawURLEncoding.EncodeToString(key.private.Public().(ed25519.PublicKey)) + `"}`
	if key.Thumbprint() != dpopHash([]byte(raw)) {
		t.Fatal("incorrect thumbprint")
	}
}

func TestDPoPSignatureTamperAndRejectedProofDoesNotConsume(t *testing.T) {
	key, verifier, request, now := dpopFixture(t)
	proof := mustDPoP(t, key, request, now)
	parts := strings.Split(proof, ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	if _, err := verifier.Verify(context.Background(), strings.Join(parts, "."), request); err == nil {
		t.Fatal("tampered signature accepted")
	}
	wrong := request
	wrong.AccessToken = "wrong-token"
	if _, err := verifier.Verify(context.Background(), proof, wrong); err == nil {
		t.Fatal("wrong token accepted")
	}
	if _, err := verifier.Verify(context.Background(), proof, request); err != nil {
		t.Fatalf("invalid request consumed valid proof: %v", err)
	}
}

func TestDPoPReplayPerJTIIsolationAndPruning(t *testing.T) {
	backend, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	ctx := context.Background()
	now := time.Unix(100, 0)
	cache := NewDPoPReplayCache(backend)
	// One device's burst must not exhaust a global admission cap for other devices.
	for i := range 10001 {
		key := "noisy-device:" + strconv.Itoa(i)
		if err := cache.Consume(ctx, key, now.Add(time.Hour), now); err != nil {
			t.Fatalf("burst entry %d: %v", i, err)
		}
	}
	if err := cache.Consume(ctx, "unrelated-device", now.Add(time.Hour), now); err != nil {
		t.Fatal("unrelated device denied", err)
	}
	count, err := backend.CountDPoPJTI(ctx)
	if err != nil || count != 10002 {
		t.Fatalf("per-jti persistence: count=%d err=%v", count, err)
	}
	rows, err := backend.ListKV(ctx, replayNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := rows["entries"]; exists {
		t.Fatal("global replay blob recreated")
	}
	// A fresh replica shares reservations and TTL checks.
	restarted := NewDPoPReplayCache(backend)
	if err := restarted.Consume(ctx, "unrelated-device", now.Add(time.Hour), now); !errors.Is(err, ErrDPoPReplay) {
		t.Fatal(err)
	}
	later := now.Add(time.Hour + MaxServerSkew)
	if err := restarted.Consume(ctx, "fresh-device", later.Add(time.Hour), later); err != nil {
		t.Fatal(err)
	}
	count, err = backend.CountDPoPJTI(ctx)
	if err != nil || count != 1 {
		t.Fatalf("expired jtis not pruned: count=%d err=%v", count, err)
	}
	if err := restarted.Consume(ctx, "unrelated-device", later.Add(time.Hour), later); err != nil {
		t.Fatal("expired key was not reusable", err)
	}
	if err := restarted.Consume(ctx, "expired", later, later); !errors.Is(err, ErrDPoPInvalid) {
		t.Fatal(err)
	}
}

func TestDPoPReplayRetainsLegacyReservations(t *testing.T) {
	backend, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	ctx := context.Background()
	now := time.Unix(100, 0)
	if err := backend.UpdateKV(ctx, replayNamespace, "entries", func([]byte, bool) ([]byte, error) {
		return json.Marshal(replayEntries{"old-jti": now.Add(time.Minute).UnixNano()})
	}); err != nil {
		t.Fatal(err)
	}
	cache := NewDPoPReplayCache(backend)
	if err := cache.Consume(ctx, "old-jti", now.Add(time.Minute), now); !errors.Is(err, ErrDPoPReplay) {
		t.Fatal("upgrade forgot reservation", err)
	}
	if err := cache.Consume(ctx, "new-jti", now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
}
