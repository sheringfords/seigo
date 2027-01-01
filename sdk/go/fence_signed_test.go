package seigo_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	seigo "github.com/sheringfords/seigo/sdk/go"
)

func TestSignedFenceTokenVectorsAndMiddleware(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "protocol", "vectors", "fence_signed.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		PublicKeyB64URL string `json:"public_key_b64url"`
		Valid           []struct {
			Name     string `json:"name"`
			Resource string `json:"resource"`
			Token    string `json:"token"`
		} `json:"valid"`
		InvalidSignature []struct {
			Name     string `json:"name"`
			Resource string `json:"resource"`
			Token    string `json:"token"`
		} `json:"invalid_signature"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(vec.PublicKeyB64URL)
	if err != nil {
		t.Fatal(err)
	}
	pub := ed25519.PublicKey(pubBytes)

	var applied int
	var lastEpoch uint64
	var lastHolder string
	var currentRes string

	handler := seigo.RequireSignedFence(pub,
		func(_ context.Context, f seigo.Fence, write func(struct{}, bool) error) error {
			if !f.Admits(lastEpoch, lastHolder) {
				return seigo.ErrStaleFence
			}
			rep := f.Repeats(lastEpoch, lastHolder)
			if err := write(struct{}{}, rep); err != nil {
				return err
			}
			if !rep {
				lastEpoch, lastHolder = f.Epoch, f.Holder
			}
			return nil
		},
		func(*http.Request) string { return currentRes },
		func(w http.ResponseWriter, _ *http.Request, _ struct{}, _ seigo.Fence, repeated bool) {
			if !repeated {
				applied++
			}
			w.WriteHeader(http.StatusOK)
		},
	)

	// Invalid / forged / unsigned tokens MUST be rejected with 401 fence_signature_invalid
	// and MUST NOT advance lastEpoch (so a spoofed huge epoch cannot lock out the resource).
	for _, c := range vec.InvalidSignature {
		currentRes = c.Resource
		req := httptest.NewRequest(http.MethodPost, "/write", nil)
		req.Header.Set(seigo.HeaderFenceToken, c.Token)
		req.Header.Set("Idempotency-Key", "k-"+c.Name)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "fence_signature_invalid") {
			t.Fatalf("%s: want 401 fence_signature_invalid, got %d %s", c.Name, rec.Code, rec.Body.String())
		}
		if lastEpoch != 0 || applied != 0 {
			t.Fatalf("%s: forged token modified state (epoch=%d applied=%d)", c.Name, lastEpoch, applied)
		}
	}

	// Valid signed tokens MUST pass and advance epoch.
	for _, c := range vec.Valid {
		currentRes = c.Resource
		lastEpoch, lastHolder = 0, ""
		req := httptest.NewRequest(http.MethodPost, "/write", nil)
		req.Header.Set(seigo.HeaderFenceToken, c.Token)
		req.Header.Set("Idempotency-Key", "k-"+c.Name)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: want 200, got %d %s", c.Name, rec.Code, rec.Body.String())
		}
	}
	if applied != len(vec.Valid) {
		t.Fatalf("want %d applied writes, got %d", len(vec.Valid), applied)
	}
}
