package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// BenchmarkDeterministicGate measures the decision alone, and what a whole
// request costs around it: a refusal, and an admitted write with its durable,
// signed ledger entries in SQLite and its call to an upstream on loopback.
// "upstream" is that call without Seigo.
func BenchmarkDeterministicGate(b *testing.B) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer up.Close()
	dir := b.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		b.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		b.Fatal(err)
	}
	target := config.TargetConfig{BaseURL: up.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow,
		DenyIf:            []string{"amount > 5000", "currency != eur", "account == closed", "country == XX"},
		RequireApprovalIf: []string{"amount > 1000", "account == new", "kind == refund", "amount < 0"},
	}}
	cfg := &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"bank": target}}
	if err := cfg.Validate(); err != nil {
		b.Fatal(err)
	}
	srv := New(Options{Config: cfg, Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard,
		Auth: AuthConfig{AgentTokens: map[string]string{"token": "agent"}}})
	const allowed, denied = `{"amount":100,"currency":"eur","account":"known","country":"DE","kind":"transfer"}`, `{"amount":9000,"currency":"eur","account":"known","country":"DE","kind":"transfer"}`

	b.Run("policy", func(b *testing.B) {
		params := map[string]any{"amount": 100.0, "currency": "eur", "account": "known", "country": "DE", "kind": "transfer"}
		b.ReportAllocs()
		for b.Loop() {
			res, err := policy.EvaluateAt(context.Background(), time.Now(), st, "http:bank:*", target.Policy, params, target.RequireApproval)
			if err != nil || res.Decision != policy.DecisionAllow {
				b.Fatal(res, err)
			}
		}
	})
	n := 0
	request := func(body string, want int) func(*testing.B) {
		return func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				n++
				r := httptest.NewRequest("POST", "/proxy/bank/pay", strings.NewReader(body))
				r.Header.Set("Authorization", "Bearer token")
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("X-Seigo-Key", "bench-"+strconv.Itoa(n))
				w := httptest.NewRecorder()
				testintent.Add(r)
				srv.ServeHTTP(w, r)
				if w.Code != want {
					b.Fatal(w.Code, w.Body)
				}
			}
		}
	}
	b.Run("refused-request", request(denied, http.StatusForbidden))
	b.Run("admitted-write", request(allowed, http.StatusOK))
	b.Run("upstream", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			resp, err := http.Post(up.URL+"/pay", "application/json", strings.NewReader(allowed))
			if err != nil {
				b.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
	})
}
