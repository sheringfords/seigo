package reconcile_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sheringfords/seigo/internal/reconcile"
)

func TestStripeDriverProbesCommittedAbsentAndTruncated(t *testing.T) {
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk_test_123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "committed":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"has_more": false,
				"data": []map[string]any{
					{"id": "re_123", "status": "succeeded", "metadata": map[string]string{"seigo_key": "op:abc"}},
				},
			})
		case "absent":
			_ = json.NewEncoder(w).Encode(map[string]any{"has_more": false, "data": []any{}})
		case "truncated":
			_ = json.NewEncoder(w).Encode(map[string]any{"has_more": true, "data": []any{}})
		}
	}))
	defer srv.Close()

	drv := &reconcile.StripeDriver{
		BaseURL:  srv.URL,
		APIKey:   "sk_test_123",
		Resource: "refunds",
	}
	ctx := context.Background()

	mode = "committed"
	if res := drv.Probe(ctx, reconcile.ProbeRequest{IdempotencyKey: "op:abc"}); res.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED, got %+v", res)
	}
	mode = "absent"
	if res := drv.Probe(ctx, reconcile.ProbeRequest{IdempotencyKey: "op:abc"}); res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE for a call that was not stamped, got %+v", res)
	}
	if res := drv.Probe(ctx, reconcile.ProbeRequest{IdempotencyKey: "op:abc", Facts: stripeFacts("other_key", "")}); res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE for a stamp under another key, got %+v", res)
	}
	if res := drv.Probe(ctx, reconcile.ProbeRequest{IdempotencyKey: "op:abc", Facts: stripeFacts("seigo_key", "")}); res.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("expected CONFIRMED_ABSENT, got %+v", res)
	}
	mode = "truncated"
	if res := drv.Probe(ctx, reconcile.ProbeRequest{IdempotencyKey: "op:abc"}); res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE when has_more=true, got %+v", res)
	}
}

func TestGitHubDriverProbesReleaseAndPR(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/app/releases/tags/v1.0.0":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":1,"tag_name":"v1.0.0"}`))
		case "/repos/acme/app/releases/tags/v2.0.0":
			w.WriteHeader(http.StatusNotFound)
		case "/repos/acme/app":
			_, _ = w.Write([]byte(`{"full_name":"acme/app"}`))
		case "/repos/acme/app/pulls":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"number":42,"title":"Release v1.0.0","head":{"ref":"feat/v1"}}]`))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	relDrv := &reconcile.GitHubDriver{BaseURL: srv.URL, Repo: "acme/app", Kind: "release", Match: "{{.tag}}"}
	if res := relDrv.Probe(ctx, reconcile.ProbeRequest{Inputs: map[string]string{"tag": "v1.0.0"}}); res.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED for v1.0.0, got %+v", res)
	}
	if res := relDrv.Probe(ctx, reconcile.ProbeRequest{Inputs: map[string]string{"tag": "v2.0.0"}}); res.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("expected CONFIRMED_ABSENT for v2.0.0, got %+v", res)
	}

	prDrv := &reconcile.GitHubDriver{BaseURL: srv.URL, Repo: "acme/app", Kind: "pr", Match: "feat/v1"}
	if res := prDrv.Probe(ctx, reconcile.ProbeRequest{}); res.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("expected CONFIRMED_COMMITTED for PR feat/v1, got %+v", res)
	}
}

func TestPostgresDriverReadOnlyGuard(t *testing.T) {
	drv := &reconcile.PostgresDriver{
		DSN:   "postgres://localhost:5432/nonexistent",
		Query: "DELETE FROM ledger",
	}
	res := drv.Probe(context.Background(), reconcile.ProbeRequest{})
	if res.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("expected INCONCLUSIVE for non-SELECT query, got %+v", res)
	}
}

func stripeFacts(stamp, account string) reconcile.DispatchFacts {
	inputs := map[string]string{}
	reconcile.StripeFacts{Stamp: stamp, Account: account}.Record(inputs)
	return reconcile.FactsOf(inputs)
}
