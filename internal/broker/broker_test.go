package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
)

func TestSecretRedactionInStringAndJSON(t *testing.T) {
	sec := Secret{name: "gh_token", raw: "ghp_SUPERSECRET_12345"}
	if got := sec.String(); got != "[REDACTED:secret_ref:gh_token]" {
		t.Fatalf("unexpected String(): %q", got)
	}
	b, err := json.Marshal(sec)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	if strings.Contains(string(b), "SUPERSECRET") {
		t.Fatalf("secret leaked in JSON: %s", b)
	}
}

func TestBrokerClearanceAndOriginPinning(t *testing.T) {
	t.Setenv("TEST_BROKER_KEY", "sk_live_BROKER_999")
	b := New()
	refs := []config.SecretRef{{
		Name: "api", Provider: "env", Ref: "TEST_BROKER_KEY",
		Header: "Authorization", Format: "Bearer {{secret}}",
	}}

	req, _ := http.NewRequest(http.MethodPost, "https://api.example.com/v1/charges", nil)

	// Missing gates -> denied.
	if _, err := b.Inject(context.Background(), req, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1,
		PolicyPassed: true, GuardsPassed: false, Approved: true,
		ExpectedOrigin: "https://api.example.com", ExpectedPathPrefix: "/v1",
	}); !errors.Is(err, ErrClearanceDenied) {
		t.Fatalf("expected ErrClearanceDenied, got %v", err)
	}

	// Wrong origin -> ErrOriginMismatch (Round 5 B1-C1).
	evilReq, _ := http.NewRequest(http.MethodPost, "https://attacker.example/v1/charges", nil)
	if _, err := b.Inject(context.Background(), evilReq, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1,
		PolicyPassed: true, GuardsPassed: true, Approved: true,
		ExpectedOrigin: "https://api.example.com", ExpectedPathPrefix: "/v1",
	}); !errors.Is(err, ErrOriginMismatch) {
		t.Fatalf("expected ErrOriginMismatch for wrong host, got %v", err)
	}

	// Wrong path prefix (segment-aware: /v10 != /v1) -> ErrOriginMismatch.
	wrongPathReq, _ := http.NewRequest(http.MethodPost, "https://api.example.com/v10/charges", nil)
	if _, err := b.Inject(context.Background(), wrongPathReq, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1,
		PolicyPassed: true, GuardsPassed: true, Approved: true,
		ExpectedOrigin: "https://api.example.com", ExpectedPathPrefix: "/v1",
	}); !errors.Is(err, ErrOriginMismatch) {
		t.Fatalf("expected ErrOriginMismatch for /v10 vs /v1, got %v", err)
	}

	// Valid clearance -> injects and overwrites any smuggled Authorization header.
	req.Header.Set("Authorization", "Bearer agent_spoofed")
	inj, err := b.Inject(context.Background(), req, refs, Clearance{
		RunID: "r1", Owner: "o1", Generation: 1,
		PolicyPassed: true, GuardsPassed: true, Approved: true,
		ExpectedOrigin: "https://api.example.com", ExpectedPathPrefix: "/v1",
	})
	if err != nil {
		t.Fatalf("Inject failed: %v", err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer sk_live_BROKER_999" {
		t.Fatalf("unexpected Authorization header: %q", got)
	}

	// Scrub raw, base64, and URL-encoded forms from response.
	raw := "sk_live_BROKER_999"
	resp := "echo=" + raw + " b64=" + base64.StdEncoding.EncodeToString([]byte(raw)) + " url=" + url.QueryEscape(raw)
	scrubbed := string(inj.Scrub([]byte(resp)))
	if strings.Contains(scrubbed, raw) || strings.Contains(scrubbed, base64.StdEncoding.EncodeToString([]byte(raw))) {
		t.Fatalf("secret leaked after Scrub: %s", scrubbed)
	}
}

func TestBrokerReadOnlyInjectOnRead(t *testing.T) {
	t.Setenv("RO_YES", "secret_ro_yes")
	t.Setenv("RO_NO", "secret_ro_no")
	b := New()
	refs := []config.SecretRef{
		{Name: "ro", Provider: "env", Ref: "RO_YES", Header: "X-Read", InjectOnRead: true},
		{Name: "mut", Provider: "env", Ref: "RO_NO", Header: "X-Mut", InjectOnRead: false},
	}
	req, _ := http.NewRequest(http.MethodGet, "https://api.example.com/items", nil)
	if _, err := b.Inject(context.Background(), req, refs, Clearance{
		ReadOnly: true, ExpectedOrigin: "https://api.example.com",
	}); err != nil {
		t.Fatalf("Inject read-only: %v", err)
	}
	if req.Header.Get("X-Read") != "secret_ro_yes" {
		t.Fatalf("expected X-Read injected")
	}
	if req.Header.Get("X-Mut") != "" {
		t.Fatalf("expected X-Mut NOT injected on ReadOnly")
	}
}

func TestBrokerFileProviderHardening(t *testing.T) {
	dir := t.TempDir()
	secFile := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(secFile, []byte("file_secret_val\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := New()
	ref := config.SecretRef{Name: "f", Provider: "file", Ref: secFile, Header: "X-Key"}
	if _, err := b.Resolve(context.Background(), ref); err == nil {
		t.Fatal("expected group/world readable file to be rejected")
	}
	if err := os.Chmod(secFile, 0o600); err != nil {
		t.Fatal(err)
	}
	sec, err := b.Resolve(context.Background(), ref)
	if err != nil {
		t.Fatalf("expected 0600 file to resolve, got %v", err)
	}
	if sec.raw != "file_secret_val" {
		t.Fatalf("unexpected file secret: %q", sec.raw)
	}

	// Symlink rejected.
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(secFile, linkPath); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Resolve(context.Background(), config.SecretRef{Name: "l", Provider: "file", Ref: linkPath, Header: "X-Key"}); err == nil {
		t.Fatal("expected symlink to be rejected")
	}
}

func TestBrokerVaultProviderAndNoRedirect(t *testing.T) {
	calls := 0
	vaultSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("X-Vault-Token") != "vtok_123" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/v1/redirect" {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"api_key": "vault_secret_42"}},
		})
	}))
	defer vaultSrv.Close()

	t.Setenv("VAULT_ADDR", vaultSrv.URL)
	t.Setenv("VAULT_TOKEN", "vtok_123")
	b := New()
	b.httpClient.Transport = vaultSrv.Client().Transport // it trusts the test's certificate

	// Redirect refused.
	if _, err := b.Resolve(context.Background(), config.SecretRef{
		Name: "redir", Provider: "vault", Ref: "redirect#api_key", Header: "X-Key",
	}); err == nil {
		t.Fatal("expected vault redirect to be rejected")
	}

	// KV v2 resolves and caches.
	ref := config.SecretRef{Name: "pay", Provider: "vault", Ref: "secret/data/pay#api_key", Header: "X-Key"}
	s1, err := b.Resolve(context.Background(), ref)
	if err != nil || s1.raw != "vault_secret_42" {
		t.Fatalf("vault resolve failed: %v, %q", err, s1.raw)
	}
	s2, err := b.Resolve(context.Background(), ref)
	if err != nil || s2.raw != "vault_secret_42" {
		t.Fatalf("vault cached resolve failed: %v", err)
	}
	if calls != 2 { // 1 redirect + 1 cached KV v2
		t.Fatalf("expected cache hit (2 total vault HTTP calls), got %d", calls)
	}
}

// The Vault token goes to the origin in VAULT_ADDR over TLS, and nowhere else.
func TestVaultAddress(t *testing.T) {
	for _, c := range []struct {
		addr     string
		loopback bool // SEIGO_VAULT_LOOPBACK_HTTP=1
		want     string
		problem  string
	}{
		{addr: "https://vault.internal:8200/", want: "https://vault.internal:8200"},
		{addr: "HTTPS://vault.internal/prefix/", want: "https://vault.internal/prefix"},
		{addr: "http://vault.internal:8200", problem: "https"},
		{addr: "http://vault.internal:8200", loopback: true, problem: "https"},
		{addr: "http://127.0.0.1:8200", problem: "https"},
		{addr: "http://127.0.0.1:8200", loopback: true, want: "http://127.0.0.1:8200"},
		{addr: "http://[::1]:8200", loopback: true, want: "http://[::1]:8200"},
		{addr: "http://localhost:8200", loopback: true, problem: "https"},
		{addr: "http://127.0.0.1.evil.example:8200", loopback: true, problem: "https"},
		{addr: "http://10.0.0.1:8200", loopback: true, problem: "https"},
		{addr: "vault.internal:8200", problem: "https"},
		{addr: "https://", problem: "VAULT_ADDR"},
		{addr: "ftp://127.0.0.1", loopback: true, problem: "https"},
		{addr: "https://user:hunter2@vault.internal", problem: "VAULT_ADDR"},
		{addr: "https://vault.internal?token=hunter2", problem: "VAULT_ADDR"},
		{addr: "https://vault.internal/?", problem: "VAULT_ADDR"},
		{addr: "https://vault.internal#hunter2", problem: "VAULT_ADDR"},
		{addr: "https://hunter2\x7f", problem: "VAULT_ADDR"},
	} {
		got, err := vaultBase(c.addr, c.loopback)
		if c.problem == "" {
			if err != nil || got != c.want {
				t.Errorf("%s (%v): %q %v", c.addr, c.loopback, got, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.problem) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s (%v): %q %v", c.addr, c.loopback, got, err)
		}
	}
}

// Nothing is sent to an address that is refused, the token above all.
func TestVaultTokenIsNotSentInClearText(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"k": "v"}})
	}))
	defer srv.Close()
	t.Setenv("VAULT_ADDR", srv.URL)
	t.Setenv("VAULT_TOKEN", "vtok_123")
	ref := config.SecretRef{Name: "k", Provider: "vault", Ref: "secret/k#k", Header: "X-Key"}
	if _, err := New().Resolve(t.Context(), ref); err == nil || calls != 0 {
		t.Fatalf("%v, %d calls", err, calls)
	}
	t.Setenv(VaultLoopbackHTTPEnv, "1")
	if got, err := New().Resolve(t.Context(), ref); err != nil || got.raw != "v" || calls != 1 {
		t.Fatalf("the test mode: %v, %d calls", err, calls)
	}
}

func TestBrokerExpandURLTemplatedSecretRef(t *testing.T) {
	t.Setenv("SLACK_HOOK_SECRET", "T000/B000/SECRET_TOKEN_XYZ")
	b := New()
	refs := []config.SecretRef{{
		Name: "hook", Provider: "env", Ref: "SLACK_HOOK_SECRET", URLVar: "hook_path",
	}}
	expanded, inj, err := b.ExpandURL(context.Background(),
		"https://hooks.example.com/services/{{secret.hook_path}}",
		refs,
		Clearance{
			RunID: "r1", Owner: "o1", Generation: 1,
			PolicyPassed: true, GuardsPassed: true, Approved: true,
			ExpectedOrigin: "https://hooks.example.com", ExpectedPathPrefix: "/services",
		},
	)
	if err != nil {
		t.Fatalf("ExpandURL: %v", err)
	}
	if expanded != "https://hooks.example.com/services/T000/B000/SECRET_TOKEN_XYZ" {
		t.Fatalf("unexpected expanded URL: %q", expanded)
	}
	scrubbed := inj.ScrubString("failed posting to " + expanded)
	if strings.Contains(scrubbed, "SECRET_TOKEN_XYZ") {
		t.Fatalf("URL secret leaked after ScrubString: %s", scrubbed)
	}
}
