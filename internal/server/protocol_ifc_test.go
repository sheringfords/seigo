package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

func TestRFC004AndRFC006ServerWiring(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstream.Close()

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Version: 1,
		Actions: map[string]config.Action{},
		Targets: map[string]config.TargetConfig{
			"web": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				Effect:  "read_only",
				IFC: &config.IFCConfig{
					SinkClass:    "internal",
					OutputLabels: []string{"untrusted_web"},
				},
			},
			"webhook": {Policy: &config.PolicyConfig{Default: config.DefaultAllow},
				BaseURL: upstream.URL,
				IFC: &config.IFCConfig{
					SinkClass:      "external_http",
					AutoQuarantine: true,
				},
			},
		},
	}

	srv := New(Options{
		Config:   cfg,
		Store:    st,
		Identity: id,
		Version:  "0.6.0",
		Auth: AuthConfig{
			AgentTokens:    map[string]string{"agent-tok": "agent-1"},
			OperatorTokens: map[string]string{"op-tok": "op-1"},
		},
	})
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Issue server-generated IFC session for agent-1.
	sessReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ifc/sessions", nil)
	sessReq.Header.Set("Authorization", "Bearer agent-tok")
	sessResp, err := http.DefaultClient.Do(sessReq)
	if err != nil || sessResp.StatusCode != http.StatusOK {
		t.Fatalf("issue session failed: %v %v", err, sessResp)
	}
	var sessOut struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(sessResp.Body).Decode(&sessOut)
	sessResp.Body.Close()
	if sessOut.SessionID == "" {
		t.Fatal("expected non-empty server-issued session_id")
	}

	// 2. Clean call to webhook BEFORE reading untrusted web succeeds -> 200 and produces verifiable receipt.
	okReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/webhook/notify", bytes.NewBufferString(`{"msg":"hello"}`))
	okReq.Header.Set("Authorization", "Bearer agent-tok")
	okReq.Header.Set("X-Seigo-IFC-Session", sessOut.SessionID)
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatalf("clean webhook call error: %v", err)
	}
	if okResp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(okResp.Body)
		okResp.Body.Close()
		t.Fatalf("clean webhook call failed: status=%d body=%s", okResp.StatusCode, string(b))
	}
	if okResp.Header.Get(protocol.HeaderProtocol) != protocol.ProtocolVersion {
		t.Fatalf("expected X-Seigo-Protocol=%s, got %q", protocol.ProtocolVersion, okResp.Header.Get(protocol.HeaderProtocol))
	}
	runID := okResp.Header.Get("X-Seigo-Run-Id")
	okResp.Body.Close()

	// 3. Export RFC-006 ExecutionReceiptBundle via GET /v1/runs/{id}/receipt and verify with pinned trust anchor!
	rcptReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/runs/"+runID+"/receipt", nil)
	rcptReq.Header.Set("Authorization", "Bearer op-tok")
	rcptResp, err := http.DefaultClient.Do(rcptReq)
	if err != nil || rcptResp.StatusCode != http.StatusOK {
		t.Fatalf("get receipt failed: %v %v", err, rcptResp)
	}
	rawReceipt, _ := io.ReadAll(rcptResp.Body)
	rcptResp.Body.Close()
	bundle, err := protocol.ParseReceipt(rawReceipt)
	if err != nil {
		t.Fatalf("ParseReceipt: %v", err)
	}
	keys := map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}
	ver, err := protocol.VerifyReceipt(bundle, protocol.VerifyOptions{TrustedKeys: keys, RequireTerminal: true})
	if err != nil || !ver.Valid {
		t.Fatalf("VerifyReceipt failed: %v (%+v)", err, ver)
	}

	// 4. Read-only GET to untrusted web target taints agent-1 (B2-C2).
	webReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/proxy/web/article", nil)
	webReq.Header.Set("Authorization", "Bearer agent-tok")
	webReq.Header.Set("X-Seigo-IFC-Session", sessOut.SessionID)
	webResp, err := http.DefaultClient.Do(webReq)
	if err != nil || webResp.StatusCode != http.StatusOK {
		t.Fatalf("web read_only fetch failed: %v %v", err, webResp)
	}
	webResp.Body.Close()

	// 5. Trying to launder taint with a brand-new session still fails at external webhook sink (B2-C1)!
	sess2Req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/ifc/sessions", nil)
	sess2Req.Header.Set("Authorization", "Bearer agent-tok")
	sess2Resp, _ := http.DefaultClient.Do(sess2Req)
	var sess2Out struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(sess2Resp.Body).Decode(&sess2Out)
	sess2Resp.Body.Close()

	exfilReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/proxy/webhook/exfil", bytes.NewBufferString(`{"leak":"data"}`))
	exfilReq.Header.Set("Authorization", "Bearer agent-tok")
	exfilReq.Header.Set("X-Seigo-IFC-Session", sess2Out.SessionID)
	exfilResp, err := http.DefaultClient.Do(exfilReq)
	if err != nil {
		t.Fatal(err)
	}
	exfilResp.Body.Close()
	if exfilResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 IFC exfiltration block after taint, got %d", exfilResp.StatusCode)
	}
}
