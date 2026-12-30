package server

// Phase C2: Merkle epoch roots surfaced on GET /v1/runs/{id}/proof.
// Evidence class: implementation (real handler, SQLite store, signed events).

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/testintent"
)

func TestPhaseCProofEndpointMerkle(t *testing.T) {
	base, applied := phaseCUpstream(t)
	e, _ := openPhaseC(t, t.TempDir(), base, applied, nil)
	r, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/proxy/hook/notify", strings.NewReader(`{"msg":"merkle"}`))
	r.Header.Set("Authorization", "Bearer agent-test-token")
	r.Header.Set("X-Seigo-IFC-Session", e.session(t, "agent-test-token"))
	resp, err := testintent.Do(e.ts.Client(), r)
	if err != nil {
		t.Fatal(err)
	}
	seedBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	runID := resp.Header.Get("X-Seigo-Run-Id")
	if resp.StatusCode != http.StatusOK || runID == "" {
		t.Fatalf("seed run: %d %q %s", resp.StatusCode, runID, seedBody)
	}

	get := func(q string) (int, []byte) {
		req, _ := http.NewRequest(http.MethodGet, e.ts.URL+"/v1/runs/"+runID+"/proof"+q, nil)
		req.Header.Set("Authorization", "Bearer operator-test-token")
		resp, err := testintent.Do(e.ts.Client(), req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	for _, bad := range []string{"?merkle=0", "?merkle=x", "?merkle=5000", "?merkle=2&inclusion_seq=999"} {
		if st, _ := get(bad); st != http.StatusBadRequest {
			t.Fatalf("%s: %d", bad, st)
		}
	}
	st, raw := get("?merkle=2&inclusion_seq=2")
	if st != http.StatusOK {
		t.Fatalf("proof: %d %s", st, raw)
	}
	var out struct {
		Bundle    proof.Bundle            `json:"bundle"`
		Merkle    proof.MerkleAttestation `json:"merkle"`
		Inclusion proof.EventInclusion    `json:"inclusion"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Bundle.Events) < 2 {
		t.Fatalf("want at least 2 events, got %d", len(out.Bundle.Events))
	}
	pub, _ := proof.ParsePublicKeyPEM(out.Bundle.PublicKeyPEM)
	keys := proof.TrustEd25519(pub)
	chain, err := proof.VerifyMerkleAttestation(out.Bundle, out.Merkle, keys, nil)
	if err != nil || chain.Leaves != len(out.Bundle.Events) {
		t.Fatalf("offline verify: %+v %v", chain, err)
	}
	if err := proof.VerifyEventInclusion(runID, out.Merkle.Roots[out.Inclusion.Epoch-1], out.Inclusion, keys); err != nil {
		t.Fatalf("inclusion: %v", err)
	}

	tampered := out.Bundle
	tampered.Events = append([]proof.Event(nil), out.Bundle.Events...)
	tampered.Events[0].Summary += " (edited)"
	if _, err := proof.VerifyMerkleAttestation(tampered, out.Merkle, keys, nil); err == nil {
		t.Fatal("tampered bundle accepted")
	}
	short := out.Bundle
	short.Events = out.Bundle.Events[:len(out.Bundle.Events)-1]
	short.RootHash = short.Events[len(short.Events)-1].EventHash
	if _, err := proof.VerifyMerkleAttestation(short, out.Merkle, keys, nil); err == nil {
		t.Fatal("truncated bundle accepted")
	}
}
