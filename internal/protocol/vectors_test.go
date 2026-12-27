package protocol_test

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"

	"github.com/sheringfords/seigo/internal/protocol"
)

func TestV1ConformanceVectors(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/vectors/v1/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Schema     string                              `json:"schema"`
		JCS        []struct{ Input, Canonical string } `json:"jcs"`
		JCSInvalid []string                            `json:"jcs_invalid"`
		Keys       []struct {
			Principal, Target, Tool, Arguments string
			ExplicitKey                        string `json:"explicit_key"`
			Key                                string `json:"canonical_key"`
			Downstream                         string `json:"downstream_key"`
		} `json:"canonical_keys"`
		Fences []struct {
			Resource                        string `json:"resource_key"`
			Epoch, Version, Encoded, Legacy string
		} `json:"fence_tokens"`
		FenceInvalid []string `json:"fence_invalid"`
		Receipt      struct {
			PublicKey  string `json:"trusted_public_key_pem"`
			Descriptor json.RawMessage
			Bundle     json.RawMessage
		} `json:"receipt"`
		Events struct {
			PublicKey string `json:"trusted_public_key_pem"`
			Cases     []struct {
				Name   string
				Accept bool
				Bundle json.RawMessage
			}
		} `json:"receipt_events"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Schema != "seigo.conformance.v1" {
		t.Fatal(v.Schema)
	}
	for _, x := range v.JCS {
		got, err := protocol.JCS([]byte(x.Input))
		if err != nil || string(got) != x.Canonical {
			t.Fatalf("JCS %q: %q %v", x.Input, got, err)
		}
	}
	for _, raw := range v.JCSInvalid {
		if _, err := protocol.JCS([]byte(raw)); err == nil {
			t.Fatalf("invalid JCS accepted: %s", raw)
		}
	}
	for _, x := range v.Keys {
		got, err := protocol.CanonicalKey(protocol.KeyInput{Principal: x.Principal, Target: x.Target, Tool: x.Tool, Arguments: json.RawMessage(x.Arguments), ExplicitKey: x.ExplicitKey})
		if err != nil || got != x.Key {
			t.Fatalf("key: %s %v", got, err)
		}
		if protocol.DownstreamIdempotencyKey(got) != x.Downstream {
			t.Fatal("downstream key mismatch")
		}
	}
	for _, x := range v.Fences {
		epoch, err := strconv.ParseUint(x.Epoch, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		version, err := strconv.ParseUint(x.Version, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		want := protocol.FenceToken{ResourceKey: x.Resource, Epoch: epoch, Version: version}
		if want.String() != x.Encoded || want.LegacyString() != x.Legacy {
			t.Fatal("fence encoding")
		}
		for _, s := range []string{x.Encoded, x.Legacy} {
			got, err := protocol.ParseFenceToken(s)
			if err != nil || got != want {
				t.Fatalf("fence: %+v %v", got, err)
			}
		}
	}
	for _, s := range v.FenceInvalid {
		if _, err := protocol.ParseFenceToken(s); err == nil {
			t.Fatalf("accepted invalid fence: %s", s)
		}
	}
	r, err := protocol.ParseReceipt(v.Receipt.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := protocol.ParseTrustedKeys(v.Receipt.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := protocol.DescriptorHash(v.Receipt.Descriptor)
	if err != nil || hash != r.DescriptorHash {
		t.Fatal("descriptor mismatch", err)
	}
	if _, err = protocol.VerifyReceiptWithKeys(r, keys); err != nil {
		t.Fatal(err)
	}
	original := r.Signature
	r.Signature = "AAAA"
	if _, err = protocol.VerifyReceiptWithKeys(r, keys); err == nil {
		t.Fatal("tampered signature accepted")
	}
	r.Signature = original
	r.Events[0].Summary = "tampered"
	if _, err = protocol.VerifyReceiptWithKeys(r, keys); err == nil {
		t.Fatal("tampered event accepted")
	}
	keys, err = protocol.ParseTrustedKeys(v.Events.PublicKey)
	if err != nil || len(v.Events.Cases) != 7 {
		t.Fatal(len(v.Events.Cases), err)
	}
	for _, x := range v.Events.Cases {
		r, err := protocol.ParseReceipt(x.Bundle)
		if err == nil {
			_, err = protocol.VerifyReceiptWithKeys(r, keys)
		}
		if (err == nil) != x.Accept {
			t.Fatalf("event schemas, %s: %v", x.Name, err)
		}
	}
}
