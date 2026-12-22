package protocol_test

// seigo.profile.v1 cross-language vectors (T15 / v1.0 conformance): the Go
// implementations must agree with the hand-written profile on acceptance,
// canonical form and canonical key. The same file is checked by the Python
// and TypeScript SDK tests. The server's REST body parser
// (policy.ParamsFromJSONStrict) must agree on duplicate and case-variant
// rejection.

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/protocol"
)

func TestProfileV1Vectors(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/vectors/v1/profile.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Schema, Principal, Target, Tool string
		Cases                           []struct {
			Class, Name, Arguments, Canonical string
			Accept                            bool
			Key                               string `json:"canonical_key"`
		}
	}
	if err := json.Unmarshal(raw, &v); err != nil || v.Schema != "seigo.profile.v1" {
		t.Fatalf("%v %q", err, v.Schema)
	}
	classes := map[string]int{}
	for _, c := range v.Cases {
		classes[c.Class]++
		canon, jerr := protocol.JCS([]byte(c.Arguments))
		key, kerr := protocol.CanonicalKey(protocol.KeyInput{Principal: v.Principal, Target: v.Target, Tool: v.Tool, Arguments: json.RawMessage(c.Arguments)})
		if !c.Accept {
			if jerr == nil || kerr == nil {
				t.Errorf("%s/%s: accepted (jcs err=%v key err=%v)", c.Class, c.Name, jerr, kerr)
			}
			if c.Class == "duplicate" || c.Class == "case_variant" {
				if _, perr := policy.ParamsFromJSONStrict([]byte(c.Arguments)); perr == nil {
					t.Errorf("%s/%s: server body parser accepted", c.Class, c.Name)
				}
			}
			continue
		}
		if jerr != nil || string(canon) != c.Canonical {
			t.Errorf("%s/%s: canonical %q err=%v, want %q", c.Class, c.Name, canon, jerr, c.Canonical)
		}
		if kerr != nil || key != c.Key {
			t.Errorf("%s/%s: key %s err=%v, want %s", c.Class, c.Name, key, kerr, c.Key)
		}
		if _, perr := policy.ParamsFromJSONStrict([]byte(c.Arguments)); perr != nil {
			t.Errorf("%s/%s: server body parser rejected a profile-valid body: %v", c.Class, c.Name, perr)
		}
	}
	for _, want := range []string{"duplicate", "case_variant", "number", "unicode", "unknown_field"} {
		if classes[want] == 0 {
			t.Errorf("profile has no %s cases", want)
		}
	}
}
