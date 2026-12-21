package protocol

import (
	"errors"
	"testing"
)

func TestCheckEnvelopeKeys(t *testing.T) {
	for _, ok := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":1,"b":[{"a":2}]}}}`,
		`[{"a":1},{"a":2}]`, `"s"`, `1`, `{}`,
	} {
		if err := CheckEnvelopeKeys([]byte(ok)); err != nil {
			t.Errorf("%s: unexpected error %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"name":"a","name":"b"}`,
		`{"name":"a","NAME":"b"}`,
		`{"method":"x","Method":"y"}`,
		`{"params":{"arguments":{"to":"a","To":"b"}}}`,
		"{\"kind\":1,\"Kind\":2}",
		"{\"size\":1,\"ſize\":2}",
		`[{"a":1,"A":2}]`,
		`{"a":1} {"b":2}`,
		`{"a":`,
	} {
		if err := CheckEnvelopeKeys([]byte(bad)); !errors.Is(err, ErrAmbiguousEnvelope) {
			t.Errorf("%s: expected ErrAmbiguousEnvelope, got %v", bad, err)
		}
	}
}
