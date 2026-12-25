package protocol

import (
	"encoding/json"
	"testing"
)

func TestOccurrence(t *testing.T) {
	for params, want := range map[string]int{
		``: 1, `{}`: 1, `{"_meta":{"progressToken":3}}`: 1, `{"_meta":{"io.seigo/occurrence":1}}`: 1, `{"_meta":{"io.seigo/occurrence":7}}`: 7,
		`{"_meta":{"io.seigo/occurrence":0}}`: 0, `{"_meta":{"io.seigo/occurrence":-1}}`: 0, `{"_meta":{"io.seigo/occurrence":"2"}}`: 0,
		`{"_meta":{"io.seigo/occurrence":2.5}}`: 0, `{"_meta":{"io.seigo/occurrence":null}}`: 0, `{"_meta":{"io.seigo/occurrence":99999999999}}`: 0,
		`{"_meta":[]}`: 0,
	} {
		n, err := Occurrence(json.RawMessage(params))
		if n != want || (err != nil) != (want == 0) {
			t.Errorf("%s: %d %v", params, n, err)
		}
	}
}

// TestOccurrenceKeys: the first occurrence has the key that the call always had,
// and each later one a key of its own.
func TestOccurrenceKeys(t *testing.T) {
	seen := map[string]int{}
	key := func(n int) string {
		k, err := CanonicalKey(KeyInput{Principal: "p", Target: "mcp:t", Tool: "pay", Arguments: []byte(`{"n":1}`), Occurrence: n})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if key(0) != key(1) {
		t.Error("the first occurrence changed the key")
	}
	for n := 1; n < 5; n++ {
		if before, ok := seen[key(n)]; ok {
			t.Errorf("occurrences %d and %d share a key", before, n)
		}
		seen[key(n)] = n
	}
}
