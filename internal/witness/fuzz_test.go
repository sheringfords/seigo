package witness

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"testing"
)

// Nobody without the pinned key can make a file that is trusted: whatever the
// fuzzer builds from real witnesses, a trusted one is one of those.
func FuzzWitnessVerify(f *testing.F) {
	raw, err := os.ReadFile(vectorsFile)
	if err != nil {
		f.Fatal(err)
	}
	var vectors vectorFile
	if err := json.Unmarshal(raw, &vectors); err != nil {
		f.Fatal(err)
	}
	key := testKey(1)
	pins := map[string]ed25519.PublicKey{KeyID(pub(key)): pub(key)}
	signed := map[string]string{} // witness ID -> finality
	for _, v := range vectors.Witnesses {
		data := []byte(v.Input)
		if v.InputBase64 != "" {
			continue
		}
		f.Add(data)
		if r, err := Verify(data, pins); err == nil && r.Trusted {
			signed[r.WitnessID] = r.Finality
		}
	}
	if len(signed) == 0 {
		f.Fatal("no vector is trusted: this would prove nothing")
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Verify(data, pins)
		if err != nil {
			if r != nil {
				t.Fatalf("a result with an error: %+v %v", r, err)
			}
			return
		}
		if finality, ok := signed[r.WitnessID]; r.Trusted && (!ok || finality != r.Finality) {
			t.Fatalf("trusted, and never signed: %+v", r)
		}
		if open, err := Verify(data, nil); err != nil || open.Trusted || open.WitnessID != r.WitnessID {
			t.Fatalf("without a pin: %+v %v", open, err)
		}
	})
}
