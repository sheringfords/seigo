package witness

import (
	"fmt"

	"github.com/sheringfords/seigo/internal/canonjson"
)

// MaxBytes bounds a witness file.
const MaxBytes = 16 << 20

// Error is why a witness is refused. Code is one of the codes of
// docs/witness-v1.md, the same in every verifier.
type Error = canonjson.ProfileError

func fail(code, format string, args ...any) error {
	return &Error{Code: code, Detail: fmt.Sprintf(format, args...)}
}

// parse reads a witness file in the witness profile of JSON.
func parse(data []byte) (any, error) { return canonjson.ParseProfile(data, MaxBytes) }

// canonical returns the bytes that a witness hashes and signs.
func canonical(v any) ([]byte, error) { return canonjson.Profile(v) }
