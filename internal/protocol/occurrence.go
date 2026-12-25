package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
)

// MetaOccurrence is the params._meta member with which a harness says that an
// identical tools/call is a new intent and not a retry: 1 (or absent) is the
// first one, 2 the second. It is the only "_meta" member that Seigo reads. It
// is part of the derived key, together with the principal, so it cannot name
// another principal's run, and occurrence n is admitted only once n-1 is
// settled. A retry storm can therefore not use it to repeat an open call.
const MetaOccurrence = "io.seigo/occurrence"

const maxOccurrence = 1 << 31

// ErrInvalidOccurrence is returned for an occurrence that is not an integer
// from 1.
var ErrInvalidOccurrence = errors.New("protocol: invalid occurrence")

// Occurrence reads the occurrence from the params of a tools/call.
func Occurrence(params json.RawMessage) (int, error) {
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if len(params) == 0 {
		return 1, nil
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return 0, fmt.Errorf("%w: unreadable _meta", ErrInvalidOccurrence)
	}
	raw, ok := p.Meta[MetaOccurrence]
	if !ok {
		return 1, nil
	}
	var n int64
	if string(raw) == "null" || json.Unmarshal(raw, &n) != nil || n < 1 || n > maxOccurrence {
		return 0, fmt.Errorf("%w: %s must be an integer from 1", ErrInvalidOccurrence, MetaOccurrence)
	}
	return int(n), nil
}
