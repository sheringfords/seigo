package store

import (
	"encoding/json"
	"errors"
	"fmt"
)

// ErrMalformedRun: a column of a stored run cannot be read.
var ErrMalformedRun = errors.New("malformed run")

// decodeRunInputs decodes a persisted input_json column strictly, propagating
// corruption errors rather than silently discarding them.
func decodeRunInputs(inputJSON string) (map[string]string, error) {
	if inputJSON == "" || inputJSON == "{}" || inputJSON == "null" {
		return map[string]string{}, nil
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(inputJSON), &m); err != nil {
		return nil, fmt.Errorf("%w: corrupt input_json: %w", ErrMalformedRun, err)
	}
	if m == nil {
		m = map[string]string{}
	}
	return m, nil
}

// decodeEventDetails decodes a persisted details_json column strictly.
func decodeEventDetails(detailsJSON string) (map[string]any, error) {
	if detailsJSON == "" || detailsJSON == "{}" || detailsJSON == "null" {
		return nil, nil
	}
	var d map[string]any
	if err := json.Unmarshal([]byte(detailsJSON), &d); err != nil {
		return nil, fmt.Errorf("corrupt details_json: %w", err)
	}
	return d, nil
}
