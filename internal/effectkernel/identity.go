package effectkernel

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
)

// An agent that is restored from a checkpoint does not remember what it sent. It
// makes a new key and often slightly other arguments, so neither the key nor the
// bytes say that it is the same payment. The fields that the operator declares do.
// Nothing here reads a store, a clock or a network.

// IdentityRule is the rule that holds a near-duplicate.
const IdentityRule = policy.IdentityRule

// identityDigest names the effect of a call of operation with params. Two calls get
// the same digest exactly if they are the same operation of one tenant with the same
// values in the declared fields. A value that cannot be read is an error: nobody can
// say then whether the call is a repetition.
func identityDigest(tenant, operation string, id config.EffectIdentity, params map[string]any) (string, error) {
	fields := slices.Sorted(slices.Values(id.Fields))
	parts := []string{"seigo.effect-identity.v1", tenant, operation}
	for _, field := range fields {
		v, ok, err := policy.LookupFieldStrict(params, field)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", fmt.Errorf("the call does not state %q", field)
		}
		text, err := identityValue(v)
		if err != nil {
			return "", fmt.Errorf("%q %w", field, err)
		}
		parts = append(parts, field, text)
	}
	raw, err := json.Marshal(parts)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// identityValue writes equal values alike: 42, 42.0 and "42" are one invoice number.
func identityValue(v any) (string, error) {
	if d, ok := policy.StrictDecimal(v); ok {
		return "number " + d.String(), nil
	}
	switch x := v.(type) {
	case string:
		if x = strings.TrimSpace(x); x == "" {
			return "", errors.New("is empty")
		}
		return "text " + x, nil
	case bool:
		return fmt.Sprintf("text %t", x), nil
	}
	return "", errors.New("is neither a text nor a number")
}
