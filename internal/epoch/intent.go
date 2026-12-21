package epoch

// Business-intent identity (T12, invariants I1, I8).
//
// Each admission is keyed by an idempotency key, but a re-planned agent can
// invent a fresh key for the same business action (for example the same
// refund after a memory rollback). A business intent identity, assigned by
// the domain owner and preserved across retries and epochs, binds once to
// the first operation key that claimed it. A later claim with a different key
// is refused, so the same refund cannot be re-planned under a new key. An
// authorized caller who genuinely wants a second refund uses a new intent ID
// (for example a refund sequence number); that is a new business operation.
//
// Claims live in the authority store, outside every memory epoch, so
// abandoning or rolling back an epoch cannot release them.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// IntentNamespace is the kv_state namespace of business-intent claims.
const IntentNamespace = "business_intents"

// ErrBusinessIntentReplanned means the business intent already belongs to a
// different operation key.
var ErrBusinessIntentReplanned = errors.New("epoch: business intent already admitted under a different operation key")

// IntentClaim is the durable binding of a business intent to one operation.
type IntentClaim struct {
	Tenant       string `json:"tenant"`
	Scope        string `json:"scope"`
	IntentID     string `json:"intent_id"`
	OperationKey string `json:"operation_key"`
	ClaimedAt    string `json:"claimed_at"`
}

// BusinessIntents is the claim registry.
type BusinessIntents struct{ KV KV }

func intentKey(tenant, scope, intentID string) string {
	return "v1/" + url.PathEscape(tenant) + "/" + url.PathEscape(scope) + "/" + url.PathEscape(intentID)
}

// Claim binds (tenant, scope, intentID) to operationKey, or confirms an
// existing binding to the same key. It returns the bound claim.
func (b *BusinessIntents) Claim(ctx context.Context, tenant, scope, intentID, operationKey string) (IntentClaim, error) {
	tenant, scope, intentID = strings.TrimSpace(tenant), strings.TrimSpace(scope), strings.TrimSpace(intentID)
	if b == nil || b.KV == nil || tenant == "" || scope == "" || intentID == "" || operationKey == "" || len(intentID) > 256 {
		return IntentClaim{}, errors.New("epoch: tenant, scope, intent and operation key are required")
	}
	var bound IntentClaim
	var conflict bool
	err := b.KV.UpdateKV(ctx, IntentNamespace, intentKey(tenant, scope, intentID), func(cur []byte, exists bool) ([]byte, error) {
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, &bound); err != nil {
				return nil, err
			}
			conflict = bound.OperationKey != operationKey
			return cur, nil
		}
		bound = IntentClaim{Tenant: tenant, Scope: scope, IntentID: intentID, OperationKey: operationKey, ClaimedAt: time.Now().UTC().Format(time.RFC3339Nano)}
		return json.Marshal(bound)
	})
	if err != nil {
		return IntentClaim{}, err
	}
	if conflict {
		return bound, fmt.Errorf("%w (intent %q)", ErrBusinessIntentReplanned, intentID)
	}
	return bound, nil
}
