package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	headerStripeAccount = "Stripe-Account"
	inputStripeAccount  = "_http_stripe_account"
	paramStripeAccount  = "stripe_account"
)

var stripeAccountID = regexp.MustCompile(`^acct_[A-Za-z0-9]{1,64}$`)

// callerStripeAccount returns the connected account that the caller names. It
// decides whose money moves: it is forwarded, it is part of the operation's
// identity, and policy reads it as "stripe_account". A target whose own headers
// name an account keeps that one, and it returns "".
func callerStripeAccount(h http.Header, target config.TargetConfig) (string, error) {
	values := h.Values(headerStripeAccount)
	if len(values) == 0 {
		return "", nil
	}
	if len(values) > 1 || !stripeAccountID.MatchString(values[0]) {
		return "", errors.New("the Stripe-Account header must be one account ID (acct_...)")
	}
	for k, v := range target.Headers {
		if http.CanonicalHeaderKey(k) == headerStripeAccount {
			if v != values[0] {
				return "", errors.New("the target is configured for another Stripe-Account")
			}
			return "", nil
		}
	}
	return values[0], nil
}

// retryAfterValue is a Retry-After in seconds, the only form Seigo passes on.
var retryAfterValue = regexp.MustCompile(`^[0-9]{1,6}$`)

// readRESTParams reads what policy decides on: the body, the query string and
// the connected account.
func readRESTParams(contentType, rawQuery, stripeAccount string, body []byte) (policy.Request, error) {
	req, err := policy.ReadRequest(contentType, rawQuery, body)
	if err != nil || stripeAccount == "" {
		return req, err
	}
	if _, taken := req.Params[paramStripeAccount]; taken {
		return req, fmt.Errorf("%w: %q is reserved for the Stripe-Account header", policy.ErrAmbiguousParameters, paramStripeAccount)
	}
	req.Params[paramStripeAccount] = stripeAccount
	return req, nil
}

// planStripeStamp decides at admission whether the dispatch will write the
// operation key into the object's metadata, and records it with the run: the
// retries of one run must send the same bytes, and the probe may only conclude
// from what was really sent.
func planStripeStamp(inputs map[string]string, target config.TargetConfig, h http.Header, req policy.Request) error {
	rc := target.Reconcile
	if rc == nil || !strings.EqualFold(strings.TrimSpace(rc.Driver), "stripe") {
		return nil
	}
	if account := effectiveStripeAccount(h, target); account != "" {
		inputs[reconcile.InputStripeProbeOn] = account
	}
	u, err := url.Parse(inputs["_http_url"])
	if !rc.StampMetadata || err != nil || !reconcile.StampsStripeCall(inputs["_http_method"], u.Path, rc.Resource) {
		return nil
	}
	key := reconcile.StripeMetadataKey(rc.MetadataKey)
	for _, name := range reconcile.StripeStampKeys(key) {
		if _, taken, err := policy.LookupFieldStrict(req.Params, "metadata."+name); taken || err != nil {
			return fmt.Errorf("metadata[%s] is written by Seigo and cannot be set by the caller", name)
		}
	}
	if len(req.Params) == 0 || !stampable(inputs, req) {
		return nil // nothing to add it to: a probe will not claim absence
	}
	inputs[reconcile.InputStripeStamp] = key
	return nil
}

func stampable(inputs map[string]string, req policy.Request) bool {
	if req.Form != "" {
		meta, given := req.Params["metadata"]
		_, nested := meta.(map[string]any)
		return !given || nested
	}
	_, err := reconcile.StampStripe([]byte(inputs["_http_body"]), false, "k", "", "")
	return err == nil
}

func effectiveStripeAccount(h http.Header, target config.TargetConfig) string {
	for k, v := range target.Headers {
		if http.CanonicalHeaderKey(k) == headerStripeAccount {
			return v
		}
	}
	return h.Get(headerStripeAccount) // validated by callerStripeAccount
}

// applyStripeStamp returns the bytes to send for a run, and a note for its
// signed event if they are not the caller's own.
func applyStripeStamp(run store.RunRecord, body []byte) ([]byte, string, error) {
	key := run.Inputs[reconcile.InputStripeStamp]
	if key == "" || run.Inputs["_seigo_is_mcp"] == "true" {
		return body, "", nil
	}
	req, err := policy.ReadRequest(run.Inputs["_content_type"], "", body)
	if err != nil {
		return nil, "", err
	}
	out, err := reconcile.StampStripe(body, req.Form != "", key, run.IdempotencyKey, run.ID)
	return out, " and metadata[" + key + "]", err
}

// storedPolicyParams reads the policy parameters of a stored proxy request
// exactly as admission does: body, query string and account for REST, the
// tools/call arguments for MCP. A request that cannot be read is an error, and
// the caller must not send it.
func storedPolicyParams(inputs map[string]string, body []byte) (map[string]any, error) {
	if inputs["_seigo_is_mcp"] == "true" {
		var rpc struct {
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		if err := json.Unmarshal(body, &rpc); err != nil {
			return nil, fmt.Errorf("stored MCP body: %w", err)
		}
		return policy.ParamsFromJSONStrict(rpc.Params.Arguments)
	}
	query := ""
	if u, err := url.Parse(inputs["_http_url"]); err == nil {
		query = u.RawQuery // same derivation as upstreamForRun
	}
	req, err := readRESTParams(inputs["_content_type"], query, inputs[inputStripeAccount], body)
	return req.Params, err
}

// storedPolicyDeny applies the deny rules in force now to a stored request.
func storedPolicyDeny(target config.TargetConfig, inputs map[string]string, body []byte) (map[string]any, error) {
	params, err := storedPolicyParams(inputs, body)
	if err != nil {
		return nil, fmt.Errorf("%w: the stored request cannot be read: %v", policy.ErrPolicyDenied, err)
	}
	_, err = policy.EvaluateDeny(target.Policy, params)
	return params, err
}

// outcomeUnknownStatus reports whether a target's status leaves open whether
// the write happened. A 5xx, a timeout (408) and a conflict (409, for example
// with an earlier attempt under the same key) can come after the write; a
// redirect often follows a successful one; 425 and 429 ask for another attempt.
// None of them is a final failure. What may happen next depends on the
// target's effect class, as for every UNCERTAIN run.
func outcomeUnknownStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooEarly, http.StatusTooManyRequests:
		return true
	}
	return status >= 500 || status >= 300 && status < 400
}
