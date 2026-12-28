package reconcile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// StripeDriver injects Idempotency-Key on dispatch and probes Stripe-compatible
// REST endpoints (/v1/refunds, /v1/charges, /v1/payment_intents) on uncertain
// outcomes to determine whether a write actually landed.
type StripeDriver struct {
	BaseURL     string // defaults to https://api.stripe.com
	APIKey      string
	APIKeyEnv   string // defaults to STRIPE_API_KEY
	Resource    string // refunds | charges | payment_intents
	MetadataKey string // defaults to seigo_key; see StampStripe
	Timeout     time.Duration
	Client      *http.Client
}

const stripeName = "stripe"

func (d *StripeDriver) Name() string { return stripeName }

// StripeFacts is what a dispatch sent to Stripe beyond the caller's request.
type StripeFacts struct {
	Stamp   string // the metadata key that holds the operation key, if one was written
	Account string // the connected account that the call named
}

// The server-owned inputs of a run in which StripeFacts are kept.
const (
	inputStripeStamp   = "_http_stripe_stamp"
	inputStripeProbeOn = "_http_stripe_probe_account"
)

// Record keeps f with a run.
func (f StripeFacts) Record(inputs map[string]string) {
	if f.Stamp != "" {
		inputs[inputStripeStamp] = f.Stamp
	}
	if f.Account != "" {
		inputs[inputStripeProbeOn] = f.Account
	}
}

// StripeStampOf returns the stamp that a run was admitted with.
func StripeStampOf(inputs map[string]string) string { return inputs[inputStripeStamp] }

func (d *StripeDriver) apiKey() string {
	if s := strings.TrimSpace(d.APIKey); s != "" {
		return s
	}
	envName := strings.TrimSpace(d.APIKeyEnv)
	if envName == "" {
		envName = "STRIPE_API_KEY"
	}
	return strings.TrimSpace(os.Getenv(envName))
}

func (d *StripeDriver) baseURL() string {
	b := strings.TrimRight(strings.TrimSpace(d.BaseURL), "/")
	if b == "" {
		return "https://api.stripe.com"
	}
	return b
}

// NewDispatchRequest builds a Stripe API request with Authorization and Idempotency-Key headers.
func (d *StripeDriver) NewDispatchRequest(ctx context.Context, method, path string, body io.Reader, idempotencyKey string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, d.baseURL()+"/"+strings.TrimLeft(path, "/"), body)
	if err != nil {
		return nil, err
	}
	if key := d.apiKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if strings.TrimSpace(idempotencyKey) != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	return req, nil
}

func (d *StripeDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resource := strings.Trim(strings.TrimSpace(d.Resource), "/")
	switch resource {
	case "refunds", "charges", "payment_intents":
	default:
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("unsupported stripe resource %q (expected refunds, charges, or payment_intents)", d.Resource),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	metaKey := StripeMetadataKey(d.MetadataKey)
	facts := factsFor[StripeFacts](req.Facts, stripeName)
	client := probeClient(d.Client, timeout)
	evidence := map[string]any{"resource": resource}
	result := func(v Verdict, reason string) ProbeResult {
		return ProbeResult{Verdict: v, Driver: d.Name(), Reason: reason, Evidence: evidence, DurationMS: time.Since(start).Milliseconds()}
	}

	query := url.Values{"limit": {"100"}}
	if since, ok := req.notBefore(); ok {
		query.Set("created[gte]", strconv.FormatInt(since.Unix(), 10))
	}
	checked := 0
	for range maxStripePages {
		page, err := d.list(probeCtx, client, resource, query, facts.Account)
		if err != nil {
			return result(VerdictInconclusive, err.Error())
		}
		for _, item := range page.Data {
			if (req.IdempotencyKey != "" && (item.IdempotencyKey == req.IdempotencyKey || item.Metadata[metaKey] == req.IdempotencyKey)) ||
				(req.RunID != "" && item.Metadata[stripeRunIDKey] == req.RunID) {
				evidence["object_id"], evidence["status"] = item.ID, item.Status
				return result(VerdictConfirmedCommitted, fmt.Sprintf("Stripe %s object %s (status=%s) matched key %s", resource, item.ID, item.Status, req.IdempotencyKey))
			}
		}
		checked += len(page.Data)
		evidence["checked"] = checked
		if page.HasMore == nil {
			return result(VerdictInconclusive, fmt.Sprintf("Stripe %s list does not say whether it is complete", resource))
		}
		if !*page.HasMore {
			// Without a stamp of its own the object could be in the list and not
			// be recognised: that nothing matches proves nothing.
			if facts.Stamp == "" || facts.Stamp != metaKey || req.IdempotencyKey == "" {
				return result(VerdictInconclusive, fmt.Sprintf("no Stripe %s object matches, but the call was not sent with metadata[%s], so its object could not be recognised", resource, metaKey))
			}
			return result(VerdictConfirmedAbsent, fmt.Sprintf("Stripe %s list (%d items, complete) contains no object with metadata[%s]=%s", resource, checked, metaKey, req.IdempotencyKey))
		}
		last := ""
		if n := len(page.Data); n > 0 {
			last = page.Data[n-1].ID
		}
		if last == "" || last == query.Get("starting_after") {
			break
		}
		query.Set("starting_after", last)
	}
	evidence["has_more"] = true
	return result(VerdictInconclusive, fmt.Sprintf("Stripe %s list truncated (has_more=true); cannot conclusively prove absence", resource))
}

const (
	maxStripePages = 20
	maxStripePage  = 8 << 20
	stripeRunIDKey = "seigo_run_id"
)

type stripeList struct {
	HasMore *bool `json:"has_more"`
	Data    []struct {
		ID             string            `json:"id"`
		Status         string            `json:"status"`
		IdempotencyKey string            `json:"idempotency_key"`
		Metadata       map[string]string `json:"metadata"`
	} `json:"data"`
}

func (d *StripeDriver) list(ctx context.Context, client *http.Client, resource string, query url.Values, account string) (*stripeList, error) {
	probeURL := fmt.Sprintf("%s/v1/%s?%s", d.baseURL(), resource, query.Encode())
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return nil, err
	}
	if key := d.apiKey(); key != "" {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	}
	if account != "" {
		httpReq.Header.Set("Stripe-Account", account)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("Stripe GET %s failed: %v", probeURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStripePage+1))
	if err != nil || len(body) > maxStripePage || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("Stripe GET %s returned HTTP %d or an unreadable body", probeURL, resp.StatusCode)
	}
	var page stripeList
	if err := json.Unmarshal(body, &page); err != nil {
		return nil, fmt.Errorf("decode Stripe %s list: %v", resource, err)
	}
	return &page, nil
}

// StripeMetadataKey is the metadata key that holds the operation key.
func StripeMetadataKey(configured string) string {
	if k := strings.TrimSpace(configured); k != "" {
		return k
	}
	return "seigo_key"
}

// StripeStampKeys are the metadata keys that StampStripe writes.
func StripeStampKeys(metadataKey string) []string { return []string{metadataKey, stripeRunIDKey} }

// StampsStripeCall reports whether a request creates an object of the resource
// that a probe lists. Another call must not be stamped: the probe would look for
// it in the wrong list.
func StampsStripeCall(method, path, resource string) bool {
	return method == http.MethodPost && path == "/v1/"+strings.Trim(strings.TrimSpace(resource), "/")
}

// StampStripe adds the operation key and the run ID to the metadata of a create
// call, so that a probe can recognise the object. The result depends only on
// the arguments: a retry sends the same bytes, as Stripe requires for one
// idempotency key.
func StampStripe(body []byte, form bool, metadataKey, operationKey, runID string) ([]byte, error) {
	if form {
		stamp := url.Values{}
		stamp.Set("metadata["+metadataKey+"]", operationKey)
		stamp.Set("metadata["+stripeRunIDKey+"]", runID)
		if len(bytes.TrimSpace(body)) == 0 {
			return []byte(stamp.Encode()), nil
		}
		return append(append(bytes.Clone(body), '&'), stamp.Encode()...), nil
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(body, &doc); err != nil || doc == nil {
		return nil, errors.New("the body is not a JSON object")
	}
	meta := map[string]json.RawMessage{}
	if raw, ok := doc["metadata"]; ok {
		if err := json.Unmarshal(raw, &meta); err != nil || meta == nil {
			return nil, errors.New("metadata is not an object")
		}
	}
	for k, v := range map[string]string{metadataKey: operationKey, stripeRunIDKey: runID} {
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		meta[k] = raw
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}
	doc["metadata"] = raw
	return json.Marshal(doc)
}
