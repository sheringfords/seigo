package reconcile

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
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
	MetadataKey string // defaults to seigo_key
	Timeout     time.Duration
	Client      *http.Client
}

func (d *StripeDriver) Name() string { return "stripe" }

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
	url := d.baseURL() + "/" + strings.TrimLeft(path, "/")
	req, err := http.NewRequestWithContext(ctx, method, url, body)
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

	probeURL := fmt.Sprintf("%s/v1/%s?limit=100", d.baseURL(), resource)
	httpReq, err := http.NewRequestWithContext(probeCtx, http.MethodGet, probeURL, nil)
	if err != nil {
		return ProbeResult{Verdict: VerdictInconclusive, Driver: d.Name(), Reason: err.Error(), DurationMS: time.Since(start).Milliseconds()}
	}
	if key := d.apiKey(); key != "" {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	}
	if req.IdempotencyKey != "" {
		httpReq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	}

	client := d.Client
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	resp, err := client.Do(httpReq)
	durMS := time.Since(start).Milliseconds()
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("Stripe GET %s failed: %v", probeURL, err),
			DurationMS: durMS,
		}
	}
	defer func() { _ = resp.Body.Close() }()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if readErr != nil || resp.StatusCode != http.StatusOK {
		return ProbeResult{
			Verdict: VerdictInconclusive,
			Driver:  d.Name(),
			Reason:  fmt.Sprintf("Stripe GET %s returned HTTP %d", probeURL, resp.StatusCode),
			Evidence: map[string]any{
				"resource":    resource,
				"http_status": resp.StatusCode,
			},
			DurationMS: durMS,
		}
	}

	var listResp struct {
		HasMore bool `json:"has_more"`
		Data    []struct {
			ID             string            `json:"id"`
			Status         string            `json:"status"`
			IdempotencyKey string            `json:"idempotency_key"`
			Metadata       map[string]string `json:"metadata"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &listResp); err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("decode Stripe %s list: %v", resource, err),
			DurationMS: durMS,
		}
	}

	metaKey := strings.TrimSpace(d.MetadataKey)
	if metaKey == "" {
		metaKey = "seigo_key"
	}

	for _, item := range listResp.Data {
		if (req.IdempotencyKey != "" && (item.IdempotencyKey == req.IdempotencyKey || item.Metadata[metaKey] == req.IdempotencyKey)) ||
			(req.RunID != "" && item.Metadata["seigo_run_id"] == req.RunID) {
			return ProbeResult{
				Verdict: VerdictConfirmedCommitted,
				Driver:  d.Name(),
				Reason:  fmt.Sprintf("Stripe %s object %s (status=%s) matched key %s", resource, item.ID, item.Status, req.IdempotencyKey),
				Evidence: map[string]any{
					"resource":  resource,
					"object_id": item.ID,
					"status":    item.Status,
				},
				DurationMS: durMS,
			}
		}
	}

	if listResp.HasMore {
		return ProbeResult{
			Verdict: VerdictInconclusive,
			Driver:  d.Name(),
			Reason:  fmt.Sprintf("Stripe %s list truncated (has_more=true); cannot conclusively prove absence", resource),
			Evidence: map[string]any{
				"resource": resource,
				"checked":  len(listResp.Data),
				"has_more": true,
			},
			DurationMS: durMS,
		}
	}

	return ProbeResult{
		Verdict: VerdictConfirmedAbsent,
		Driver:  d.Name(),
		Reason:  fmt.Sprintf("Stripe %s list (%d items, has_more=false) contains no object matching %s", resource, len(listResp.Data), req.IdempotencyKey),
		Evidence: map[string]any{
			"resource": resource,
			"checked":  len(listResp.Data),
		},
		DurationMS: durMS,
	}
}
