package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestIdentityFor(t *testing.T) {
	cfg, _, err := parse("seigo.yaml", []byte(`version: 2
targets:
  pay:
    designate: {http: {url: "https://pay.example.com", write_tools: [refund, note]}}
    allow: ["POST /refunds", "POST /refunds/*", "POST /notes"]
    effect_identity: [customer_id, invoice.id]
    effect_identity_window: 2h
    tool_effect_identity: {note: []}
    route_effect_identity: {"POST /refunds/*": [invoice_id], "POST /refunds/main": [batch], "POST /notes": []}
`))
	if err != nil {
		t.Fatal(err)
	}
	tgt := cfg.Targets["pay"]
	for _, c := range []struct {
		tool, method, path string
		want               []string
	}{
		{"refund", "", "", []string{"customer_id", "invoice.id"}},
		{"note", "", "", nil},
		{"", "POST", "/refunds", []string{"customer_id", "invoice.id"}},
		{"", "POST", "/refunds/7", []string{"invoice_id"}},
		{"", "POST", "/refunds/main", []string{"batch"}},
		{"", "PUT", "/refunds/main", []string{"customer_id", "invoice.id"}},
		{"", "POST", "/notes", nil},
	} {
		if got := tgt.IdentityFor(c.tool, c.method, c.path); !slices.Equal(got.Fields, c.want) || got.Window != 2*time.Hour {
			t.Errorf("%+v: %+v", c, got)
		}
	}
	if got := (Action{EffectIdentity: IdentityFields{"id"}}).Identity(); got.Window != DefaultIdentityWindow {
		t.Errorf("the default window is %s", got.Window)
	}
}

func TestMoneyAndIdentitySettingsAreChecked(t *testing.T) {
	for more, want := range map[string]string{
		"effect_identity: [\"\"]":                                       "no name of a parameter",
		"effect_identity: [a b]":                                        "no name of a parameter",
		"effect_identity: [a, a]":                                       "twice",
		"effect_identity: [a]\n    effect_identity_window: 0s":          "positive duration",
		"effect_identity: [a]\n    effect_identity_window: soon":        "positive duration",
		"effect_identity_window: 1h":                                    "no use",
		"tool_effect_identity: {\"\": [a]}":                             "may not be called",
		"route_effect_identity: {\"GET /x\": [a]}":                      "METHOD /path",
		"policy: {default: allow, currency: EURO}":                      "currency",
		"policy: {default: allow, currency_field: c}":                   "no use without currency",
		"policy: {default: allow, currency: usd, deny_if: [\"a > x\"]}": "a > x",
		"policy: {default: allow, currency: usd, deny_if: [\"a > 9007199254740993.01\"]}\n    effect_identity: [a.b]": "",
	} {
		_, _, err := parse("seigo.yaml", []byte("version: 1\ntargets:\n  shop:\n    base_url: https://x.example.com\n    "+more+"\n"))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", more, err, want)
		}
	}
}

// What may be pruned is older than every window that still counts a run.
func TestLongestWindow(t *testing.T) {
	const day = 24 * time.Hour
	policy := func(w string) *PolicyConfig { return &PolicyConfig{Window: w} }
	for name, c := range map[string]struct {
		cfg  Config
		want time.Duration
	}{
		"nothing":             {Config{}, DefaultIdentityWindow},
		"shorter":             {Config{Targets: map[string]TargetConfig{"t": {EffectIdentityWindow: "1h"}}}, DefaultIdentityWindow},
		"breaker":             {Config{CircuitBreaker: policy("960h")}, 40 * day},
		"action identity":     {Config{Actions: map[string]Action{"a": {EffectIdentityWindow: "984h"}}}, 41 * day},
		"action retention":    {Config{Actions: map[string]Action{"a": {DedupeRetention: "1008h"}}}, 42 * day},
		"action policy":       {Config{Actions: map[string]Action{"a": {Policy: policy("1032h")}}}, 43 * day},
		"target identity":     {Config{Targets: map[string]TargetConfig{"t": {EffectIdentityWindow: "1056h"}}}, 44 * day},
		"target retention":    {Config{Targets: map[string]TargetConfig{"t": {DedupeRetention: "1080h"}}}, 45 * day},
		"retention of a tool": {Config{Targets: map[string]TargetConfig{"t": {ToolDedupeRetention: map[string]string{"x": "1104h"}}}}, 46 * day},
		"target policy":       {Config{Targets: map[string]TargetConfig{"t": {Policy: policy("1128h")}}}, 47 * day},
	} {
		if got := c.cfg.LongestWindow(); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}
