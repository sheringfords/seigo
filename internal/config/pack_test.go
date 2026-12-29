package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

// A pack driver needs the signed attestation and the key, and takes a secret only
// in a header.
func TestPackDriverConfig(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(make([]byte, 32))
	good := "pack_file: p.yaml, pack_attestation: p.json, pack_key: " + key
	v1 := func(fields string) string {
		return "version: 1\nactions: { ask: { command: x, reconcile: { driver: pack, " + fields + " } } }\n"
	}
	v2 := func(fields string) string {
		return "version: 2\ntargets:\n  pay:\n    designate: { http: { url: http://127.0.0.1:1 } }\n    probe: { pack: { " + fields + " } }\n"
	}
	for name, c := range map[string]struct{ fields, why string }{
		"good":                 {good, ""},
		"with a secret":        {good + ", timeout: 5s, secret_refs: [ { name: k, provider: env, ref: K, header: Authorization } ]", ""},
		"no attestation":       {"pack_file: p.yaml, pack_key: " + key, "pack_attestation"},
		"no pack":              {"pack_attestation: p.json, pack_key: " + key, "pack_file"},
		"no key":               {"pack_file: p.yaml, pack_attestation: p.json", "pack_key"},
		"short key":            {"pack_file: p.yaml, pack_attestation: p.json, pack_key: AAAA", "pack_key"},
		"run inputs":           {good + ", probe_inputs: [amount]", "probe_inputs"},
		"a secret in the URL":  {good + ", secret_refs: [ { name: k, provider: env, ref: K, url_var: k } ]", "only in a header"},
		"a secret in no place": {good + ", secret_refs: [ { name: k, provider: env, ref: K } ]", "secret_ref"},
	} {
		for version, text := range map[string]string{"v1": v1(c.fields), "v2": v2(c.fields)} {
			_, err := loadText(t, text)
			if c.why == "" && err != nil || c.why != "" && (err == nil || !strings.Contains(err.Error(), c.why)) {
				t.Errorf("%s, %s: %v, want %q", name, version, err, c.why)
			}
		}
	}
	// The other drivers do not take the fields of a pack in version 2.
	if _, err := loadText(t, strings.Replace(v2(good), "pack: {", "http: { url: http://x,", 1)); err == nil || !strings.Contains(err.Error(), "pack_") {
		t.Errorf("an http probe took a pack: %v", err)
	}
}
