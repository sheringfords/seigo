package config

import (
	"testing"
)

func TestValidateObjectReconcileRequiresRunBoundConstraint(t *testing.T) {
	length := int64(128)
	baseAction := func(rc *ReconcileConfig) *Config {
		return &Config{
			Version: 1,
			Actions: map[string]Action{
				"upload": {
					Command:   "echo ok",
					Reconcile: rc,
				},
			},
		}
	}

	// Reject static ETag, static metadata, action-only template, and content_length-only.
	for _, tc := range []struct {
		name string
		rc   *ReconcileConfig
	}{
		{"static-etag", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj", ExpectedETag: `"static-1"`}},
		{"static-metadata", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj", Metadata: map[string]string{"rev": "v1"}}},
		{"content-length-only", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj", ContentLength: &length}},
		{"action-only-etag", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj", ExpectedETag: `"{{.action}}"`}},
		{"empty-constraints", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj"}},
	} {
		t.Run("reject-"+tc.name, func(t *testing.T) {
			if err := baseAction(tc.rc).Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}

	// Accept run-bound expected_etag or run-bound metadata (with optional content_length).
	for _, tc := range []struct {
		name string
		rc   *ReconcileConfig
	}{
		{"run-bound-etag", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj", ExpectedETag: `"{{.run_id}}"`}},
		{"run-bound-metadata", &ReconcileConfig{Driver: "object", URL: "https://storage.example.com/obj", Metadata: map[string]string{"revision": "{{.revision}}"}, ContentLength: &length}},
	} {
		t.Run("accept-"+tc.name, func(t *testing.T) {
			if err := baseAction(tc.rc).Validate(); err != nil {
				t.Fatalf("unexpected validation error for %s: %v", tc.name, err)
			}
		})
	}
}
