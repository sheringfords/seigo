package reconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"gopkg.in/yaml.v3"
)

func TestFromConfigStateAndGitDrivers(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEIGO_TEST_GIT_KEY", base64.StdEncoding.EncodeToString(private))
	for _, tc := range []struct{ name, raw string }{
		{"git", "driver: git\nrepository: /operator/repo\nbase_ref: HEAD\nbase_sha: " + strings.Repeat("a", 40) + "\nbranch: candidate\nverify_command: [go, test, ./...]\nsigning_key_env: SEIGO_TEST_GIT_KEY\n"},
		{"deploy", "driver: deploy\nurl: https://example.invalid/deployments/{{.deployment}}\ndeployment_id: '{{.deployment}}'\nrevision_id: '{{.revision}}'\nprovider: vercel\nprobe_inputs: [deployment, revision]\n"},
		{"object", "driver: object\nurl: https://example.invalid/objects/{{.object}}\nexpected_etag: '{{.etag}}'\ncontent_length: 12\nmetadata: {revision: '{{.revision}}'}\nprobe_inputs: [object, etag, revision]\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var rc config.ReconcileConfig
			if err := yaml.Unmarshal([]byte(tc.raw), &rc); err != nil {
				t.Fatal(err)
			}
			d, err := FromConfig(&rc)
			if err != nil {
				t.Fatal(err)
			}
			if d.Name() != tc.name {
				t.Fatalf("driver name = %s", d.Name())
			}
			inner := d.(*restrictedDriver).inner
			switch driver := inner.(type) {
			case *GitDriver:
				if driver.Repository != rc.Repository || driver.BaseSHA != rc.BaseSHA || driver.Command[0] != "go" || proof.Ed25519Public(driver.SigningKey) == nil {
					t.Fatal("git fields lost")
				}
			case *DeployDriver:
				if driver.DeploymentID != rc.DeploymentID || driver.RevisionID != rc.RevisionID || driver.Provider != "vercel" {
					t.Fatal("deploy fields lost")
				}
			case *ObjectDriver:
				if driver.ExpectedETag != rc.ExpectedETag || *driver.ContentLength != 12 || driver.Metadata["revision"] != "{{.revision}}" {
					t.Fatal("object fields lost")
				}
			default:
				t.Fatalf("unexpected concrete driver: %T", inner)
			}
		})
	}
	if d, err := FromConfig(nil); err != nil || d != nil {
		t.Fatal("nil config changed")
	}
}

func TestFromConfigStateInputsRemainRestricted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "e1")
		_, _ = w.Write([]byte(`{"id":"d1","ready":true}`))
	}))
	defer srv.Close()
	for _, name := range []string{"deploy", "object"} {
		rc := &config.ReconcileConfig{Driver: name, URL: srv.URL, DeploymentID: "{{.identity}}", ExpectedETag: "{{.identity}}"}
		identity := "d1"
		if name == "object" {
			identity = "e1"
		}
		req := ProbeRequest{Inputs: map[string]string{"identity": identity}}
		d, err := FromConfig(rc)
		if err != nil {
			t.Fatal(err)
		}
		if got := d.Probe(context.Background(), req); got.Verdict != VerdictInconclusive {
			t.Fatal("undeclared input exposed", got)
		}
		rc.ProbeInputs = []string{"identity"}
		d, err = FromConfig(rc)
		if err != nil {
			t.Fatal(err)
		}
		if got := d.Probe(context.Background(), req); got.Verdict != VerdictConfirmedCommitted {
			t.Fatal(got)
		}
	}
}

func TestFromConfigRejectsInvalidStateConfiguration(t *testing.T) {
	negative := int64(-1)
	for _, rc := range []*config.ReconcileConfig{
		{Driver: "git", Repository: "repo", Branch: "candidate", BaseSHA: "short", SigningKeyEnv: "KEY"},
		{Driver: "git", Repository: "repo", Branch: "candidate", BaseSHA: strings.Repeat("a", 40), SigningKeyEnv: "SEIGO_TEST_MISSING_KEY"},
		{Driver: "deploy", URL: "http://example.invalid", DeploymentID: "stale"},
		{Driver: "deploy", URL: "http://example.invalid", DeploymentID: "{{.action}}"},
		{Driver: "deploy", URL: "file:///private", DeploymentID: "{{.id}}"},
		{Driver: "deploy", URL: "http://example.invalid", DeploymentID: "{{.id}}", Provider: "unknown"},
		{Driver: "object", URL: "http://example.invalid"},
		{Driver: "object", URL: "http://example.invalid", ContentLength: &negative},
		{Driver: "object", URL: "http://example.invalid", Metadata: map[string]string{"bad header": "value"}},
	} {
		if _, err := FromConfig(rc); err == nil {
			t.Fatalf("invalid %s config accepted", rc.Driver)
		}
	}
}
