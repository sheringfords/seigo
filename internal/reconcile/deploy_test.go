package reconcile

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeployProviders(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		d          DeployDriver
		want       Verdict
	}{
		{"http", `{"id":"d1","revision":"r1","ready":true}`, DeployDriver{DeploymentID: "d1", RevisionID: "r1"}, VerdictConfirmedCommitted},
		{"wrong-id", `{"id":"other","ready":true}`, DeployDriver{DeploymentID: "d1"}, VerdictInconclusive},
		{"pending", `{"id":"d1","ready":false}`, DeployDriver{DeploymentID: "d1"}, VerdictInconclusive},
		{"numeric-ready", `{"id":"d1","ready":1}`, DeployDriver{DeploymentID: "d1", ReadyValue: 1}, VerdictConfirmedCommitted},
		{"wrong-type", `{"id":"d1","ready":"true"}`, DeployDriver{DeploymentID: "d1"}, VerdictInconclusive},
		{"duplicate", `{"id":"other","id":"d1","ready":true}`, DeployDriver{DeploymentID: "d1"}, VerdictInconclusive},
		{"missing-id", `{"ready":true}`, DeployDriver{}, VerdictInconclusive},
		{"vercel", `{"id":"d1","readyState":"READY"}`, DeployDriver{Provider: "vercel", DeploymentID: "d1"}, VerdictConfirmedCommitted},
		{"fly", `{"id":"d1","version":"r1","state":"started"}`, DeployDriver{Provider: "fly", DeploymentID: "d1", RevisionID: "r1"}, VerdictConfirmedCommitted},
		{"k8s", `{"metadata":{"uid":"d1","generation":3,"annotations":{"deployment.kubernetes.io/revision":"7"}},"spec":{"replicas":2},"status":{"observedGeneration":3,"replicas":2,"updatedReplicas":2,"availableReplicas":2}}`, DeployDriver{Provider: "k8s", DeploymentID: "d1", RevisionID: "7"}, VerdictConfirmedCommitted},
		{"k8s-old", `{"metadata":{"uid":"d1","generation":3},"spec":{"replicas":2},"status":{"observedGeneration":2,"replicas":2,"updatedReplicas":2,"availableReplicas":2}}`, DeployDriver{Provider: "k8s", DeploymentID: "d1"}, VerdictInconclusive},
		{"oversize", strings.Repeat("x", maxProbeBodyBytes+1), DeployDriver{DeploymentID: "d1"}, VerdictInconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					t.Error("mutation")
				}
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			tc.d.URL = srv.URL
			req := ProbeRequest{Inputs: map[string]string{"deployment": tc.d.DeploymentID, "revision": tc.d.RevisionID}}
			if tc.d.DeploymentID != "" {
				tc.d.DeploymentID = "{{.deployment}}"
			}
			if tc.d.RevisionID != "" {
				tc.d.RevisionID = "{{.revision}}"
			}
			if got := tc.d.Probe(context.Background(), req); got.Verdict != tc.want {
				t.Fatal(got)
			}
		})
	}
}
func TestObjectState(t *testing.T) {
	length := int64(12)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "HEAD" {
			t.Error("not HEAD")
		}
		w.Header().Set("ETag", `"opaque-2"`)
		w.Header().Set("Content-Length", "12")
		w.Header().Set("x-amz-meta-revision", "r1")
	}))
	defer srv.Close()
	d := ObjectDriver{URL: srv.URL, ETag: `"opaque-2"`, ContentLength: &length, Metadata: map[string]string{"revision": "r1"}}
	if r := d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}); r.Verdict != VerdictConfirmedCommitted {
		t.Fatal(r)
	}
	d.ETag = "wrong"
	if r := d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
	d.ETag = ""
	length = 13
	if r := d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
	d.ContentLength = nil
	d.Metadata = map[string]string{"revision": "other"}
	if r := d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
	d.Metadata = nil
	if r := d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
}
func TestStateProbesFailClosed(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
	defer target.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer srv.Close()
	client := &http.Client{}
	drivers := []Driver{&DeployDriver{URL: srv.URL, DeploymentID: "{{.run_id}}", Client: client}, &ObjectDriver{URL: srv.URL, ETag: "e", Client: client}}
	for _, d := range drivers {
		if r := d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}); r.Verdict != VerdictInconclusive {
			t.Fatal(r)
		}
	}
	if redirected.Load() != 0 || client.CheckRedirect != nil {
		t.Fatal("redirect followed or client mutated")
	}
	for _, status := range []int{401, 403, 404, 429, 500} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		for _, d := range []Driver{&DeployDriver{URL: s.URL, DeploymentID: "{{.run_id}}"}, &ObjectDriver{URL: s.URL, ETag: "e"}} {
			if d.Probe(context.Background(), ProbeRequest{RunID: "run-1"}).Verdict != VerdictInconclusive {
				t.Fatal(status)
			}
		}
		s.Close()
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, d := range drivers {
		if d.Probe(canceled, ProbeRequest{Timeout: time.Millisecond}).Verdict != VerdictInconclusive {
			t.Fatal("canceled confirmed")
		}
	}
}

func TestDeploymentIdentitiesAreRunBound(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"id":"deployment-2","revision":"revision-2","ready":true}`))
	}))
	defer srv.Close()
	for _, tc := range []struct {
		name, id, revision string
		inputs             map[string]string
		want               Verdict
	}{
		{"stale-static", "deployment-2", "revision-2", map[string]string{"deployment": "deployment-3"}, VerdictInconclusive},
		{"wrong-run", "{{.deployment}}", "{{.revision}}", map[string]string{"deployment": "deployment-1", "revision": "revision-1"}, VerdictInconclusive},
		{"this-run", "{{.deployment}}", "{{.revision}}", map[string]string{"deployment": "deployment-2", "revision": "revision-2"}, VerdictConfirmedCommitted},
		{"revision-only", "", "{{.revision}}", map[string]string{"revision": "revision-2"}, VerdictConfirmedCommitted},
		{"missing", "{{.deployment}}", "", nil, VerdictInconclusive},
		{"missing-revision", "{{.deployment}}", "{{.revision}}", map[string]string{"deployment": "deployment-2"}, VerdictInconclusive},
		{"empty", "{{.deployment}}", "", map[string]string{"deployment": ""}, VerdictInconclusive},
		{"unsafe", "{{.deployment}}", "", map[string]string{"deployment": "../deployment-2"}, VerdictInconclusive},
		{"static-action", "{{.action}}", "", nil, VerdictInconclusive},
		{"constant-template", `{{"deployment-2"}}`, "", nil, VerdictInconclusive},
		{"broken-template", "{{.deployment", "{{.revision}}", map[string]string{"revision": "revision-2"}, VerdictInconclusive},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &DeployDriver{URL: srv.URL, DeploymentID: tc.id, RevisionID: tc.revision}
			if got := d.Probe(context.Background(), ProbeRequest{ActionName: "deployment-2", Inputs: tc.inputs}); got.Verdict != tc.want {
				t.Fatal(got)
			}
		})
	}
	if calls.Load() != 3 {
		t.Fatalf("invalid identities contacted upstream: %d calls", calls.Load())
	}
}

func TestObjectExpectedETagPerRun(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "HEAD" {
			t.Error("object probe mutated state")
		}
		w.Header().Set("ETag", `"etag-2"`)
		w.Header().Set("x-amz-meta-revision", "revision-2")
	}))
	defer srv.Close()
	d := &ObjectDriver{URL: srv.URL, ExpectedETag: `"{{.etag}}"`, Metadata: map[string]string{"revision": "{{.revision}}"}}
	for _, tc := range []struct {
		etag, revision string
		want           Verdict
	}{
		{"etag-1", "revision-2", VerdictInconclusive},
		{"etag-2", "revision-2", VerdictConfirmedCommitted},
		{"etag-2", "revision-1", VerdictInconclusive},
		{"", "revision-2", VerdictInconclusive},
		{"../etag-2", "revision-2", VerdictInconclusive},
	} {
		if got := d.Probe(context.Background(), ProbeRequest{Inputs: map[string]string{"etag": tc.etag, "revision": tc.revision}}); got.Verdict != tc.want {
			t.Fatal(got)
		}
	}
	if got := d.Probe(context.Background(), ProbeRequest{}); got.Verdict != VerdictInconclusive {
		t.Fatal(got)
	}
	if calls.Load() != 3 {
		t.Fatalf("invalid object identities contacted upstream: %d calls", calls.Load())
	}
}
