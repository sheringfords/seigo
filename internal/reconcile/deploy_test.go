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
			if got := tc.d.Probe(context.Background(), ProbeRequest{}); got.Verdict != tc.want {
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
	if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictConfirmedCommitted {
		t.Fatal(r)
	}
	d.ETag = "wrong"
	if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
	d.ETag = ""
	length = 13
	if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
	d.ContentLength = nil
	d.Metadata = map[string]string{"revision": "other"}
	if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictInconclusive {
		t.Fatal(r)
	}
	d.Metadata = nil
	if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictInconclusive {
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
	drivers := []Driver{&DeployDriver{URL: srv.URL, DeploymentID: "d", Client: client}, &ObjectDriver{URL: srv.URL, ETag: "e", Client: client}}
	for _, d := range drivers {
		if r := d.Probe(context.Background(), ProbeRequest{}); r.Verdict != VerdictInconclusive {
			t.Fatal(r)
		}
	}
	if redirected.Load() != 0 || client.CheckRedirect != nil {
		t.Fatal("redirect followed or client mutated")
	}
	for _, status := range []int{401, 403, 404, 429, 500} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		for _, d := range []Driver{&DeployDriver{URL: s.URL, DeploymentID: "d"}, &ObjectDriver{URL: s.URL, ETag: "e"}} {
			if d.Probe(context.Background(), ProbeRequest{}).Verdict != VerdictInconclusive {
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
