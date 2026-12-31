package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What an operator watches, on the real program: the disk, the runs whose outcome is
// unknown, and the alerts that did not arrive.
func TestServeShowsWhatNeedsAnOperator(t *testing.T) {
	refuses := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer refuses.Close()
	s := newSite(t)
	s.seigo(2, "serve", "--min-free-disk-mib", "1099511627777")
	s.flags = append(s.flags, "--webhook", refuses.URL+"/hook-password", "--anchor-url", "https://127.0.0.1:1/x", "--anchor-interval", "1s", "--min-free-disk-mib", "0")
	s.start()
	if code, _, raw := s.http("GET", "/v1/health", "", "", ""); code != 200 || !strings.Contains(string(raw), `"ok"`) {
		t.Errorf("%d %s", code, raw)
	}
	s.lose.Store(true)
	if _, state := s.pay("k-lost", 2); state != "UNCERTAIN" {
		t.Fatal(state)
	}
	want := []string{"seigo_open_uncertain_runs 1\n", `seigo_alert_failures_total{channel="webhook"} 1` + "\n", `seigo_alerts_dropped_total{channel="webhook"} 1` + "\n"}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		_, _, raw := s.http("GET", "/metrics", "o-token", "", "")
		text, missing := string(raw), ""
		for _, line := range want {
			if !strings.Contains(text, line) {
				missing += line
			}
		}
		if strings.Contains(text, `seigo_alert_failures_total{channel="anchor"} 0`) || strings.Contains(text, "seigo_oldest_uncertain_age_seconds 0.0\n") || strings.Contains(text, "seigo_state_disk") {
			missing += "anchor, age or disk"
		}
		if missing == "" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("missing %s in\n%s", missing, text)
		}
	}
	s.stop()

	// A petabyte is not there, so the server says that its disk is full.
	s.flags = []string{"--min-free-disk-mib", "1000000000"}
	s.start()
	defer s.stop()
	if code, _, raw := s.http("GET", "/v1/health", "", "", ""); code != 503 || !strings.Contains(string(raw), "low_disk_space") || strings.Contains(string(raw), filepath.Base(s.dir)) {
		t.Errorf("%d %s", code, raw)
	}
	if _, _, raw := s.http("GET", "/metrics", "o-token", "", ""); !strings.Contains(string(raw), "\nseigo_state_disk_free_bytes ") {
		t.Errorf("%s", raw)
	}
}
