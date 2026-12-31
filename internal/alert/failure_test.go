package alert_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
)

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

const secretPath = "/services/T000/B000/hook-password"

// Each way in which an alert can get lost is one record of the log and one count, and
// neither has the URL, whose path is the password of a chat webhook.
func TestEveryLostAlertIsLoggedAndCounted(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	mux := http.NewServeMux()
	mux.HandleFunc("/ok/", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/refused/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	mux.HandleFunc("/moved/", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok/", http.StatusFound) })
	mux.HandleFunc("/moved-with-body/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok/", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/silent/", func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	gone := httptest.NewServer(nil)
	gone.Close()

	for name, c := range map[string]struct{ url, says string }{
		"delivered":                    {srv.URL + "/ok", ""},
		"a redirect that keeps it":     {srv.URL + "/moved-with-body", ""},
		"a refusal":                    {srv.URL + "/refused", "status 500"},
		"a redirect that loses it":     {srv.URL + "/moved", "status 302"},
		"no answer":                    {srv.URL + "/silent", "did not answer in time"},
		"nobody there":                 {gone.URL, "connection refused"},
		"a host that nobody knows":     {"http://nowhere.invalid", "the host of the webhook was not found"},
		"a URL that cannot be read":    {"http://%zz", "the webhook URL cannot be used"},
		"a scheme that nobody can use": {"ftp://example.invalid", "the request to the webhook failed"},
	} {
		t.Run(name, func(t *testing.T) {
			var log lockedBuffer
			logger, err := logging.New(&log, "json")
			if err != nil {
				t.Fatal(err)
			}
			n := alert.New(c.url + secretPath)
			n.Log, n.Metrics = logger, metrics.New()
			if name == "no answer" {
				n.Timeout = 50 * time.Millisecond
			}
			n.Emit(alert.Payload{Event: "uncertain", RunID: "run-1", ActionName: "pay", State: "UNCERTAIN"})
			n.Flush(10 * time.Second)
			var b strings.Builder
			if err := n.Metrics.Write(&b, metrics.Now{}); err != nil {
				t.Fatal(err)
			}
			want, records := "0", strings.Count(log.String(), "\n")
			if c.says != "" {
				want = "1"
			}
			for _, series := range []string{"failures", "dropped"} {
				if family := map[string]string{"failures": "seigo_alert_failures", "dropped": "seigo_alerts_dropped"}[series]; !strings.Contains(b.String(), family+`_total{channel="webhook"} `+want+"\n") {
					t.Errorf("%s is not %s", family, want)
				}
			}
			if c.says == "" {
				if records != 0 {
					t.Error(log.String())
				}
				return
			}
			var rec struct {
				Level, Error, Event string
				RunID               string `json:"run_id"`
			}
			if err := json.Unmarshal([]byte(log.String()), &rec); err != nil || records != 1 {
				t.Fatalf("%d records: %s", records, log.String())
			}
			if rec.Level != "ERROR" || rec.RunID != "run-1" || rec.Event != "uncertain" || !strings.Contains(rec.Error, c.says) {
				t.Errorf("%+v, want %q", rec, c.says)
			}
			if strings.Contains(log.String(), "hook-password") {
				t.Errorf("the log has the URL: %s", log.String())
			}
		})
	}
}

// A process that ends while an alert is on its way says so.
func TestFlushSaysWhatItGivesUp(t *testing.T) {
	hang, ended := make(chan struct{}), make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-hang
		w.WriteHeader(http.StatusInternalServerError)
		ended <- struct{}{}
	}))
	defer srv.Close()
	var log lockedBuffer
	logger, err := logging.New(&log, "json")
	if err != nil {
		t.Fatal(err)
	}
	n := alert.New(srv.URL)
	n.Log, n.Metrics = logger, metrics.New()
	n.Timeout, n.Client = time.Minute, &http.Client{}
	n.Emit(alert.Payload{Event: "uncertain", RunID: "run-1"})
	n.Emit(alert.Payload{Event: "uncertain", RunID: "run-2"})
	check := func(when string) {
		t.Helper()
		text := log.String()
		if strings.Count(text, "\n") != 2 || strings.Count(text, `"level":"ERROR"`) != 2 || strings.Count(text, "the process ended before") != 2 ||
			!strings.Contains(text, "run-1") || !strings.Contains(text, "run-2") {
			t.Errorf("%s: %s", when, text)
		}
		var b strings.Builder
		if err := n.Metrics.Write(&b, metrics.Now{}); err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{`seigo_alert_failures_total{channel="webhook"} 2`, `seigo_alerts_dropped_total{channel="webhook"} 2`} {
			if !strings.Contains(b.String(), line+"\n") {
				t.Errorf("%s: no %s", when, line)
			}
		}
	}
	n.Flush(100 * time.Millisecond)
	check("after the flush")
	n.Flush(time.Millisecond)
	check("after another flush")

	// Their answers come after all, and are failures of the same alerts.
	close(hang)
	<-ended
	<-ended
	n.Flush(10 * time.Second)
	check("after the answers")
}
