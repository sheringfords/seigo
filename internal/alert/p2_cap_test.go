package alert

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/metrics"
)

func TestAlertMaxInFlightCap(t *testing.T) {
	release := make(chan struct{})
	var active, peak atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cur := active.Add(1)
		for {
			old := peak.Load()
			if cur <= old || peak.CompareAndSwap(old, cur) {
				break
			}
		}
		<-release
		active.Add(-1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var logs bytes.Buffer
	reg := metrics.New()
	n := &Notifier{
		URL:         srv.URL,
		Timeout:     2 * time.Second,
		MaxInFlight: 2,
		Log:         slog.New(slog.NewTextHandler(&logs, nil)),
		Metrics:     reg,
	}
	for i := 0; i < 5; i++ {
		n.Emit(Payload{Event: "uncertain", RunID: "r", State: "UNCERTAIN"})
	}
	close(release)
	n.Flush(2 * time.Second)

	if peak.Load() > 2 {
		t.Fatalf("peak concurrent webhook goroutines exceeded cap 2: got %d", peak.Load())
	}
	var out bytes.Buffer
	if err := reg.Write(&out, metrics.Now{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `seigo_alert_failures_total{channel="webhook"} 3`) ||
		!strings.Contains(out.String(), `seigo_alerts_dropped_total{channel="webhook"} 3`) {
		t.Fatalf("expected 3 dropped overflow alerts in metrics:\n%s", out.String())
	}
	if !strings.Contains(logs.String(), "too many alerts are in flight") {
		t.Fatalf("expected overflow error log, got:\n%s", logs.String())
	}
}
