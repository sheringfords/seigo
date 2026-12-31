package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/diskspace"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/store"
)

// A server says that its disk gets full while its store still takes writes. The plain
// answer has no numbers, and the operator gets them.
func TestHealthSaysThatTheDiskGetsFull(t *testing.T) {
	const wanted = 800
	noDisk := errors.New("stat /var/secret-place: gone")
	for name, c := range map[string]struct {
		free    uint64
		err     error
		backend string
		off     bool
		code    int
		status  string
	}{
		"enough":                           {free: wanted, code: 200, status: "ok"},
		"low":                              {free: wanted - 1, code: 200, status: "degraded"},
		"still not full":                   {free: wanted / fullDiskPart, code: 200, status: "degraded"},
		"full":                             {free: wanted/fullDiskPart - 1, code: 503, status: "unhealthy"},
		"full, and the store is elsewhere": {free: 0, backend: "postgres", code: 200, status: "degraded"},
		"not checked":                      {free: 0, off: true, code: 200, status: "ok"},
		"not known here":                   {err: diskspace.ErrUnknown, code: 200, status: "ok"},
		"not readable":                     {err: noDisk, code: 200, status: "ok"},
	} {
		t.Run(name, func(t *testing.T) {
			opts := Options{MinFreeDisk: wanted, BackendKind: "sqlite"}
			if c.backend != "" {
				opts.BackendKind = c.backend
			}
			if c.off {
				opts.MinFreeDisk = 0
			}
			s := v07Server(t, opts)
			s.diskSpace = func(string) (diskspace.Space, error) { return diskspace.Space{Free: c.free, Total: 9000}, c.err }
			ts := httptest.NewServer(s)
			defer ts.Close()
			for _, path := range []string{"/v1/health", "/v1/health?deep=1"} {
				code, _, raw := v07Request(t, ts.Client(), ts.URL, "GET", path, "operator-test-token", nil, nil)
				var body map[string]any
				if err := json.Unmarshal(raw, &body); err != nil {
					t.Fatal(err)
				}
				if code != c.code || body["status"] != c.status || (body["reason"] == lowDiskSpace) != (c.status != "ok") {
					t.Errorf("%s: %d %s", path, code, raw)
				}
				if path == "/v1/health" {
					if strings.Contains(string(raw), "9000") || strings.Contains(string(raw), "secret-place") {
						t.Errorf("anyone can read %s", raw)
					}
					continue
				}
				disk, known := body["state_disk"].(map[string]any)
				switch {
				case c.err == nil && !c.off:
					if !known || disk["free_bytes"] != float64(c.free) || disk["size_bytes"] != 9000.0 || disk["wanted_free_bytes"] != float64(wanted) {
						t.Errorf("%s", raw)
					}
				case errors.Is(c.err, noDisk):
					if said, _ := body["state_disk"].(string); !strings.HasPrefix(said, "unknown: ") {
						t.Errorf("%s", raw)
					}
				case body["state_disk"] != nil:
					t.Errorf("%s", raw)
				}
			}
		})
	}
}

// The log and the webhook hear of a disk that gets full once, and not again for each
// file that comes and goes around the limit.
func TestTheDiskIsWatched(t *testing.T) {
	var got atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if raw, _ := io.ReadAll(r.Body); strings.Contains(string(raw), `"disk_low"`) {
			got.Add(1)
		}
	}))
	defer hook.Close()
	var log safeBuffer
	logger, err := logging.New(&log, "json")
	if err != nil {
		t.Fatal(err)
	}
	n := alert.New(hook.URL)
	s := v07Server(t, Options{MinFreeDisk: 1000, BackendKind: "sqlite", Notifier: n, Logger: logger})
	var free atomic.Uint64
	var broken atomic.Bool
	s.diskSpace = func(string) (diskspace.Space, error) {
		if broken.Load() {
			return diskspace.Space{}, errors.New("gone")
		}
		return diskspace.Space{Free: free.Load(), Total: 9000}, nil
	}
	leads := testLeadership(t, s.store)
	step := func(what string, room uint64, alerts int32, records int) {
		t.Helper()
		free.Store(room)
		before := strings.Count(log.String(), "state directory")
		for range 2 {
			if err := s.Sweep(t.Context(), leads); err != nil {
				t.Fatal(err)
			}
		}
		n.Flush(5 * time.Second)
		if wrote := strings.Count(log.String(), "state directory") - before; got.Load() != alerts || wrote != records {
			t.Errorf("%s: %d alerts, want %d, and %d records, want %d", what, got.Load(), alerts, wrote, records)
		}
	}
	step("enough", 5000, 0, 0)
	step("low", 900, 1, 1)
	step("around the limit", 1050, 1, 0)
	step("low again", 900, 1, 0)
	step("full", 10, 2, 1)
	step("low after full", 900, 2, 1)
	step("enough again", 5000, 2, 1)
	step("the second time", 900, 3, 1)
	broken.Store(true)
	step("not readable", 0, 3, 1)
}

// An event for which nothing got into the outbox has nobody who sends it later.
func TestANotificationThatCannotBeQueuedIsCounted(t *testing.T) {
	f := newFaulty(t)
	wh, err := notify.NewWebhook(f, []byte(strings.Repeat("o", 32)), []byte(strings.Repeat("i", 32)))
	if err != nil {
		t.Fatal(err)
	}
	var log safeBuffer
	logger, err := logging.New(&log, "json")
	if err != nil {
		t.Fatal(err)
	}
	s := v07Server(t, Options{Store: f, NotifyWebhook: wh, WebhookURL: "https://example.invalid/x", Logger: logger})
	failures := func() string {
		var b strings.Builder
		_ = s.metrics.Write(&b, metrics.Now{})
		for line := range strings.Lines(b.String()) {
			if v, ok := strings.CutPrefix(line, `seigo_alerts_dropped_total{channel="notification"} `); ok {
				return strings.TrimSpace(v)
			}
		}
		return "none"
	}
	w := httptest.NewRecorder()
	s.notifyEvent(t.Context(), w, "run-1", notify.ApprovalPending)
	if w.Header().Get("X-Seigo-Notify-Status") != "queued" || failures() != "0" {
		t.Fatalf("%v %s", w.Header(), failures())
	}
	gone, cancel := context.WithCancel(t.Context())
	cancel()
	w = httptest.NewRecorder()
	s.notifyEvent(gone, w, "run-2", notify.ApprovalPending)
	if w.Header().Get("X-Seigo-Notify-Status") != "prepare_failed" || failures() != "1" || !strings.Contains(log.String(), `"event_id":"run-2"`) {
		t.Fatalf("%v %s %s", w.Header(), failures(), log.String())
	}
}

// The age of the oldest UNCERTAIN run is on the clock of the server, and is left out
// when the store does not say it.
func TestOldestUncertainIsExposed(t *testing.T) {
	f := newFaulty(t)
	now := time.Date(2026, 1, 1, 0, 10, 0, 0, time.UTC)
	s := v07Server(t, Options{Store: f, Now: func() time.Time { return now }, Auth: AuthConfig{OperatorTokens: map[string]string{"operator-test-token": "supervisor"}, MetricsToken: metricsToken}})
	ts := httptest.NewServer(s)
	defer ts.Close()
	const name = "seigo_oldest_uncertain_age_seconds"
	if _, _, got := scrape(t, ts, metricsToken); got[name] != 0 || got["seigo_store_up"] != 1 {
		t.Fatalf("%v", got)
	}
	if err := f.CreateRun(t.Context(), store.RunRecord{ID: "r", ActionName: "a", IdempotencyKey: "k", InputHash: "h", State: store.StateUncertain, CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:05:00Z"}); err != nil {
		t.Fatal(err)
	}
	if _, _, got := scrape(t, ts, metricsToken); got[name] != 300 {
		t.Fatalf("%v", got)
	}
	if _, _, raw := v07Request(t, ts.Client(), ts.URL, "GET", "/v1/health?deep=1", "operator-test-token", nil, nil); !strings.Contains(string(raw), `"oldest_uncertain_seconds":300`) {
		t.Errorf("%s", raw)
	}
	f.breaks("oldest uncertain")
	if _, _, got := scrape(t, ts, metricsToken); got["seigo_store_up"] != 0 || got["seigo_open_uncertain_runs"] != 1 {
		t.Errorf("%v", got)
	} else if _, ok := got[name]; ok {
		t.Errorf("%v", got)
	}
}
