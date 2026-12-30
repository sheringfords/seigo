package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// samples are measurements and nothing else: no key, run, caller or address ever
// goes in, so a report can be passed on.
type samples struct {
	mu sync.Mutex
	v  []int64
}

func (s *samples) add(v int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.v = append(s.v, v)
}

// quantile returns the smallest sample that q of all samples do not exceed.
func (s *samples) quantile(q float64) int64 {
	slices.Sort(s.v)
	return s.v[max(0, min(len(s.v)-1, int(float64(len(s.v))*q+0.999999)-1))]
}

// histogram has a line for each power of two.
func (s *samples) histogram(unit func(int64) string) string {
	var counts [65]int
	for _, v := range s.v {
		counts[bits.Len64(uint64(max(v, 0)))]++
	}
	var b strings.Builder
	for i, n := range counts {
		if n > 0 {
			fmt.Fprintf(&b, "\n  < %-10s %6d %s", unit(1<<i), n, strings.Repeat("#", 1+50*n/len(s.v)))
		}
	}
	return b.String()
}

// report gives the percentiles that there are enough samples for.
func (s *samples) report(b *testing.B, name, unit string, scale float64, format func(int64) string) {
	if len(s.v) == 0 {
		return
	}
	for _, q := range []struct {
		name  string
		q     float64
		least int
	}{{"p50", 0.5, 1}, {"p95", 0.95, 20}, {"p99", 0.99, 100}, {"p99.9", 0.999, 1000}} {
		if len(s.v) >= q.least {
			b.ReportMetric(float64(s.quantile(q.q))/scale, q.name+"-"+name+"-"+unit)
		}
	}
	if testing.Verbose() {
		b.Logf("%s, %d samples%s", name, len(s.v), s.histogram(format))
	}
}

func durations(v int64) string { return time.Duration(v).Round(time.Microsecond).String() }
func sizes(v int64) string     { return strconv.FormatInt(v>>10, 10) + "KiB" }

func TestSamples(t *testing.T) {
	var s samples
	for i := range int64(1000) {
		s.add(1000 - i)
	}
	for q, want := range map[float64]int64{0.5: 500, 0.95: 950, 0.99: 990, 0.999: 999, 1: 1000} {
		if got := s.quantile(q); got != want {
			t.Errorf("quantile %v = %d, want %d", q, got, want)
		}
	}
	if h := s.histogram(func(v int64) string { return fmt.Sprint(v) }); !strings.Contains(h, "< 1024          489 #") || strings.Count(h, "\n") != 10 {
		t.Errorf("histogram%s", h)
	}
}

// distantConn delivers what it reads no sooner than a round trip after the last write.
// The delay is behind the read, because a client may read before it writes.
type distantConn struct {
	net.Conn
	rtt   time.Duration
	asked atomic.Int64
}

func (c *distantConn) Write(p []byte) (int, error) {
	c.asked.Store(time.Now().UnixNano())
	return c.Conn.Write(p)
}

func (c *distantConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	time.Sleep(time.Until(time.Unix(0, c.asked.Load()).Add(c.rtt)))
	return n, err
}

type benchGate struct {
	*Server
	store store.Backend
}

// benchKeys counts the operation keys of all gates: some share a store.
var benchKeys int

// newBenchGate is a server before a target on loopback, or before one with TLS that
// is rtt away.
func newBenchGate(b *testing.B, st store.Backend, rtt time.Duration) *benchGate {
	b.Helper()
	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	up := httptest.NewUnstartedServer(answer)
	dir := b.TempDir()
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		b.Fatal(err)
	}
	opts := Options{Store: st, Identity: id, StateDir: dir, WorkDir: dir, Warnings: io.Discard,
		Auth: AuthConfig{AgentTokens: map[string]string{"token": "agent"}}}
	client := func(reuse bool) *http.Client {
		tr := &http.Transport{DisableKeepAlives: !reuse, TLSClientConfig: up.Client().Transport.(*http.Transport).TLSClientConfig,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				time.Sleep(rtt)
				c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
				return &distantConn{Conn: c, rtt: rtt}, err
			}}
		b.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr}
	}
	if rtt > 0 {
		up.StartTLS()
		opts.HTTPClient = client(false)
	} else {
		up.Start()
	}
	b.Cleanup(up.Close)
	opts.Config = &config.Config{Version: 1, Targets: map[string]config.TargetConfig{"bank": {BaseURL: up.URL,
		Policy: &config.PolicyConfig{Default: config.DefaultAllow}, KeepAliveReads: []string{"GET /listed"}}}}
	if err := opts.Config.Validate(); err != nil {
		b.Fatal(err)
	}
	g := &benchGate{Server: New(opts), store: st}
	if rtt > 0 {
		g.readClient = client(true)
	}
	return g
}

// next returns a request that has not been sent before. Not for concurrent use.
func (g *benchGate) next(method, path string) func() error {
	benchKeys++
	r := httptest.NewRequest(method, "/proxy/bank"+path, strings.NewReader(`{"amount":100}`))
	r.Header.Set("Authorization", "Bearer token")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Seigo-Key", "bench-"+strconv.Itoa(benchKeys))
	return func() error {
		w := httptest.NewRecorder()
		testintent.Add(r)
		g.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			return fmt.Errorf("status %d", w.Code)
		}
		if w.Header().Get("X-Seigo-Deduplicated") != "" {
			return errors.New("the call was answered from the store and not sent")
		}
		return nil
	}
}

func eachBenchStore(b *testing.B, bench func(b *testing.B, st store.Backend)) {
	b.Run("sqlite", func(b *testing.B) {
		st, err := store.Open(b.TempDir())
		if err != nil {
			b.Fatal(err)
		}
		defer st.Close()
		bench(b, st)
	})
	b.Run("postgres", func(b *testing.B) {
		st, err := store.OpenPostgres(context.Background(), store.TestPostgres(b))
		if err != nil {
			b.Fatal(err)
		}
		defer st.Close()
		bench(b, st)
	})
}

// BenchmarkGateLatency sends requests at a fixed rate, whether or not the earlier
// ones are answered, and counts each from the moment when it was due. A closed loop
// would send less while the server is slow and hide it (coordinated omission).
// Beside it, a sampler asks every 5 ms how long a transaction waits for its turn.
// Use -benchtime=2000x for a p99.9, and -v for the histograms.
func BenchmarkGateLatency(b *testing.B) {
	const interval = 100 * time.Millisecond
	eachBenchStore(b, func(b *testing.B, st store.Backend) {
		for _, link := range []struct {
			name string
			rtt  time.Duration
		}{{"loopback", 0}, {"tls-rtt=10ms", 10 * time.Millisecond}} {
			g := newBenchGate(b, st, link.rtt)
			for _, c := range []struct{ name, method, path string }{
				{"write", "POST", "/pay"}, {"read", "GET", "/other"}, {"keep-alive-read", "GET", "/listed"},
			} {
				b.Run(link.name+"/"+c.name, func(b *testing.B) { g.openLoop(b, interval, c.method, c.path) })
			}
		}
	})
}

func (g *benchGate) openLoop(b *testing.B, interval time.Duration, method, path string) {
	var latency, turn samples
	ctx, stop := context.WithCancel(context.Background())
	var sampler, calls sync.WaitGroup
	sampler.Go(func() {
		for ctx.Err() == nil {
			d, err := g.store.(interface {
				WaitForTurn(context.Context) (time.Duration, error)
			}).WaitForTurn(ctx)
			if err == nil {
				turn.add(int64(d))
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
	b.ResetTimer()
	start := time.Now()
	for i := range b.N {
		send, due := g.next(method, path), start.Add(time.Duration(i)*interval)
		time.Sleep(time.Until(due))
		calls.Go(func() {
			if err := send(); err != nil {
				b.Error(err)
			}
			latency.add(int64(time.Since(due)))
		})
	}
	calls.Wait()
	b.StopTimer()
	stop()
	sampler.Wait()
	b.ReportMetric(0, "ns/op") // the interval, which says nothing
	latency.report(b, "latency", "ms", 1e6, durations)
	turn.report(b, "db-turn", "ms", 1e6, durations)
}

// BenchmarkGateAllocations reports how the memory that a request allocates is
// spread, one request at a time.
func BenchmarkGateAllocations(b *testing.B) {
	eachBenchStore(b, func(b *testing.B, st store.Backend) {
		g := newBenchGate(b, st, 0)
		for _, c := range []struct{ name, method, path string }{{"write", "POST", "/pay"}, {"read", "GET", "/other"}} {
			b.Run(c.name, func(b *testing.B) {
				var spent samples
				m := []metrics.Sample{{Name: "/gc/heap/allocs:bytes"}}
				b.ReportAllocs()
				for b.Loop() {
					send := g.next(c.method, c.path)
					metrics.Read(m)
					before := m[0].Value.Uint64()
					if err := send(); err != nil {
						b.Fatal(err)
					}
					metrics.Read(m)
					spent.add(int64(m[0].Value.Uint64() - before))
				}
				spent.report(b, "allocated", "KiB", 1024, sizes)
			})
		}
	})
}
