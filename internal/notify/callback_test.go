package notify

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

func testCallbacks(t *testing.T, allow func(string) error) (*Callbacks, *proof.Identity) {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if allow == nil {
		allow = func(string) error { return nil }
	}
	return NewCallbacks(id, allow, time.Now), id
}

func trust(t *testing.T, c *Callbacks, srv *httptest.Server) {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.TrustForTest(srv.Listener.Addr().String(), pool)
}

func TestPublicAddress(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "127.8.8.8", "::1", "0.0.0.0", "::", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "169.254.0.1",
		"fe80::1", "fe80::1%en0", "fd00::1", "fd00:ec2::254", "fec0::1", "224.0.0.1", "239.1.1.1", "ff02::1", "255.255.255.255", "100.64.0.1", "100.127.255.255",
		"192.0.0.192", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "0.1.2.3",
		"::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1", "::ffff:100.64.0.1", "::ffff:198.18.0.1", "::127.0.0.1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::1", "2002:a9fe:a9fe::1", "2001::1", "2001:db8::1", "100::1",
	} {
		if publicAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s is taken for public", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "1.1.1.1", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"} {
		if !publicAddress(netip.MustParseAddr(s)) {
			t.Errorf("%s is not taken for public", s)
		}
	}
}

// The guard looks at the address of the connection, so a name that points inside is
// refused as well. No byte reaches the server that listens there.
func TestCallbackIsNotSentToAnAddressInside(t *testing.T) {
	c, _ := testCallbacks(t, nil)
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port = ":" + port
	for _, host := range []string{"127.0.0.1" + port, "localhost" + port, "[::1]" + port, "[::ffff:127.0.0.1]" + port, "169.254.169.254", "10.1.2.3", "172.16.0.1", "192.168.0.1", "[fd00:ec2::254]", "0.0.0.0" + port} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		if err := c.Send(ctx, "https://"+host+"/latest/meta-data", "id", []byte("{}")); !errors.Is(err, ErrNotPublic) {
			t.Errorf("%s: %v", host, err)
		}
		cancel()
	}
	if n := conns.Load(); n != 0 {
		t.Fatalf("%d connections", n)
	}
	// Trust in one server of a test opens nothing else.
	trust(t, c, srv)
	if err := c.Send(t.Context(), srv.URL, "id", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached") }))
	defer other.Close()
	if err := c.Send(t.Context(), other.URL, "id", []byte("{}")); !errors.Is(err, ErrNotPublic) {
		t.Fatal(err)
	}
}

// A proxy of the environment would connect for Seigo, and the guard would not see to
// where.
func TestCallbackUsesNoProxy(t *testing.T) {
	c, _ := testCallbacks(t, nil)
	if c.client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("callbacks go through a proxy")
	}
}

func TestCallbackRefusesARedirect(t *testing.T) {
	c, _ := testCallbacks(t, nil)
	var second atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/second" {
			second.Add(1)
			return
		}
		status, _ := strconv.Atoi(r.URL.Path[1:])
		http.Redirect(w, r, srv.URL+"/second", status)
	}))
	defer srv.Close()
	trust(t, c, srv)
	for _, status := range []string{"301", "302", "303", "307", "308"} {
		if err := c.Send(t.Context(), srv.URL+"/"+status, "id", []byte("{}")); !errors.Is(err, errCallbackRedirect) || second.Load() != 0 {
			t.Fatalf("%s: %v, followed %d times", status, err, second.Load())
		}
	}
}

func TestCallbackSignature(t *testing.T) {
	c, id := testCallbacks(t, nil)
	other, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1767225600, 0)
	c.now = func() time.Time { return now }
	body := []byte(`{"id":"cb:r:1:1"}`)
	var got http.Header
	var gotBody []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		gotBody, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	trust(t, c, srv)
	if err := c.Send(t.Context(), srv.URL, "cb:r:1:1", body); err != nil {
		t.Fatal(err)
	}
	sig := got.Get(protocol.HeaderCallbackSignature)
	if string(gotBody) != string(body) || got.Get("X-Seigo-Idempotency-Key") != "cb:r:1:1" {
		t.Fatalf("%s %v", gotBody, got)
	}
	check := func(key *proof.Identity, sig string, body []byte, at time.Time) error {
		return VerifyCallbackSignature(key.PublicKey, sig, body, at, time.Minute)
	}
	if err := check(id, sig, gotBody, now); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"another key":     check(other, sig, body, now),
		"another body":    check(id, sig, []byte(`{"id":"cb:r:1:2"}`), now),
		"another time":    check(id, strings.Replace(sig, "t=1767225600", "t=1767225601", 1), body, now),
		"old":             check(id, sig, body, now.Add(2*time.Minute)),
		"from the future": check(id, sig, body, now.Add(-2*time.Minute)),
		"empty":           check(id, "", body, now),
		"no signature":    check(id, strings.Split(sig, ",ed25519=")[0], body, now),
	} {
		if !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// drainEnv is a store with callbacks that are due.
type drainEnv interface {
	store.Backend
	store.RelationalStore
}

func dueCallbacks(t *testing.T, st drainEnv, to string, runs ...string) {
	t.Helper()
	const at = "2026-01-01T00:00:00.000000Z"
	for _, id := range runs {
		if err := st.CreateRun(t.Context(), store.RunRecord{ID: id, ActionName: "a", IdempotencyKey: id, InputHash: "h", State: store.StatePending, CreatedAt: at, UpdatedAt: at, CallbackURL: to}); err != nil {
			t.Fatal(err)
		}
		for _, step := range [][2]string{{store.StatePending, store.StateAwaitingApproval}, {store.StateAwaitingApproval, store.StateFailed}} {
			if ok, err := st.TransitionRunState(t.Context(), id, step[0], step[1], "", at); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
	}
}

var drainNow = time.Date(2026, 1, 1, 0, 0, 1, 0, time.UTC)

// A receiver that fails gets the same callback again, with the same key and the same
// bytes, and the run stays as it is.
func TestCallbackIsRepeatedUnchanged(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		st := open().(drainEnv)
		c, _ := testCallbacks(t, nil)
		var mu sync.Mutex
		seen := map[string]int{}
		calls := 0
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			defer mu.Unlock()
			seen[r.Header.Get(protocol.HeaderCallbackKey)+" "+string(body)]++
			if calls++; calls < 6 {
				w.WriteHeader(http.StatusBadGateway)
			}
		}))
		defer srv.Close()
		trust(t, c, srv)
		dueCallbacks(t, st, srv.URL+"/hook", "r1")
		now, sent := drainNow, 0
		for range 10 {
			n, err := DrainCallbacks(t.Context(), st, c, now, nil)
			if err != nil {
				t.Fatal(err)
			}
			sent += n
			now = now.Add(outboxMaxBackoff)
		}
		if sent != 1 || calls != 6 || len(seen) != 1 {
			t.Fatalf("%d delivered in %d calls: %v", sent, calls, seen)
		}
		if r, err := st.GetRunByID(t.Context(), "r1"); err != nil || r.State != store.StateFailed || r.UpdatedAt != "2026-01-01T00:00:00.000000Z" {
			t.Fatalf("%+v %v", r, err)
		}
	})
}

// A URL that left the list gets nothing, and is not tried again. The error that is
// stored has no part of the URL.
func TestCallbackAsksTheListEachTime(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	asked := 0
	c, _ := testCallbacks(t, func(raw string) error {
		asked++
		if u, err := url.Parse(raw); err != nil || u.Path != "/hook/secret" {
			t.Errorf("%s %v", raw, err)
		}
		return errors.New("not allowed any more")
	})
	dueCallbacks(t, st, "https://127.0.0.1/hook/secret", "r1")
	for i := range 3 {
		if n, err := DrainCallbacks(t.Context(), st, c, drainNow.Add(time.Duration(i)*time.Hour), nil); n != 0 || err != nil {
			t.Fatal(n, err)
		}
	}
	if asked != 1 {
		t.Fatalf("tried %d times", asked)
	}
}

// Receivers that never answer hold up a sweep for a fixed time only.
func TestCallbackDrainIsBounded(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	c, _ := testCallbacks(t, nil)
	hang := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(hang)
	trust(t, c, srv)
	runs := make([]string, 40)
	for i := range runs {
		runs[i] = "r" + strings.Repeat("x", i)
	}
	dueCallbacks(t, st, srv.URL+"/", runs...)
	begun := time.Now()
	if n, err := DrainCallbacks(t.Context(), st, c, drainNow, nil); n != 0 || err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(n, err)
	}
	if took := time.Since(begun); took > callbackDrainFor+2*time.Second {
		t.Fatalf("took %s", took)
	}
}
