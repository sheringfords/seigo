package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

type sentRequest struct {
	uri, body string
	header    http.Header
}

// recorder is a target that keeps what it was sent and answers with status.
type recorder struct {
	mu     sync.Mutex
	sent   []sentRequest
	status int
	header http.Header
}

func (u *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	u.sent = append(u.sent, sentRequest{r.URL.RequestURI(), string(body), r.Header.Clone()})
	status := u.status
	for k, v := range u.header {
		w.Header()[k] = v
	}
	u.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if status != 0 {
		w.WriteHeader(status)
	}
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (u *recorder) count() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.sent) }

func (u *recorder) last() sentRequest {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.sent[len(u.sent)-1]
}

func send(t *testing.T, url, contentType, body string, headers ...string) (int, http.Header, map[string]any) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", contentType)
	for i := 0; i < len(headers); i += 2 {
		req.Header.Add(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, resp.Header, out
}

const formType = "application/x-www-form-urlencoded"

func TestRESTFormBodyIsJudgedKeyedAndForwarded(t *testing.T) {
	up := &recorder{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, st := newEffectServer(t, map[string]config.TargetConfig{"pay": {BaseURL: upSrv.URL, EffectIdentity: config.IdentityFields{"amount"}, Policy: &config.PolicyConfig{Default: config.DefaultAllow,
		DenyIf: config.StringList{"amount > 1000"}, RequireApprovalIf: config.StringList{"metadata.kind == manual"}}}}, nil)
	url := ts.URL + "/proxy/pay/v1/refunds"

	send := func(t *testing.T, url, contentType, body string) (int, http.Header, map[string]any) {
		t.Helper()
		return send(t, url, contentType, body, testintent.None, "")
	}
	if code, _, out := send(t, url, formType, "charge=ch_1&amount=5000"); code != http.StatusForbidden || up.count() != 0 {
		t.Fatalf("a form over the limit: %d %v, %d sent", code, out, up.count())
	}
	const body = "charge=ch_1&amount=500&metadata[kind]=auto&client_secret=s3cr3t"
	code, h, _ := send(t, url, formType, body)
	if code != http.StatusOK || up.count() != 1 || up.last().body != body || up.last().header.Get("Content-Type") != formType {
		t.Fatalf("form: %d, sent %+v", code, up.last())
	}
	// The order of the fields and their escaping do not make another operation.
	code, h2, _ := send(t, url, formType, "client_secret=s3cr3t&amount=500&metadata%5Bkind%5D=auto&charge=ch_1")
	if code != http.StatusConflict || up.count() != 1 || h2.Get("X-Seigo-Run-Id") != h.Get("X-Seigo-Run-Id") {
		t.Fatalf("the same form in another order was sent again: %d, %d sent", code, up.count())
	}
	if code, _, _ = send(t, url, formType, "client_secret=s3cr3t&amount=501&metadata[kind]=auto&charge=ch_1"); code != http.StatusOK || up.count() != 2 {
		t.Fatalf("another form is another operation: %d, %d sent", code, up.count())
	}
	resp, err := http.Get(ts.URL + "/v1/runs/" + h.Get("X-Seigo-Run-Id"))
	if err != nil {
		t.Fatal(err)
	}
	shown, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(shown), "s3cr3t") || !strings.Contains(string(shown), "ch_1") {
		t.Fatalf("the stored form is not redacted: %s", shown)
	}

	// Held, approved, and sent as it was admitted.
	code, _, out := send(t, url, formType, "amount=7&metadata[kind]=manual")
	if code != http.StatusAccepted {
		t.Fatalf("hold: %d %v", code, out)
	}
	if code, _, out = send(t, ts.URL+"/v1/runs/"+out["run_id"].(string)+"/approve", "application/json", `{"actor":"op"}`); code != http.StatusOK || up.last().body != "amount=7&metadata[kind]=manual" {
		t.Fatalf("approve: %d %v %+v", code, out, up.last())
	}
	// A changed content type changes how the stored bytes are read.
	code, _, out = send(t, url, formType, "amount=8&metadata[kind]=manual")
	if code != http.StatusAccepted {
		t.Fatalf("hold: %d %v", code, out)
	}
	run, _ := st.GetRunByID(context.Background(), out["run_id"].(string))
	run.Inputs["_content_type"] = "text/plain"
	if err := st.UpdateRun(context.Background(), *run); err != nil {
		t.Fatal(err)
	}
	n := up.count()
	if stored, _ := st.GetRunByID(context.Background(), run.ID); stored.Inputs["_content_type"] == "text/plain" {
		if code, _, _ = send(t, ts.URL+"/v1/runs/"+run.ID+"/approve", "application/json", `{"actor":"op"}`); code == http.StatusOK || up.count() != n {
			t.Fatalf("an altered content type was dispatched: %d", code)
		}
	}
}

func TestRESTQueryParametersReachPolicy(t *testing.T) {
	up := &recorder{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{"pay": {BaseURL: upSrv.URL, Policy: &config.PolicyConfig{Default: config.DefaultAllow,
		DenyIf: config.StringList{"amount > 1000"}}}}, nil)
	for _, c := range []struct {
		query, contentType, body string
		status                   int
	}{
		{"amount=5000", "application/json", `{"amount":1}`, http.StatusBadRequest},
		{"Amount=5000", "application/json", `{"amount":1}`, http.StatusBadRequest},
		{"amount=5000", formType, `amount=1`, http.StatusBadRequest},
		{"amount=5000", "application/json", `{"to":"a"}`, http.StatusForbidden},
		{"amount=5000", "", ``, http.StatusForbidden},
		{"amount=1&amount=5000", "", ``, http.StatusForbidden},
		{"amount=5", "application/json", `{"amount":5}`, http.StatusOK},
		{"dry=1", "application/json", `{"amount":6}`, http.StatusOK},
	} {
		n := up.count()
		code, _, out := send(t, ts.URL+"/proxy/pay/pay?"+c.query, c.contentType, c.body)
		if code != c.status || (up.count() > n) != (c.status == http.StatusOK) {
			t.Errorf("?%s %s: %d %v, sent %v", c.query, c.body, code, out, up.count() > n)
		}
	}
}

// The policy in force at approval sees the query string of the stored request.
func TestApprovalRereadsTheStoredQuery(t *testing.T) {
	up := &recorder{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	pol := &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"amount > 1000"}}
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{"pay": {BaseURL: upSrv.URL, RequireApproval: true, Policy: pol}}, nil)
	code, _, out := send(t, ts.URL+"/proxy/pay/pay?amount=10", "application/json", `{}`)
	if code != http.StatusAccepted {
		t.Fatalf("hold: %d %v", code, out)
	}
	if code, _, out = send(t, ts.URL+"/v1/runs/"+out["run_id"].(string)+"/approve", "application/json", `{"actor":"op"}`); code != http.StatusOK || up.count() != 1 {
		t.Fatalf("an operand that is only in the query was lost at approval: %d %v", code, out)
	}
}

func TestStripeAccountIsPartOfTheOperation(t *testing.T) {
	up := &recorder{}
	upSrv := httptest.NewServer(up)
	defer upSrv.Close()
	ts, _ := newEffectServer(t, map[string]config.TargetConfig{
		"pay":   {BaseURL: upSrv.URL, EffectIdentity: config.IdentityFields{"stripe_account", "amount"}, Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{"stripe_account == acct_blocked"}}},
		"fixed": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Headers: map[string]string{"stripe-account": "acct_own"}},
	}, nil)
	const acct = "Stripe-Account"
	for i, a := range []string{"acct_one", "acct_two", "acct_one"} {
		want := []int{http.StatusOK, http.StatusOK, http.StatusConflict}[i]
		if code, _, out := send(t, ts.URL+"/proxy/pay/x", formType, "amount=1", acct, a, testintent.None, ""); code != want {
			t.Fatalf("%s: %d %v", a, code, out)
		}
	}
	if up.count() != 2 || up.last().header.Get(acct) != "acct_two" {
		t.Fatalf("two accounts are two operations, a repeat is none: %d sent, last %q", up.count(), up.last().header.Get(acct))
	}
	if code, _, _ := send(t, ts.URL+"/proxy/pay/x", formType, "amount=2", acct, "acct_one", "Idempotency-Key", "k"); code != http.StatusOK {
		t.Fatal(code)
	}
	for _, c := range []struct {
		target string
		status int
		h      []string
		body   string
	}{
		{"pay", http.StatusUnprocessableEntity, []string{acct, "acct_two", "Idempotency-Key", "k"}, "amount=1"},
		{"pay", http.StatusForbidden, []string{acct, "acct_blocked"}, "amount=1"},
		{"pay", http.StatusBadRequest, []string{acct, "acct_one", acct, "acct_two"}, "amount=1"},
		{"pay", http.StatusBadRequest, []string{acct, "x y"}, "amount=1"},
		{"pay", http.StatusBadRequest, []string{acct, "acct_one"}, "stripe_account=acct_two"},
		{"fixed", http.StatusBadRequest, []string{acct, "acct_two"}, "amount=1"},
	} {
		n := up.count()
		if code, _, out := send(t, ts.URL+"/proxy/"+c.target+"/x", formType, c.body, c.h...); code != c.status || up.count() != n {
			t.Errorf("%+v: %d %v", c, code, out)
		}
	}
	if code, _, _ := send(t, ts.URL+"/proxy/fixed/x", formType, "amount=1"); code != http.StatusOK || up.last().header.Get(acct) != "acct_own" {
		t.Errorf("the configured account was not used: %d %q", code, up.last().header.Get(acct))
	}
}

func TestStatusThatLeavesTheOutcomeOpenIsUncertain(t *testing.T) {
	for status, state := range map[int]string{
		303: engine.StateUncertain, 302: engine.StateUncertain, 307: engine.StateUncertain,
		408: engine.StateUncertain, 409: engine.StateUncertain, 425: engine.StateUncertain, 429: engine.StateUncertain, 500: engine.StateUncertain,
		400: engine.StateFailed, 401: engine.StateFailed, 403: engine.StateFailed, 404: engine.StateFailed, 422: engine.StateFailed,
	} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			up := &recorder{status: status, header: http.Header{"Retry-After": {"7"}, "Location": {"/elsewhere"}}}
			upSrv := httptest.NewServer(up)
			defer upSrv.Close()
			ts, st := newEffectServer(t, map[string]config.TargetConfig{"none": {AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL}, "idem": {AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Effect: "idempotent", AllowTools: []string{}, DedupeRetention: "24h"}}, nil)
			for _, target := range []string{"none", "idem"} {
				n := up.count()
				code, h, out := send(t, ts.URL+"/proxy/"+target+"/x", "application/json", `{"a":1}`)
				run, err := st.GetRunByID(context.Background(), h.Get("X-Seigo-Run-Id"))
				if err != nil || run.State != state {
					t.Fatalf("%s: run %+v %v", target, run, err)
				}
				if state == engine.StateFailed {
					if code != status {
						t.Errorf("a final refusal is passed on: %d", code)
					}
					continue
				}
				if status == http.StatusTooManyRequests && target == "idem" { // see TestTargetThatAsksForAPause
					if code != status || h.Get("Retry-After") != "7" {
						t.Errorf("a pause that the call can be repeated after: %d %v Retry-After=%q", code, out, h.Get("Retry-After"))
					}
					continue
				}
				if code != http.StatusBadGateway || out["upstream_status"] != float64(status) || h.Get("Retry-After") != "" { // it would invite the repeat that the answer forbids
					t.Errorf("%s: %d %v Retry-After=%q", target, code, out, h.Get("Retry-After"))
				}
				// Only a target that deduplicates gets the same call again.
				up.mu.Lock()
				up.status = 0
				up.mu.Unlock()
				code, _, out = send(t, ts.URL+"/proxy/"+target+"/x", "application/json", `{"a":1}`)
				want, sent := http.StatusConflict, n+1
				if target == "idem" {
					want, sent = http.StatusOK, n+2
				}
				if code != want || up.count() != sent {
					t.Errorf("%s repeated: %d %v, %d sent", target, code, out, up.count()-n)
				}
				up.mu.Lock()
				up.status = status
				up.mu.Unlock()
			}
		})
	}
}

// A caller that hangs up in the middle of a write must not cut the write off.
func TestCallerDisconnectDoesNotCancelTheWrite(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	cancelled := make(chan bool, 1)
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		close(arrived)
		select {
		case <-release:
			cancelled <- false
			_, _ = w.Write([]byte(`{"ok":true}`))
		case <-r.Context().Done():
			cancelled <- true
		}
	}))
	defer upSrv.Close()
	ts, st := newEffectServer(t, map[string]config.TargetConfig{"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Timeout: "20s"}}, nil)
	conn, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "POST /proxy/pay/x HTTP/1.1\r\nHost: seigo\r\nContent-Type: application/json\r\nX-Seigo-Key: one\r\nContent-Length: 7\r\n\r\n{\"a\":1}")
	<-arrived
	conn.Close()
	time.Sleep(200 * time.Millisecond) // the server notices the closed connection
	close(release)
	if <-cancelled {
		t.Fatal("the caller's disconnect cancelled the write")
	}
	waitForState(t, st, engine.StateReported)
}

// The target's own timeout still bounds a detached call.
func TestDetachedWriteIsBoundedByTheTargetTimeout(t *testing.T) {
	stop := make(chan struct{})
	upSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = bufio.NewReader(r.Body).ReadByte()
		<-stop
	}))
	defer upSrv.Close()
	defer close(stop)
	ts, st := newEffectServer(t, map[string]config.TargetConfig{"pay": {Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: upSrv.URL, Timeout: "300ms"}}, nil)
	if code, _, out := send(t, ts.URL+"/proxy/pay/x", "application/json", `{"a":1}`); code != http.StatusBadGateway {
		t.Fatalf("%d %v", code, out)
	}
	waitForState(t, st, engine.StateUncertain)
}

func waitForState(t *testing.T, st store.Backend, state string) {
	t.Helper()
	last := ""
	for range 100 {
		if runs, err := st.ListRuns(context.Background(), 1); err == nil && len(runs) == 1 {
			if last = runs[0].State; last == state {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("the run is %s, want %s", last, state)
}
