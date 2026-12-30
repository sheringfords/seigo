package seigo

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeServer grants every claim. trouble may answer a step ("prepare", "claim",
// "settle", "reconcile") in its place, by its number from 1 on, and then returns true.
type fakeServer struct {
	*httptest.Server
	mu     sync.Mutex
	bodies map[string][]string
}

func newFakeServer(t *testing.T, trouble func(w http.ResponseWriter, r *http.Request, step string, n int) bool) *fakeServer {
	f := &fakeServer{bodies: map[string][]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		step := path.Base(r.URL.Path)
		f.mu.Lock()
		f.bodies[step] = append(f.bodies[step], string(body))
		n := len(f.bodies[step])
		f.mu.Unlock()
		if trouble(w, r, step, n) {
			return
		}
		out := map[string]any{"run_id": "run_1", "operation_key": "op", "state": "DISPATCHED", "server_time": "2026-01-02T03:04:05Z"}
		switch step {
		case "prepare":
			out["decision"] = "claim"
		case "claim":
			out["dispatch_owner"], out["dispatch_generation"], out["fence_token"], out["timeout_ms"] = "the-owner", 1, "ft1.x.1.0", 5000
		case "settle":
			var said struct {
				Outcome string `json:"outcome"`
			}
			_ = json.Unmarshal(body, &said)
			out["outcome"], out["state"], out["receipt"] = said.Outcome, "REPORTED_SUCCESS", "{}"
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeServer) got(step string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.bodies[step])
}

func fakeEffect(t *testing.T, url string) Effect {
	t.Helper()
	c, err := New(url, "the-token")
	if err != nil {
		t.Fatal(err)
	}
	return Effect{Client: c, Target: "db", Action: "transfer"}
}

// A redirect is never followed: a settlement holds the owner of the claim and the
// result. What the redirect says about the effect is not believed either.
func TestRedirectsAreRefused(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, at := range []string{"prepare", "claim", "settle", "reconcile"} {
			t.Run(fmt.Sprint(status, " ", at), func(t *testing.T) {
				var leaked atomic.Int32
				other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
				defer other.Close()
				srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, step string, _ int) bool {
					if step == at {
						w.Header().Set("Location", other.URL+r.URL.Path)
						w.WriteHeader(status)
						_, _ = io.WriteString(w, `{"run_id":"run_1","outcome":"succeeded","decision":"settled","receipt":"{}"}`)
					}
					return step == at
				})
				e := fakeEffect(t, srv.URL)
				// A client of the caller that follows redirects changes nothing.
				e.Client.HTTP = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
				ran := 0
				res, err := e.Do(context.Background(), "k", func(context.Context, Claim) (any, error) {
					ran++
					if at == "reconcile" {
						return nil, errors.New("lost")
					}
					return "the-result", nil
				}, func(context.Context, Claim) (Finding, error) { return Finding{Verdict: Succeeded}, nil })
				if err == nil || !strings.Contains(err.Error(), "redirect") {
					t.Fatalf("%+v %v", res, err)
				}
				if late := at == "settle" || at == "reconcile"; errors.Is(err, ErrUncertain) != late || (ran == 1) != late {
					t.Errorf("the function ran %d times: %v", ran, err)
				}
				if n := leaked.Load(); n != 0 {
					t.Errorf("%d requests went to the other server", n)
				}
			})
		}
	}
}

// stall answers nothing, or a little at a time without an end.
func stall(w http.ResponseWriter, r *http.Request, trickle bool) {
	if !trickle {
		<-r.Context().Done()
		return
	}
	for r.Context().Err() == nil {
		_, _ = io.WriteString(w, " ")
		_ = http.NewResponseController(w).Flush()
		time.Sleep(20 * time.Millisecond)
	}
}

// An answer that does not come ends one try and not the settlement.
func TestStalledAnswers(t *testing.T) {
	for _, trickle := range []bool{false, true} {
		for _, c := range []struct {
			name, step string
			stalled    int // the first answers
			tries      int
			settled    bool
		}{
			{"the first settlement", "settle", 1, 2, true},
			{"every settlement", "settle", 99, settleTries, false},
			{"the claim", "claim", 99, 1, false},
			{"the preparation", "prepare", 99, 1, false},
		} {
			t.Run(fmt.Sprintf("%s, trickle=%v", c.name, trickle), func(t *testing.T) {
				srv := newFakeServer(t, func(w http.ResponseWriter, r *http.Request, step string, n int) bool {
					if step != c.step || n > c.stalled {
						return false
					}
					stall(w, r, trickle)
					return true
				})
				e := fakeEffect(t, srv.URL)
				e.Client.Timeout = 300 * time.Millisecond
				start := time.Now()
				_, err := e.Do(context.Background(), "k", func(context.Context, Claim) (any, error) { return 1, nil }, nil)
				if took := time.Since(start); took > 10*time.Second {
					t.Errorf("it took %s", took)
				}
				if (err == nil) != c.settled || srv.got(c.step) != c.tries {
					t.Errorf("%d tries: %v", srv.got(c.step), err)
				}
				if c.step == "settle" && !c.settled && !errors.Is(err, ErrUncertain) {
					t.Errorf("a settlement without an answer: %v", err)
				}
			})
		}
	}
}

// An answer that is empty, cut off or silent about the outcome settles nothing.
func TestUnreadableSettlements(t *testing.T) {
	for _, answer := range []string{"", " \n\t ", `{"outcome":`, "null", "[]", "{}"} {
		for bad, tries := range map[int]int{1: 2, 99: settleTries} {
			srv := newFakeServer(t, func(w http.ResponseWriter, _ *http.Request, step string, n int) bool {
				if step != "settle" || n > bad {
					return false
				}
				_, _ = io.WriteString(w, answer)
				return true
			})
			_, err := fakeEffect(t, srv.URL).Do(context.Background(), "k", func(context.Context, Claim) (any, error) { return 1, nil }, nil)
			if (err == nil) != (bad == 1) || err != nil && !errors.Is(err, ErrUncertain) || srv.got("settle") != tries {
				t.Errorf("%q, %d times: %d tries, %v", answer, bad, srv.got("settle"), err)
			}
		}
	}
}

func TestTimeoutHasADefault(t *testing.T) {
	if c := (&Client{}); c.timeout() != 30*time.Second || settleTimeout >= c.timeout() {
		t.Errorf("the default is %s", c.timeout())
	}
}

// The other languages pass the same tests against servers of their own, and for the
// middleware of a target against a database of their own.
func TestTransportOfTheOtherLanguages(t *testing.T) {
	inOtherLanguages(t, "test_transport")
}

func TestVectorsOfTheOtherLanguages(t *testing.T) { inOtherLanguages(t, "test_vectors") }

// The errors of Do for answers that a server gave. The other languages read the same file.
func TestProblemsOfEffects(t *testing.T) {
	raw, err := os.ReadFile("../../protocol/vectors/problems.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Effects []struct {
			Name, Kind string
			Status     int
			Body       json.RawMessage
		}
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]error{"in_flight": ErrInFlight, "uncertain": ErrUncertain, "refused": ErrRefused, "denied": ErrRefused, "approval": ErrApprovalRequired, "failed": ErrFailed}
	seen := map[string]bool{}
	for _, c := range vectors.Effects {
		a := &answer{status: c.Status}
		if err := json.Unmarshal(c.Body, a); err != nil {
			t.Fatal(err)
		}
		seen[c.Kind] = true
		_, err := a.end(true, nil)
		if c.Kind == "" {
			if err != nil {
				t.Errorf("%s: %v", c.Name, err)
			}
			continue
		}
		var said *Error
		if !errors.As(err, &said) || said.Kind != kinds[c.Kind] {
			t.Errorf("%s: %v, want %s", c.Name, err, c.Kind)
			continue
		}
		if c.Status >= 400 && (said.Code != a.ErrorCode || said.Code == "" || said.Outcome != a.Outcome || said.Retryable != (a.Outcome == "retry")) {
			t.Errorf("%s: %+v", c.Name, said)
		}
	}
	if len(seen) != len(kinds)+1 {
		t.Errorf("only the kinds %v are there", seen)
	}
	// An older server says in outcome how the effect ended, which is none of the six.
	var said *Error
	if _, err := (&answer{status: 409, Error: "already_settled", Outcome: "rolled_back"}).end(true, nil); !errors.As(err, &said) || said.Kind != ErrFailed || said.Outcome != "" {
		t.Errorf("an older server: %+v", said)
	}
}

func TestFenceOfTheOtherLanguages(t *testing.T) { inOtherLanguages(t, "test_fence") }

func inOtherLanguages(t *testing.T, name string) {
	sdk := cmp.Or(os.Getenv("SEIGO_SDK_DIR"), "..") // the mutation suite sets it to a copy
	for _, c := range [][]string{{"python3", sdk + "/python/" + name + ".py"}, {"node", sdk + "/ts/" + name + ".mjs"}} {
		t.Run(c[0], func(t *testing.T) {
			if _, err := exec.LookPath(c[0]); err != nil {
				if os.Getenv("CI") != "" {
					t.Fatal(err)
				}
				t.Skip(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if out, err := exec.CommandContext(ctx, c[0], c[1:]...).CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
		})
	}
}
