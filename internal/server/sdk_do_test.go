package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
	seigo "github.com/sheringfords/seigo/sdk/go"
)

// sqlLedger is the target of these tests: a table in a database file that Seigo knows
// nothing about. It has no unique key, so an effect that is carried out twice is two rows.
type sqlLedger struct {
	path string
	db   *sql.DB
}

func openLedger(t *testing.T, path string) *sqlLedger {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS transfers (op TEXT, fence TEXT)`); err != nil {
		t.Fatal(err)
	}
	return &sqlLedger{path, db}
}

func (l *sqlLedger) write(ctx context.Context, c seigo.Claim) (any, error) {
	if _, err := l.db.ExecContext(ctx, `INSERT INTO transfers VALUES (?, ?)`, c.OperationKey, c.FenceToken); err != nil {
		return nil, err
	}
	return map[string]any{"written": true}, nil
}

func (l *sqlLedger) probe(ctx context.Context, c seigo.Claim) (seigo.Finding, error) {
	var n int
	if err := l.db.QueryRowContext(ctx, `SELECT count(*) FROM transfers WHERE op = ?`, c.OperationKey).Scan(&n); err != nil {
		return seigo.Finding{}, err
	}
	verdict := seigo.Absent
	if n > 0 {
		verdict = seigo.Succeeded
	}
	return seigo.Finding{Verdict: verdict, Reason: fmt.Sprintf("%d rows in transfers", n), Evidence: map[string]any{"rows": n}}, nil
}

func (l *sqlLedger) rows(t *testing.T) (n int) {
	t.Helper()
	if err := l.db.QueryRow(`SELECT count(*) FROM transfers`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// doWorld is a server on a real address, whose clock a test in another language can
// advance as well.
type doWorld struct {
	*effects
	ts     *httptest.Server
	ledger *sqlLedger
	client *seigo.Client
	net    *faults
}

func newDoWorld(t *testing.T, target config.TargetConfig, be store.Backend) *doWorld {
	t.Helper()
	target.AllowTimedAbsentRetry = true
	w := &doWorld{effects: newEffects(t, target, be), net: &faults{}}
	w.ts = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/test/advance" {
			s, _ := strconv.Atoi(r.URL.Query().Get("seconds"))
			w.pass(time.Duration(s) * time.Second)
			return
		}
		testintent.Add(r)
		w.srv.ServeHTTP(rw, r)
	}))
	t.Cleanup(w.ts.Close)
	w.ledger = openLedger(t, filepath.Join(t.TempDir(), "ledger.db"))
	client, err := seigo.New(w.ts.URL, "tok-alice")
	if err != nil {
		t.Fatal(err)
	}
	client.HTTP.Transport = w.net
	w.client = client
	return w
}

// pass lets time go by, for the server and for its locks, which live in the time of the
// store.
func (w *doWorld) pass(d time.Duration) {
	w.clock.add(d)
	store.PassTime(w.t, w.be, d)
	ctx := context.Background()
	locks, err := w.be.ListKV(ctx, "resource_locks")
	if err != nil {
		w.t.Error(err)
	}
	for key := range locks {
		if err := w.be.UpdateKV(ctx, "resource_locks", key, func(cur []byte, _ bool) ([]byte, error) {
			var slot map[string]any
			if err := json.Unmarshal(cur, &slot); err != nil {
				return nil, err
			}
			text, _ := slot["expires_at"].(string)
			if at, err := time.Parse(time.RFC3339Nano, text); err == nil && !at.IsZero() {
				slot["expires_at"] = at.Add(-d)
			}
			return json.Marshal(slot)
		}); err != nil {
			w.t.Error(err)
		}
	}
}

func (w *doWorld) effect(resource string) seigo.Effect {
	return seigo.Effect{Client: w.client, Target: "db", Action: "transfer", Input: map[string]any{"amount": 5}, ResourceKey: resource}
}

func (w *doWorld) do(key string, fn seigo.Func, probe seigo.Probe) (*seigo.Result, error) {
	return w.effect("account:"+key).Do(context.Background(), key, fn, probe)
}

// settled fails unless the effect succeeded with a receipt that verifies without the
// server, and the target has so many rows.
func (w *doWorld) settled(what string, res *seigo.Result, err error, rows int) {
	w.t.Helper()
	if err != nil {
		w.t.Fatalf("%s: %v", what, err)
	}
	w.verify(res.Receipt)
	if n := w.ledger.rows(w.t); n != rows {
		w.t.Errorf("%s: the target has %d rows, want %d", what, n, rows)
	}
}

func (w *doWorld) verify(receipt []byte) {
	w.t.Helper()
	id := w.srv.identity
	if _, err := protocol.VerifyReceiptJSON(receipt, map[string]ed25519.PublicKey{id.KeyID: id.PublicKey}); err != nil {
		w.t.Errorf("the receipt does not verify: %v\n%s", err, receipt)
	}
}

func (w *doWorld) never(context.Context, seigo.Claim) (any, error) {
	w.t.Error("the function ran again")
	return nil, nil
}

// faults loses requests on their way to the server, or the answers on the way back.
type faults struct {
	mu        sync.Mutex
	path      string // the end of the path
	n         int    // how many
	unsent    bool   // the server does not get them
	sentPaths []string
}

func (f *faults) lose(path string, n int, unsent bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.path, f.n, f.unsent, f.sentPaths = path, n, unsent, nil
}

func (f *faults) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	f.sentPaths = append(f.sentPaths, r.URL.Path)
	hit := f.n > 0 && strings.HasSuffix(r.URL.Path, f.path)
	if hit {
		f.n--
	}
	unsent := f.unsent
	f.mu.Unlock()
	if hit && unsent {
		return nil, errors.New("connection refused")
	}
	resp, err := http.DefaultTransport.RoundTrip(r)
	if hit && err == nil {
		_ = resp.Body.Close()
		return nil, errors.New("connection reset")
	}
	return resp, err
}

// TestDoProcess is the process that ends in the middle of an effect. Only
// TestDoSurvivesACrash starts it.
func TestDoProcess(t *testing.T) {
	url := os.Getenv("SEIGO_TEST_DO_URL")
	if url == "" {
		t.Skip("started by TestDoSurvivesACrash")
	}
	ledger := openLedger(t, os.Getenv("SEIGO_TEST_DO_LEDGER"))
	client, err := seigo.New(url, "tok-alice")
	if err != nil {
		t.Fatal(err)
	}
	_, err = seigo.Effect{Client: client, Target: "db", Action: "transfer", Input: map[string]any{"amount": 5}, ResourceKey: "account:invoice-42"}.Do(
		context.Background(), "invoice-42", func(ctx context.Context, c seigo.Claim) (any, error) {
			if os.Getenv("SEIGO_TEST_DO_WHEN") == "after the write" {
				if _, err := ledger.write(ctx, c); err != nil {
					return nil, err
				}
			}
			os.Exit(9)
			return nil, nil
		}, ledger.probe)
	t.Fatalf("the process did not end: %v", err)
}

// A process is killed in the middle of a SQL write. Whatever it got done, the next Do
// with the same key leaves one row and a receipt that verifies offline. No proxy is
// involved.
func TestDoSurvivesACrash(t *testing.T) {
	for _, when := range []string{"after the write", "before the write"} {
		t.Run(when, func(t *testing.T) {
			store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
				w := newDoWorld(t, config.TargetConfig{}, open())
				cmd := exec.Command(os.Args[0], "-test.run=^TestDoProcess$")
				cmd.Env = append(os.Environ(), "SEIGO_TEST_DO_URL="+w.ts.URL, "SEIGO_TEST_DO_LEDGER="+w.ledger.path, "SEIGO_TEST_DO_WHEN="+when)
				out, err := cmd.CombinedOutput()
				if exit := (*exec.ExitError)(nil); !errors.As(err, &exit) || exit.ExitCode() != 9 {
					t.Fatalf("the process: %v\n%s", err, out)
				}
				if _, err := w.do("invoice-42", w.never, w.ledger.probe); !errors.Is(err, seigo.ErrInFlight) {
					t.Errorf("while the claim holds: %v", err)
				}
				w.pass(61 * time.Second)
				if when == "after the write" {
					res, err := w.do("invoice-42", w.never, w.ledger.probe)
					w.settled("the next Do", res, err, 1)
					if !res.Repeated || res.State != store.StateReconciled {
						t.Errorf("the result: %+v", res)
					}
					return
				}
				_, err = w.do("invoice-42", w.never, w.ledger.probe)
				var early *seigo.Error
				if !errors.Is(err, seigo.ErrUncertain) || !errors.As(err, &early) || early.RetryAfter <= 0 {
					t.Fatalf("too early to call it absent: %v", err)
				}
				w.pass(early.RetryAfter + time.Second)
				res, err := w.do("invoice-42", w.ledger.write, w.ledger.probe)
				w.settled("the next Do", res, err, 1)
				if res.Repeated || w.run(res.RunID).DispatchGeneration != 2 {
					t.Errorf("the result: %+v", res)
				}
				res, err = w.do("invoice-42", w.never, w.ledger.probe)
				w.settled("a Do after the end", res, err, 1)
			})
		})
	}
}

func TestDoWithAFaultyNetwork(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		w := newDoWorld(t, config.TargetConfig{}, open())
		// The server has the settlement, and its answer is lost: the repetition is no
		// second settlement.
		w.net.lose("/settle", 2, false)
		res, err := w.do("settle answer", w.ledger.write, w.ledger.probe)
		w.settled("a lost answer to settle", res, err, 1)
		if res.Repeated || string(res.Value) != `{"written":true}` {
			t.Errorf("the result: %+v", res)
		}
		// The server never gets the settlement.
		w.net.lose("/settle", 4, true)
		if _, err = w.do("no settle", w.ledger.write, w.ledger.probe); !errors.Is(err, seigo.ErrUncertain) {
			t.Errorf("a settlement that never arrives: %v", err)
		}
		w.pass(61 * time.Second)
		res, err = w.do("no settle", w.never, w.ledger.probe)
		w.settled("after a lost settlement", res, err, 2)
		// The claim is spent, and nobody got it.
		w.net.lose("/claim", 1, false)
		if _, err = w.do("claim answer", w.never, w.ledger.probe); err == nil {
			t.Error("Do without an answer to its claim")
		}
		w.pass(3 * time.Minute)
		if _, err = w.do("claim answer", w.never, w.ledger.probe); !errors.Is(err, seigo.ErrUncertain) {
			t.Errorf("after a lost claim: %v", err)
		}
		w.pass(time.Minute)
		res, err = w.do("claim answer", w.ledger.write, w.ledger.probe)
		w.settled("after a lost claim", res, err, 3)
	})
}

func TestDoOutcomes(t *testing.T) {
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := newDoWorld(t, config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow, RequireApprovalIf: config.StringList{"amount > 10"}, DenyIf: config.StringList{"amount > 100"}}}, st)
	reset := errors.New("connection reset")
	lost := func(ctx context.Context, c seigo.Claim) (any, error) {
		if _, err := w.ledger.write(ctx, c); err != nil {
			t.Error(err)
		}
		return nil, reset
	}

	res, err := w.do("lost", lost, w.ledger.probe)
	w.settled("the answer of the target is lost", res, err, 1)
	if len(res.Value) != 0 || res.Repeated {
		t.Errorf("the result: %+v", res)
	}

	if _, err = w.do("blind", lost, nil); !errors.Is(err, seigo.ErrUncertain) || !errors.Is(err, reset) {
		t.Errorf("without a probe: %v", err)
	}
	if _, err = w.do("blind", w.never, nil); !errors.Is(err, seigo.ErrUncertain) {
		t.Errorf("without a probe, again: %v", err)
	}
	res, err = w.do("blind", w.never, w.ledger.probe)
	w.settled("with a probe at last", res, err, 2)

	noRoute := func(context.Context, seigo.Claim) (seigo.Finding, error) {
		return seigo.Finding{}, errors.New("no route")
	}
	for range 2 {
		if _, err = w.do("broken", lost, noRoute); !errors.Is(err, seigo.ErrUncertain) {
			t.Errorf("a probe that fails: %v", err)
		}
	}
	if n := w.ledger.rows(t); n != 3 {
		t.Errorf("a probe that fails let the effect run again: %d rows", n)
	}

	closed := errors.New("the account is closed")
	refuse := func(context.Context, seigo.Claim) (any, error) { return nil, seigo.NotApplied(closed) }
	if _, err = w.do("refused", refuse, w.ledger.probe); !errors.Is(err, seigo.ErrFailed) || !errors.Is(err, closed) {
		t.Errorf("not applied: %v", err)
	}
	if _, err = w.do("refused", w.never, w.ledger.probe); !errors.Is(err, seigo.ErrFailed) {
		t.Errorf("not applied, again: %v", err)
	}

	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic was swallowed")
			}
		}()
		_, _ = w.do("panic", func(ctx context.Context, c seigo.Claim) (any, error) {
			_, _ = w.ledger.write(ctx, c)
			panic("bug")
		}, w.ledger.probe)
	}()
	res, err = w.do("panic", w.never, w.ledger.probe)
	w.settled("after a panic", res, err, 4)

	// The caller leaves in the middle: the outcome is recorded all the same.
	ctx, cancel := context.WithCancel(context.Background())
	_, err = w.effect("").Do(ctx, "left", func(ctx context.Context, c seigo.Claim) (any, error) {
		_, _ = w.ledger.write(ctx, c)
		cancel()
		return nil, ctx.Err()
	}, w.ledger.probe)
	if !errors.Is(err, seigo.ErrUncertain) || !errors.Is(err, context.Canceled) {
		t.Errorf("the caller left: %v", err)
	}
	res, err = w.do("left", w.never, w.ledger.probe)
	w.settled("after the caller left", res, err, 5)

	// It happened, whatever it returned.
	res, err = w.do("odd", func(ctx context.Context, c seigo.Claim) (any, error) {
		_, _ = w.ledger.write(ctx, c)
		return func() {}, nil
	}, w.ledger.probe)
	w.settled("a result that is not JSON", res, err, 6)

	large := w.effect("")
	large.Input = map[string]any{"amount": 50}
	var held *seigo.Error
	if _, err = large.Do(context.Background(), "large", w.never, nil); !errors.Is(err, seigo.ErrApprovalRequired) || !errors.As(err, &held) {
		t.Fatalf("an effect that needs an approval: %v", err)
	}
	if code, out := w.effects.do("tok-op", "POST", "/v1/runs/"+held.RunID+"/approve", "{}"); code != http.StatusOK {
		t.Fatalf("approve: %d %v", code, out)
	}
	res, err = large.Do(context.Background(), "large", w.ledger.write, nil)
	w.settled("after the approval", res, err, 7)
	large.Input = map[string]any{"amount": 500}
	if _, err = large.Do(context.Background(), "too large", w.never, nil); !errors.Is(err, seigo.ErrRefused) {
		t.Errorf("an effect that the policy denies: %v", err)
	}
}

// Many callers with one key: the function runs once.
func TestDoAtOnce(t *testing.T) {
	store.OnEachTestBackend(t, func(t *testing.T, open func() store.Backend) {
		w := newDoWorld(t, config.TargetConfig{}, open())
		var ran atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				_, err := w.do("one", func(ctx context.Context, c seigo.Claim) (any, error) {
					ran.Add(1)
					return w.ledger.write(ctx, c)
				}, w.ledger.probe)
				if err != nil && !errors.Is(err, seigo.ErrInFlight) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n := w.ledger.rows(t); ran.Load() != 1 || n != 1 {
			t.Errorf("the function ran %d times and left %d rows", ran.Load(), n)
		}
	})
}

func TestDoFromPython(t *testing.T) { doFrom(t, "python3", "../../sdk/python/test_do.py") }
func TestDoFromNode(t *testing.T)   { doFrom(t, "node", "../../sdk/ts/test_do.mjs") }

// doFrom runs the same story in another language and verifies the receipts it prints.
func doFrom(t *testing.T, program, script string) {
	if _, err := exec.LookPath(program); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal(err)
		}
		t.Skip(err)
	}
	st, err := store.OpenTestCopy(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := newDoWorld(t, config.TargetConfig{AllowTools: []string{"transfer"}}, st)
	var stderr bytes.Buffer
	cmd := exec.Command(program, script, w.ts.URL)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s: %v\n%s%s", script, err, out, stderr.String())
	}
	receipts := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(receipts) != 4 {
		t.Fatalf("%d receipts, want 4:\n%s", len(receipts), out)
	}
	for _, r := range receipts {
		w.verify([]byte(r))
	}
}
