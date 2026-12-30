package seigo_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
	seigo "github.com/sheringfords/seigo/sdk/go"
)

func TestFenceAdmits(t *testing.T) {
	for _, c := range []struct {
		epoch          uint64
		holder         string
		last           uint64
		lastHolder     string
		admit, repeats bool
	}{
		{1, "a", 0, "", true, false},
		{8, "a", 7, "a", true, false},
		{8, "b", 7, "a", true, false},
		{7, "a", 7, "a", true, true},
		{7, "b", 7, "a", false, false}, // two holders never share a generation
		{7, "", 7, "", false, false},   // nobody can say that this is the same request
		{6, "a", 7, "a", false, false}, // the same key, but an older generation
		{math.MaxUint64, "a", math.MaxUint64 - 1, "a", true, false},
	} {
		f := seigo.Fence{Resource: "r", Epoch: c.epoch, Holder: c.holder}
		if got, again := f.Admits(c.last, c.lastHolder), f.Repeats(c.last, c.lastHolder); got != c.admit || again != c.repeats {
			t.Errorf("%+v: admits %v, repeats %v", c, got, again)
		}
	}
}

// The parser agrees with the one of the server, on the vectors of the protocol.
func TestParseFenceToken(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "protocol", "vectors", "v1", "vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Tokens []struct {
			Encoded string `json:"encoded"`
			Legacy  string `json:"legacy"`
		} `json:"fence_tokens"`
		Invalid []string `json:"fence_invalid"`
	}
	if err := json.Unmarshal(raw, &v); err != nil || len(v.Tokens) == 0 || len(v.Invalid) == 0 {
		t.Fatal(err, v)
	}
	more := []string{"", ":", "::", "a:1", ":1:2", "a:01:2", "a:1:2:3", "ft1.YQ.1", "ft1.YQ.1.2.3", "ft1.YQ==.1.2", "ft1.YR.1.2", "ft1..1.2", "ft1.YQ.-1.2", "ft1.YQ.18446744073709551616.0"}
	for _, c := range v.Tokens {
		more = append(more, c.Encoded, c.Legacy)
	}
	for _, s := range append(more, v.Invalid...) {
		got, err := seigo.ParseFenceToken(s)
		want, wantErr := protocol.ParseFenceToken(s)
		if (err == nil) != (wantErr == nil) || err != nil && !errors.Is(err, seigo.ErrFenceInvalid) ||
			got.Resource != want.ResourceKey || got.Epoch != want.Epoch || got.Version != want.Version {
			t.Errorf("%q: %+v %v, and the server reads %+v %v", s, got, err, want, wantErr)
		}
	}
}

// ledger is a target with one balance for each account.
type ledger struct {
	*sql.DB
	http.Handler
}

func onEachLedger(t *testing.T, test func(t *testing.T, l *ledger)) {
	open := func(t *testing.T, driver, dsn string) *ledger {
		db, err := sql.Open(driver, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		for _, q := range []string{seigo.FenceSchema("fences"), `CREATE TABLE writes (account TEXT, epoch BIGINT, holder TEXT)`} {
			if _, err := db.Exec(q); err != nil {
				t.Fatal(err)
			}
		}
		return &ledger{db, seigo.RequireFence(seigo.SQLFences(db, "fences"), account, writeOnce)}
	}
	t.Run("sqlite", func(t *testing.T) {
		test(t, open(t, "sqlite", "file:"+filepath.Join(t.TempDir(), "target.db")+"?_pragma=busy_timeout(10000)&_txlock=immediate"))
	})
	t.Run("postgres", func(t *testing.T) { test(t, open(t, "pgx", store.TestPostgres(t))) })
}

func account(r *http.Request) string { return "account:" + r.URL.Query().Get("id") }

func writeOnce(w http.ResponseWriter, r *http.Request, tx *sql.Tx, f seigo.Fence, repeated bool) {
	if !repeated {
		if _, err := tx.ExecContext(r.Context(), `INSERT INTO writes VALUES ($1, $2, $3)`, f.Resource, f.Epoch, f.Holder); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}
	if r.URL.Query().Get("refuse") != "" {
		http.Error(w, "no such account", http.StatusUnprocessableEntity)
		return
	}
	w.Header().Set("X-Repeated", fmt.Sprint(repeated))
	w.WriteHeader(http.StatusCreated)
	_, _ = fmt.Fprint(w, "written")
}

func (l *ledger) send(url, token, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", url, nil)
	if token != "" {
		r.Header.Set(seigo.HeaderFenceToken, token)
	}
	if key != "" {
		r.Header.Set("Idempotency-Key", key)
	}
	w := httptest.NewRecorder()
	l.ServeHTTP(w, r)
	return w
}

func (l *ledger) writes(t *testing.T, account string) (n int, last uint64) {
	t.Helper()
	if err := l.QueryRow(`SELECT count(*), COALESCE(MAX(epoch), 0) FROM writes WHERE account = $1`, account).Scan(&n, &last); err != nil {
		t.Fatal(err)
	}
	return n, last
}

func token(resource string, epoch uint64) string {
	return protocol.FenceToken{ResourceKey: resource, Epoch: epoch}.String()
}

func TestRequireFence(t *testing.T) {
	onEachLedger(t, func(t *testing.T, l *ledger) {
		a := func(epoch uint64) string { return token("account:a", epoch) }
		for i, c := range []struct {
			url, token, key string
			status          int
			says            string
			writes          int // of account a, so far
		}{
			{"/?id=a", a(5), "k1", 201, "written", 1},
			{"/?id=a", a(5), "k1", 201, "written", 1}, // the same request arrived twice
			{"/?id=a", a(5), "k2", 409, "stale_fence_token", 1},
			{"/?id=a", a(5), "", 409, "stale_fence_token", 1},
			{"/?id=a", a(4), "k1", 409, "stale_fence_token", 1},
			{"/?id=a", a(6), "k1", 201, "written", 2},
			{"/?id=a", a(5), "k1", 409, "stale_fence_token", 2}, // it was applied once, but is over
			{"/?id=a", a(9), "", 201, "written", 3},
			{"/?id=a", a(9), "", 409, "stale_fence_token", 3},
			{"/?id=a&refuse=1", a(12), "k3", 422, "no such account", 3},
			{"/?id=a", a(10), "k4", 201, "written", 4}, // the refused write left no epoch behind
			{"/?id=b", token("account:b", 1), "k5", 201, "written", 4},
			{"/?id=a", "", "k6", 428, "fence_token_required", 4},
			{"/?id=a", "ft1.x.y.z", "k6", 400, "fence_token_invalid", 4},
			{"/?id=a", token("account:b", 99), "k6", 400, "fence_token_invalid", 4},
			{"/?id=a", a(0), "k6", 400, "fence_token_invalid", 4},
			{"/?id=a", a(math.MaxUint64), "k6", 500, "fence_store_failed", 4}, // does not fit into a BIGINT
		} {
			w := l.send(c.url, c.token, c.key)
			if n, _ := l.writes(t, "account:a"); w.Code != c.status || !strings.Contains(w.Body.String(), c.says) || n != c.writes {
				t.Errorf("%d: %+v: %d %s, %d writes", i, c, w.Code, w.Body, n)
			}
		}
		if w := l.send("/?id=a", a(10), "k4"); w.Header().Get("X-Repeated") != "true" {
			t.Error("the write is not told that it was applied already")
		}
		twice := httptest.NewRequest("POST", "/?id=a", nil)
		twice.Header[seigo.HeaderFenceToken] = []string{a(50), a(51)}
		w := httptest.NewRecorder()
		l.ServeHTTP(w, twice)
		if w.Code != 400 {
			t.Errorf("two tokens: %d", w.Code)
		}
	})
}

// However the writes arrive, they are applied in the order of their epochs. Only a
// comparison in the transaction of the write can promise that.
func TestFenceIsAtomicWithTheWrite(t *testing.T) {
	onEachLedger(t, func(t *testing.T, l *ledger) {
		if _, err := l.Exec(`CREATE TABLE log (n INTEGER PRIMARY KEY, epoch BIGINT)`); err != nil {
			t.Fatal(err)
		}
		l.Handler = seigo.RequireFence(seigo.SQLFences(l.DB, "fences"), account, func(w http.ResponseWriter, r *http.Request, tx *sql.Tx, f seigo.Fence, _ bool) {
			if _, err := tx.Exec(`INSERT INTO log SELECT COALESCE(MAX(n), 0) + 1, CAST($1 AS BIGINT) FROM log`, f.Epoch); err != nil {
				t.Error(err)
			}
			w.WriteHeader(http.StatusNoContent)
		})
		const writes = 40
		var wg sync.WaitGroup
		for _, epoch := range rand.Perm(writes) {
			wg.Go(func() {
				if w := l.send("/?id=a", token("account:a", uint64(epoch+1)), fmt.Sprint("k", epoch)); w.Code != 204 && w.Code != 409 {
					t.Errorf("%d %s", w.Code, w.Body)
				}
			})
		}
		wg.Wait()
		rows, err := l.Query(`SELECT epoch FROM log ORDER BY n`)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		last := 0
		for rows.Next() {
			var epoch int
			if err := rows.Scan(&epoch); err != nil {
				t.Fatal(err)
			}
			if epoch <= last {
				t.Fatalf("epoch %d was applied after %d", epoch, last)
			}
			last = epoch
		}
		if rows.Err() != nil || last != writes {
			t.Fatalf("the last write has the epoch %d: %v", last, rows.Err())
		}
	})
}

// What goes wrong when the epoch is compared first and the write comes later. This is
// the reason why a FenceStore opens the transaction.
func TestSeparateComparisonLetsAStaleWriteThrough(t *testing.T) {
	var last uint64
	var applied []uint64
	compare := func(f seigo.Fence) bool {
		ok := f.Admits(last, "")
		if ok {
			last = f.Epoch
		}
		return ok
	}
	old, newer := seigo.Fence{Epoch: 1}, seigo.Fence{Epoch: 2}
	oldMay := compare(old) // and now it is paused, until its lock is over
	if compare(newer) {
		applied = append(applied, newer.Epoch)
	}
	if oldMay {
		applied = append(applied, old.Epoch)
	}
	if fmt.Sprint(applied) != "[2 1]" {
		t.Fatalf("applied %v", applied)
	}
}

// A write that did not commit is never reported as written, and a panic leaves nothing.
func TestFenceStoreThatFails(t *testing.T) {
	onEachLedger(t, func(t *testing.T, l *ledger) {
		inner := seigo.SQLFences(l.DB, "fences")
		for name, st := range map[string]seigo.FenceStore[*sql.Tx]{
			"the commit fails": func(ctx context.Context, f seigo.Fence, write func(*sql.Tx, bool) error) error {
				return inner(ctx, f, func(tx *sql.Tx, repeated bool) error {
					if err := write(tx, repeated); err != nil {
						return err
					}
					return errors.New("the connection is gone")
				})
			},
			"it writes nothing": func(context.Context, seigo.Fence, func(*sql.Tx, bool) error) error { return nil },
		} {
			l.Handler = seigo.RequireFence(st, account, writeOnce)
			if w := l.send("/?id=a", token("account:a", 5), "k"); w.Code != 500 || strings.Contains(w.Body.String(), "written") {
				t.Errorf("%s: %d %s", name, w.Code, w.Body)
			}
		}
		l.Handler = seigo.RequireFence(inner, account, func(w http.ResponseWriter, r *http.Request, tx *sql.Tx, f seigo.Fence, repeated bool) {
			writeOnce(w, r, tx, f, repeated)
			panic("in the middle")
		})
		func() {
			defer func() { _ = recover() }()
			l.send("/?id=a", token("account:a", 5), "k")
		}()
		l.Handler = seigo.RequireFence(inner, account, writeOnce)
		if n, _ := l.writes(t, "account:a"); n != 0 {
			t.Fatalf("%d writes are left", n)
		}
		if w := l.send("/?id=a", token("account:a", 5), "k"); w.Code != 201 || w.Header().Get("X-Repeated") != "false" {
			t.Errorf("after the failures: %d, repeated %s", w.Code, w.Header().Get("X-Repeated"))
		}
	})
}
