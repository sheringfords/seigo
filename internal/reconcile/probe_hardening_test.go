package reconcile_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
)

func TestStripeProbeReadsEveryPageOfTheRightAccount(t *testing.T) {
	const total = 250
	hit, endless, silent := -1, false, false
	created := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Header.Get("Stripe-Account") != "acct_1" || q.Get("created[gte]") != strconv.FormatInt(created.Add(-time.Hour).Unix(), 10) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		from := 0
		if after := q.Get("starting_after"); after != "" {
			from, _ = strconv.Atoi(strings.TrimPrefix(after, "re_"))
			from++
		}
		var data []map[string]any
		for i := from; i < from+100 && (i < total || endless); i++ {
			item := map[string]any{"id": fmt.Sprintf("re_%d", i), "status": "succeeded", "metadata": map[string]string{"seigo_key": "other"}}
			if i == hit {
				item["metadata"] = map[string]string{"seigo_key": "key-1"}
			}
			data = append(data, item)
		}
		out := map[string]any{"data": data}
		if !silent {
			out["has_more"] = endless || from+100 < total
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	d, err := reconcile.FromConfig(&config.ReconcileConfig{Driver: "stripe", BaseURL: srv.URL, Resource: "refunds"})
	if err != nil {
		t.Fatal(err)
	}
	probe := func(stamp string) reconcile.Verdict {
		inputs := map[string]string{}
		reconcile.StripeFacts{Stamp: stamp, Account: "acct_1"}.Record(inputs)
		return d.Probe(context.Background(), reconcile.ProbeRequest{RunID: "run-1", IdempotencyKey: "key-1", CreatedAt: created.Format(time.RFC3339Nano), Inputs: inputs}).Verdict
	}
	if v := probe("seigo_key"); v != reconcile.VerdictConfirmedAbsent {
		t.Errorf("three complete pages without the key: %s", v)
	}
	if v := probe(""); v != reconcile.VerdictInconclusive {
		t.Errorf("the call was not stamped: %s", v)
	}
	hit = 230
	if v := probe("seigo_key"); v != reconcile.VerdictConfirmedCommitted {
		t.Errorf("the object is on the third page: %s", v)
	}
	hit, silent = -1, true
	if v := probe("seigo_key"); v != reconcile.VerdictInconclusive {
		t.Errorf("has_more is missing: %s", v)
	}
	silent, endless = false, true
	if v := probe("seigo_key"); v != reconcile.VerdictInconclusive {
		t.Errorf("the list does not end: %s", v)
	}
}

func TestStampStripe(t *testing.T) {
	form, err := reconcile.StampStripe([]byte("amount=5&metadata[a]=b"), true, "seigo_key", "k&1", "run-1")
	if err != nil || string(form) != "amount=5&metadata[a]=b&metadata%5Bseigo_key%5D=k%261&metadata%5Bseigo_run_id%5D=run-1" {
		t.Fatalf("%s %v", form, err)
	}
	doc, err := reconcile.StampStripe([]byte(`{"metadata":{"a":"b"},"amount":12345678901234567}`), false, "seigo_key", "k", "run-1")
	if err != nil || string(doc) != `{"amount":12345678901234567,"metadata":{"a":"b","seigo_key":"k","seigo_run_id":"run-1"}}` {
		t.Fatalf("%s %v", doc, err)
	}
	for _, bad := range []string{`[]`, `null`, ``, `{"metadata":"x"}`, `{"metadata":null}`} {
		if out, err := reconcile.StampStripe([]byte(bad), false, "seigo_key", "k", "r"); err == nil {
			t.Errorf("%s was stamped as %s", bad, out)
		}
	}
}

func TestGitHubMarkerMustBeExact(t *testing.T) {
	const key = "sk1_0123456789abcdef"
	created := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	text, at := "", created.Add(time.Minute)
	repoStatus, name := http.StatusOK, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/pulls"):
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"number": 1, "title": text, "created_at": at, "head": map[string]any{"ref": "topic"}}})
		case strings.HasSuffix(r.URL.Path, "/comments"):
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"id": 1, "body": text, "created_at": at}})
		case r.URL.Path == "/repos/acme/app":
			w.WriteHeader(repoStatus)
		case name != "":
			_, _ = fmt.Fprintf(w, `{"tag_name":%q,"ref":%q}`, name, "refs/tags/"+name)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	probe := func(kind, match string) reconcile.Verdict {
		return (&reconcile.GitHubDriver{BaseURL: srv.URL, Repo: "acme/app", Kind: kind, Match: match}).Probe(context.Background(),
			reconcile.ProbeRequest{IdempotencyKey: key, CreatedAt: created.Format(time.RFC3339Nano)}).Verdict
	}
	const yes, no, unknown = reconcile.VerdictConfirmedCommitted, reconcile.VerdictConfirmedAbsent, reconcile.VerdictInconclusive
	for _, c := range []struct {
		text, match string
		want        reconcile.Verdict
	}{
		{"v1.2", "v1.2", yes},
		{"v1.20", "v1.2", unknown},
		{"v1.2-rc1", "v1.2", unknown},
		{"Revert v1.2", "v1.2", unknown},
		{"Release v2", "v1.2", no},
		{"Refund " + key, "", yes},
		{"Refund (" + key + ")", "seigo:{{.idempotency_key}}", no},
		{"Refund (seigo:" + key + ")", "seigo:{{.idempotency_key}}", yes},
		{key + "0", "", unknown},
		{"x" + key, "", unknown},
		{key + "/2 and " + key, "", yes},
	} {
		text = c.text
		for _, kind := range []string{"pr", "comment"} {
			if got := probe(kind, c.match); got != c.want {
				t.Errorf("%s %q for %q: %s, want %s", kind, c.text, c.match, got, c.want)
			}
		}
	}
	text = "done\n<!-- deploy v1.2 -->\n"
	if got := probe("comment", "<!-- deploy v1.2 -->"); got != yes {
		t.Errorf("a marker on its own line: %s", got)
	}
	if got := probe("pr", "topic"); got != yes {
		t.Errorf("the branch name: %s", got)
	}
	text, at = "v1.2", created.Add(-48*time.Hour)
	for _, kind := range []string{"pr", "comment"} {
		if got := probe(kind, "v1.2"); got != unknown {
			t.Errorf("a %s from before the run: %s", kind, got)
		}
	}
	for _, kind := range []string{"release", "tag"} {
		name, repoStatus = "", http.StatusOK
		if got := probe(kind, "v1.2"); got != no {
			t.Errorf("no %s in a visible repository: %s", kind, got)
		}
		repoStatus = http.StatusNotFound
		if got := probe(kind, "v1.2"); got != unknown {
			t.Errorf("no %s, but the repository is hidden: %s", kind, got)
		}
		if name = "v1.2"; probe(kind, "v1.2") != yes {
			t.Errorf("the %s exists", kind)
		}
		if name = "v1.20"; probe(kind, "v1.2") != unknown {
			t.Errorf("another %s was taken for it", kind)
		}
	}
}

// The tests below need a throwaway PostgreSQL primary, and for the standby a
// second server that replicates from it.
func pgProbe(t *testing.T, dsn string, timeout time.Duration) reconcile.ProbeResult {
	t.Helper()
	d, err := reconcile.FromConfig(&config.ReconcileConfig{Driver: "postgres", DSN: dsn, Timeout: timeout.String(),
		Query: "SELECT EXISTS(SELECT 1 FROM seigo_probe WHERE k = $1)", Args: []string{"{{.idempotency_key}}"}})
	if err != nil {
		t.Fatal(err)
	}
	return d.Probe(context.Background(), reconcile.ProbeRequest{IdempotencyKey: t.Name()})
}

func pgOpen(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

func pgExec(t *testing.T, c interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, sql string, args ...any) {
	t.Helper()
	if _, err := c.Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func TestPostgresProbeWaitsForOpenTransactions(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN is not set")
	}
	ctx := context.Background()
	c := pgOpen(t, dsn)
	pgExec(t, c, "CREATE TABLE IF NOT EXISTS seigo_probe (k text PRIMARY KEY)")
	pgExec(t, c, "DELETE FROM seigo_probe WHERE k = $1", t.Name())

	if r := pgProbe(t, dsn, 5*time.Second); r.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("quiet primary: %+v", r)
	}
	tx, err := pgOpen(t, dsn).Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pgExec(t, tx, "INSERT INTO seigo_probe VALUES ($1)", t.Name())
	if r := pgProbe(t, dsn, time.Second); r.Verdict != reconcile.VerdictInconclusive || r.Evidence["open_transactions"] == nil {
		t.Fatalf("the write is still open: %+v", r)
	}
	done := make(chan error, 1)
	go func() { time.Sleep(300 * time.Millisecond); done <- tx.Commit(ctx) }()
	if r := pgProbe(t, dsn, 10*time.Second); r.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Fatalf("the write committed while the probe waited: %+v", r)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// The sql driver uses the same checks for PostgreSQL.
	pgExec(t, c, "DELETE FROM seigo_probe WHERE k = $1", t.Name())
	if tx, err = pgOpen(t, dsn).Begin(ctx); err != nil {
		t.Fatal(err)
	}
	pgExec(t, tx, "INSERT INTO seigo_probe VALUES ($1)", t.Name())
	viaSQL := &reconcile.SQLDriver{DriverName: "pgx", DSN: dsn, Query: "SELECT EXISTS(SELECT 1 FROM seigo_probe WHERE k = '" + t.Name() + "')", Timeout: time.Second}
	if r := viaSQL.Probe(ctx, reconcile.ProbeRequest{}); r.Verdict != reconcile.VerdictInconclusive {
		t.Fatalf("sql driver, open write: %+v", r)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if r := viaSQL.Probe(ctx, reconcile.ProbeRequest{}); r.Verdict != reconcile.VerdictConfirmedAbsent {
		t.Fatalf("sql driver, rolled back: %+v", r)
	}
	pgExec(t, c, "DROP TABLE seigo_probe")
}

func TestPostgresProbePreparedTransaction(t *testing.T) {
	dsn := os.Getenv("SEIGO_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SEIGO_TEST_PG_DSN is not set")
	}
	c := pgOpen(t, dsn)
	var limit string
	if err := c.QueryRow(context.Background(), "SHOW max_prepared_transactions").Scan(&limit); err != nil || limit == "0" {
		t.Skip("max_prepared_transactions is 0")
	}
	pgExec(t, c, "CREATE TABLE IF NOT EXISTS seigo_probe (k text PRIMARY KEY)")
	pgExec(t, c, "BEGIN")
	pgExec(t, c, "INSERT INTO seigo_probe VALUES ('"+t.Name()+"')")
	pgExec(t, c, "PREPARE TRANSACTION 'seigo_probe'")
	if r := pgProbe(t, dsn, time.Second); r.Verdict != reconcile.VerdictInconclusive {
		t.Errorf("a prepared write: %+v", r)
	}
	pgExec(t, c, "COMMIT PREPARED 'seigo_probe'")
	if r := pgProbe(t, dsn, 5*time.Second); r.Verdict != reconcile.VerdictConfirmedCommitted {
		t.Errorf("committed: %+v", r)
	}
	pgExec(t, c, "DROP TABLE seigo_probe")
}

func TestPostgresProbeOnAStandbyNeverSaysAbsent(t *testing.T) {
	dsn, standby := os.Getenv("SEIGO_TEST_PG_DSN"), os.Getenv("SEIGO_TEST_PG_STANDBY_DSN")
	if dsn == "" || standby == "" {
		t.Skip("SEIGO_TEST_PG_STANDBY_DSN is not set")
	}
	c := pgOpen(t, dsn)
	pgExec(t, c, "CREATE TABLE IF NOT EXISTS seigo_probe (k text PRIMARY KEY)")
	replicated := func() bool {
		var ok bool
		err := pgOpen(t, standby).QueryRow(context.Background(), "SELECT to_regclass('seigo_probe') IS NOT NULL").Scan(&ok)
		return err == nil && ok
	}
	for i := 0; !replicated(); i++ {
		if i > 100 {
			t.Fatal("the table did not reach the standby")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if r := pgProbe(t, standby, 5*time.Second); r.Verdict != reconcile.VerdictInconclusive || r.Evidence["standby"] != true {
		t.Errorf("absent on a standby: %+v", r)
	}
	pgExec(t, c, "DROP TABLE seigo_probe")
}
