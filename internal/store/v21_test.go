package store

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/sheringfords/seigo/internal/model"
	"github.com/sheringfords/seigo/internal/proof"
)

func textAttr(s string) model.Attribute {
	return model.Attribute{Type: model.AttributeString, Text: s}
}
func intAttr(n int64) model.Attribute { return model.Attribute{Type: model.AttributeInt, Int: n} }
func boolAttr(n int64) model.Attribute {
	return model.Attribute{Type: model.AttributeBool, Int: n}
}
func timeAttr(n int64) model.Attribute {
	return model.Attribute{Type: model.AttributeTimestamp, Int: n}
}

func attributeRun(id, tenant, at string, attributes model.Attributes) RunRecord {
	return RunRecord{ID: id, TenantID: tenant, PrincipalID: "alice", ActionName: "http:api:post:/pay", IdempotencyKey: "k-" + id,
		InputHash: "h", State: StatePending, CreatedAt: at, UpdatedAt: at, SearchAttributes: attributes}
}

// A run and its attributes are written together or not at all, whichever method
// creates the run. The bad row comes last, so the database has taken the others.
func TestAttributesCommitWithTheRun(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		ctx := t.Context()
		for name, create := range map[string]func(RunRecord) (bool, error){
			"CreateRun": func(r RunRecord) (bool, error) { return true, db.b.CreateRun(ctx, r) },
			"CreateRunIfNotExists": func(r RunRecord) (bool, error) {
				_, created, err := db.b.CreateRunIfNotExists(ctx, r)
				return created, err
			},
			"CreateRunWithEventIfNotExists": func(r RunRecord) (bool, error) {
				_, created, err := db.b.CreateRunWithEventIfNotExists(ctx, id, r, AdmittedEvent(r, "test"))
				return created, err
			},
		} {
			good := model.Attributes{"amount": intAttr(-7), "customer": textAttr("Zoë"), "paid": boolAttr(1), "due": timeAttr(1_700_000_000_123_456)}
			r := attributeRun("run-"+name, "acme", "2026-01-01T00:00:00.000000Z", model.Attributes{"amount": intAttr(5), "zzz": {Type: "no such type", Int: 1}})
			if created, err := create(r); err == nil {
				t.Fatalf("%s: created=%v although an attribute was refused", name, created)
			}
			if _, err := db.b.GetRunByID(ctx, r.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("%s: a run without its attributes: %v", name, err)
			}
			if n := db.count(`SELECT (SELECT COUNT(*) FROM run_attributes WHERE run_id = '` + r.ID + `') + (SELECT COUNT(*) FROM events WHERE run_id = '` + r.ID + `')`); n != 0 {
				t.Fatalf("%s: %d rows of a run that does not exist", name, n)
			}
			r.SearchAttributes = good
			if created, err := create(r); err != nil || !created {
				t.Fatalf("%s: %v %v", name, created, err)
			}
			if got, err := db.b.RunAttributes(ctx, r.ID); err != nil || !reflect.DeepEqual(got, good) {
				t.Fatalf("%s: %+v %v", name, got, err)
			}
			if name == "CreateRun" {
				continue
			}
			// The second call of a key changes nothing.
			again := r
			again.ID, again.SearchAttributes = r.ID+"-again", model.Attributes{"amount": intAttr(8)}
			if created, err := create(again); err != nil || created {
				t.Fatalf("%s again: %v %v", name, created, err)
			}
			if got, err := db.b.RunAttributes(ctx, again.ID); err != nil || got != nil {
				t.Fatalf("%s again: %+v %v", name, got, err)
			}
		}
	})
}

// matches says in Go what a query means.
func (q RunQuery) matches(r RunRecord) bool {
	begins := func(s string) bool { return strings.HasPrefix(r.ActionName, s) }
	prefix, isPrefix := strings.CutSuffix(q.Action, "*")
	if !q.AllTenants && r.TenantID != q.Tenant || q.State != "" && r.State != q.State || q.Principal != "" && r.PrincipalID != q.Principal ||
		isPrefix && !begins(prefix) || !isPrefix && q.Action != "" && r.ActionName != q.Action ||
		q.Target != "" && !begins("http:"+q.Target+":") && !begins("mcp-http:"+q.Target+":") {
		return false
	}
	for name, f := range q.Attributes {
		a, ok := r.SearchAttributes[name]
		if !ok {
			return false
		}
		for _, c := range []struct {
			want *model.Attribute
			ok   func(int) bool
		}{{f.Is, func(n int) bool { return n == 0 }}, {f.Min, func(n int) bool { return n >= 0 }}, {f.Max, func(n int) bool { return n <= 0 }}} {
			if c.want != nil && (a.Type != c.want.Type || !c.ok(cmp.Or(cmp.Compare(a.Text, c.want.Text), cmp.Compare(a.Int, c.want.Int)))) {
				return false
			}
		}
	}
	return true
}

func newestRunFirst(a, b RunRecord) int {
	return cmp.Or(strings.Compare(b.CreatedAt, a.CreatedAt), strings.Compare(b.ID, a.ID))
}

func pagesOf(ctx context.Context, b Backend, q RunQuery) (runs []RunRecord, err error) {
	for {
		page, err := b.QueryRuns(ctx, q)
		if err != nil {
			return nil, err
		}
		if want := cmp.Or(q.Limit, MaxRunPage); len(page.Runs) > want || page.Next != "" && len(page.Runs) != want {
			return nil, fmt.Errorf("a page of %d runs, and the limit is %d (next %q)", len(page.Runs), want, page.Next)
		}
		runs = append(runs, page.Runs...)
		if page.Next == "" {
			return runs, nil
		}
		q.Cursor = page.Next
	}
}

func runIDs(runs []RunRecord) (ids []string) {
	for _, r := range runs {
		ids = append(ids, r.ID)
	}
	return ids
}

// Random queries over random runs return what the model says, in one order, however
// the pages are cut. Many runs share a time, and the IDs sort differently in most
// locales of PostgreSQL than by their bytes.
func TestQueryRunsMatchesTheModel(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		rng := rand.New(rand.NewPCG(39, 21))
		pick := func(of ...string) string { return of[rng.IntN(len(of))] }
		b, ctx := open(), t.Context()
		tenants, principals := []string{"acme", "globex", "default"}, []string{"alice", "bob"}
		actions := []string{"http:api:post:/pay", "http:api2:post:/pay", "mcp-http:api:pay", "mcp:api:pay", "HTTP:api:post:/pay", "deploy"}
		attribute := func(name string) model.Attribute {
			switch name {
			case "customer":
				return textAttr(pick("a", "A", "ä", "a b", "%", "true", "1"))
			case "amount":
				return intAttr(int64(rng.IntN(9) - 4))
			case "paid":
				return boolAttr(int64(rng.IntN(2)))
			case "due":
				return timeAttr(int64(rng.IntN(5)) * 1_000_000)
			default: // the type of this one was changed in the configuration
				if rng.IntN(2) == 0 {
					return intAttr(1)
				}
				return boolAttr(1)
			}
		}
		names := []string{"customer", "amount", "paid", "due", "changed"}
		var all []RunRecord
		for i := range 400 {
			r := attributeRun(fmt.Sprintf("%s%s%03d", pick("a", "B", "c"), pick("-", "_", "", " "), i), pick(tenants...),
				fmt.Sprintf("2026-01-01T00:00:%02d.000000Z", rng.IntN(20)), model.Attributes{})
			r.PrincipalID, r.ActionName, r.State = pick(principals...), pick(actions...), pick(AllRunStates()...)
			for _, name := range names {
				if rng.IntN(4) > 0 {
					r.SearchAttributes[name] = attribute(name)
				}
			}
			if len(r.SearchAttributes) == 0 {
				r.SearchAttributes = nil
			}
			if err := b.CreateRun(ctx, r); err != nil {
				t.Fatal(err)
			}
			all = append(all, r)
		}
		slices.SortFunc(all, newestRunFirst)
		some := 0
		for range 400 {
			q := RunQuery{Limit: 1 + rng.IntN(MaxRunPage)}
			if q.Tenant = pick(append(tenants, "", "nobody")...); q.Tenant == "" {
				q.AllTenants = true
			}
			if rng.IntN(5) == 0 {
				q.State = pick(AllRunStates()...)
			}
			if rng.IntN(5) == 0 {
				q.Principal = pick(principals...)
			}
			switch rng.IntN(8) {
			case 0:
				q.Action = pick(actions...)
			case 1:
				q.Action = pick("http:*", "*", "mcp*", "%*", "http:api_*")
			case 2:
				q.Target = pick("api", "api2", "ap", "a%")
			}
			for _, name := range names {
				if rng.IntN(4) > 0 {
					continue
				}
				x, y := attribute(name), attribute(name)
				f := AttributeFilter{Is: &x}
				if (name == "amount" || name == "due") && rng.IntN(2) == 0 {
					f = [...]AttributeFilter{{Min: &x}, {Max: &x}, {Min: &x, Max: &y}}[rng.IntN(3)]
				}
				if q.Attributes == nil {
					q.Attributes = map[string]AttributeFilter{}
				}
				q.Attributes[name] = f
			}
			var want []RunRecord
			for _, r := range all {
				if q.matches(r) {
					want = append(want, r)
				}
			}
			got, err := pagesOf(ctx, b, q)
			if err != nil || !slices.Equal(runIDs(got), runIDs(want)) {
				t.Fatalf("%+v:\n got %q %v\nwant %q", q, runIDs(got), err, runIDs(want))
			}
			for i := range got {
				if !reflect.DeepEqual(got[i].SearchAttributes, want[i].SearchAttributes) || got[i].TenantID != want[i].TenantID {
					t.Fatalf("run %s: %+v, want %+v", got[i].ID, got[i], want[i])
				}
			}
			if len(want) > 0 {
				some++
			}
		}
		if some < 150 {
			t.Fatalf("only %d queries found a run", some)
		}
		// The older lists have the same order.
		if got, err := b.ListRuns(ctx, 1000); err != nil || !slices.Equal(runIDs(got), runIDs(all)) {
			t.Fatalf("ListRuns: %q %v", runIDs(got), err)
		}
	})
}

// No cursor opens the runs of another tenant, whether it is one of theirs or made up.
func TestRunCursorNeverCrossesTenants(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		b, ctx := open(), t.Context()
		is := textAttr("shared")
		filter := map[string]AttributeFilter{"customer": {Is: &is}}
		for i := range 20 {
			tenant := []string{"acme", "globex"}[i%2]
			if err := b.CreateRun(ctx, attributeRun(fmt.Sprintf("%s-%02d", tenant, i), tenant, fmt.Sprintf("2026-01-01T00:00:%02d.000000Z", i), model.Attributes{"customer": is})); err != nil {
				t.Fatal(err)
			}
		}
		for _, attributes := range []map[string]AttributeFilter{nil, filter} {
			acme, globex := RunQuery{Tenant: "acme", Limit: 3, Attributes: attributes}, RunQuery{Tenant: "globex", Limit: 3, Attributes: attributes}
			page, err := b.QueryRuns(ctx, acme)
			if err != nil || len(page.Runs) != 3 || page.Next == "" {
				t.Fatalf("%+v %v", page, err)
			}
			globex.Cursor = page.Next
			if got, err := b.QueryRuns(ctx, globex); !errors.Is(err, ErrRunCursor) || len(got.Runs) != 0 {
				t.Fatalf("the cursor of another tenant: %q %v", runIDs(got.Runs), err)
			}
			// Everything about it is right but the run, which belongs to acme.
			globex.Cursor = runCursor{Version: 1, At: page.Runs[2].CreatedAt, ID: page.Runs[2].ID, Query: globex.fingerprint()}.String()
			got, err := b.QueryRuns(ctx, globex)
			if err != nil || !slices.Equal(runIDs(got.Runs), []string{"globex-13", "globex-11", "globex-09"}) {
				t.Fatalf("a forged cursor: %q %v", runIDs(got.Runs), err)
			}
			// A cursor for all tenants is none for one.
			every, err := b.QueryRuns(ctx, RunQuery{AllTenants: true, Limit: 3, Attributes: attributes})
			if err != nil || every.Next == "" {
				t.Fatal(err)
			}
			acme.Cursor = every.Next
			if _, err := b.QueryRuns(ctx, acme); !errors.Is(err, ErrRunCursor) {
				t.Fatalf("a cursor for all tenants: %v", err)
			}
		}
	})
}

func TestRunQueryRefusals(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		b, ctx := open(), t.Context()
		one, yes, text := intAttr(1), boolAttr(1), textAttr("a")
		zero, broken, odd, untyped := textAttr("a\x00"), textAttr("\xff"), model.Attribute{Type: "float", Int: 1}, model.Attribute{Int: 1}
		for name, q := range map[string]RunQuery{
			"no tenant":              {},
			"a tenant and all":       {Tenant: "acme", AllTenants: true},
			"limit":                  {Tenant: "acme", Limit: MaxRunPage + 1},
			"negative limit":         {Tenant: "acme", Limit: -1},
			"state":                  {Tenant: "acme", State: "pending"},
			"zero byte":              {Tenant: "acme", Action: "a\x00"},
			"bad UTF-8":              {Tenant: "acme", Principal: "\xff"},
			"no value":               {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {}}},
			"value and range":        {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Is: &one, Min: &one}}},
			"range of two types":     {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Min: &one, Max: &yes}}},
			"range of a bool":        {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Min: &yes}}},
			"range of text":          {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Max: &text}}},
			"name with a zero byte":  {Tenant: "acme", Attributes: map[string]AttributeFilter{"a\x00": {Is: &one}}},
			"name of bad UTF-8":      {Tenant: "acme", Attributes: map[string]AttributeFilter{"\xff": {Is: &one}}},
			"value with a zero byte": {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Is: &zero}}},
			"value of bad UTF-8":     {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Is: &broken}}},
			"unknown type":           {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Is: &odd}}},
			"range from no type":     {Tenant: "acme", Attributes: map[string]AttributeFilter{"a": {Min: &untyped, Max: &one}}},
			"a bad one behind a cut": {Tenant: "acme", Cursor: "x", Limit: 1000},
		} {
			if _, err := b.QueryRuns(ctx, q); !errors.Is(err, ErrRunQuery) {
				t.Errorf("%s: %v", name, err)
			}
		}
		q := RunQuery{Tenant: "acme"}
		good := runCursor{Version: 1, At: "2026-01-01T00:00:00.000000Z", ID: "r", Query: q.fingerprint()}
		with := func(change func(*runCursor)) string {
			c := good
			change(&c)
			return c.String()
		}
		raw := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		for name, cursor := range map[string]string{
			"not base64":      "%%%",
			"not JSON":        raw("nonsense"),
			"another version": with(func(c *runCursor) { c.Version = 2 }),
			"no run":          with(func(c *runCursor) { c.ID = "" }),
			"zero byte":       with(func(c *runCursor) { c.ID = "a\x00" }),
			"line break":      with(func(c *runCursor) { c.At = "\n" }),
			"another query":   with(func(c *runCursor) { c.Query = RunQuery{Tenant: "acme", State: StateFailed}.fingerprint() }),
			"unknown field":   raw(strings.Replace(string(mustDecode(t, good.String())), "{", `{"x":1,`, 1)),
			"too long":        with(func(c *runCursor) { c.ID = strings.Repeat("a", maxRunCursor) }),
		} {
			q.Cursor = cursor
			if _, err := b.QueryRuns(ctx, q); !errors.Is(err, ErrRunCursor) {
				t.Errorf("%s: %v", name, err)
			}
		}
		q.Cursor = good.String()
		if _, err := b.QueryRuns(ctx, q); err != nil {
			t.Errorf("a good one: %v", err)
		}
	})
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// While runs are created, a reader gets every run that was there before its first page
// exactly once, in order. The new runs have times before, between and after the old ones.
func TestPagesUnderConcurrentInserts(t *testing.T) {
	OnEachTestBackend(t, func(t *testing.T, open func() Backend) {
		b, ctx := open(), t.Context()
		is := textAttr("c1")
		at := func(n int) string { return time.Unix(1_800_000_000+int64(n/4), 0).UTC().Format(createdAtFormat) }
		var before []RunRecord
		for i := range 60 {
			r := attributeRun(fmt.Sprintf("old-%03d", i), "acme", at(i*3), model.Attributes{"customer": is})
			if err := b.CreateRun(ctx, r); err != nil {
				t.Fatal(err)
			}
			before = append(before, r)
		}
		slices.SortFunc(before, newestRunFirst)
		var writers sync.WaitGroup
		done := make(chan struct{})
		for w := range 4 {
			writers.Go(func() {
				for i := range 40 {
					r := attributeRun(fmt.Sprintf("new-%d-%03d", w, i), "acme", at((i*7+w*50)%260), model.Attributes{"customer": is})
					if err := b.CreateRun(ctx, r); err != nil {
						t.Errorf("insert: %v", err)
						return
					}
				}
			})
		}
		go func() { writers.Wait(); close(done) }()
		scan := func(q RunQuery) {
			got, err := pagesOf(ctx, b, q)
			if err != nil {
				t.Errorf("%+v: %v", q, err)
				return
			}
			var old []string
			for i, r := range got {
				if i > 0 && newestRunFirst(got[i-1], r) >= 0 {
					t.Errorf("%s comes after %s", r.ID, got[i-1].ID)
				}
				if strings.HasPrefix(r.ID, "old-") {
					old = append(old, r.ID)
				}
			}
			if !slices.Equal(old, runIDs(before)) {
				t.Errorf("%+v: the runs from before are %q", q, old)
			}
		}
		queries := []RunQuery{{Tenant: "acme", Limit: 7}, {Tenant: "acme", Limit: 7, Attributes: map[string]AttributeFilter{"customer": {Is: &is}}}, {AllTenants: true, Limit: 9}}
		for busy := true; busy && !t.Failed(); {
			select {
			case <-done:
				busy = false
			default:
			}
			for _, q := range queries {
				scan(q)
			}
		}
		writers.Wait()
		if got, err := pagesOf(ctx, b, queries[1]); err != nil || len(got) != 60+160 {
			t.Fatalf("%d runs at the end, %v", len(got), err)
		}
	})
}

// planQueries are the ways in which QueryRuns reads, with the index that each needs
// and the part of it that is sought.
func planQueries() []struct {
	name, index string
	q           RunQuery
	sorted      bool // the index has the order of the page
} {
	customer, ten, twenty, yes, from := textAttr("c7"), intAttr(10), intAttr(12), boolAttr(1), timeAttr(1_700_000_000_000_000)
	by := func(name string, f AttributeFilter) RunQuery {
		return RunQuery{Tenant: "acme", Attributes: map[string]AttributeFilter{name: f}}
	}
	both := by("customer", AttributeFilter{Is: &customer})
	both.Attributes["amount"], both.State = AttributeFilter{Min: &ten}, StateFailed
	return []struct {
		name, index string
		q           RunQuery
		sorted      bool
	}{
		{"tenant", "idx_runs_tenant_newest", RunQuery{Tenant: "acme"}, true},
		{"every tenant", "idx_runs_newest", RunQuery{AllTenants: true}, true},
		{"text", "idx_run_attributes_text", by("customer", AttributeFilter{Is: &customer}), true},
		{"int", "idx_run_attributes_int", by("amount", AttributeFilter{Is: &ten}), true},
		{"bool", "idx_run_attributes_int", by("paid", AttributeFilter{Is: &yes}), true},
		{"text, a range and a state", "idx_run_attributes_text", both, true},
		{"range of int", "idx_run_attributes_int", by("amount", AttributeFilter{Min: &ten, Max: &twenty}), false},
		{"range of time", "idx_run_attributes_int", by("due", AttributeFilter{Min: &from}), false},
	}
}

func TestRunQueriesSeekSQLite(t *testing.T) {
	st := sqliteMigrationDB(t).b.(*Store)
	for _, c := range planQueries() {
		for _, after := range []*runCursor{nil, {At: "2026-01-01T00:00:00.000000Z", ID: "r"}} {
			stmt, args := c.q.sql(after, 101, "")
			var plan []string
			err := sqliteShadowTx{st.rdb}.query(t.Context(), `EXPLAIN QUERY PLAN `+stmt, func(scan func(...any) error) error {
				var id, parent, unused int
				var detail string
				err := scan(&id, &parent, &unused, &detail)
				plan = append(plan, detail)
				return err
			}, args...)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(plan, "\n")
			// Without a tenant and a place, the first page is the start of the index.
			walk := c.q.AllTenants && after == nil
			if !walk && strings.Contains(text, "SCAN") || walk && !strings.Contains(text, "SCAN runs USING INDEX "+c.index) || !strings.Contains(text, "INDEX "+c.index) {
				t.Errorf("%s: %s", c.name, text)
			}
			if after != nil && c.sorted && !strings.Contains(text, ")<(?,?)") {
				t.Errorf("%s: the place is not sought: %s", c.name, text)
			}
			// The outer statement sorts one page. The inner one must not sort at all.
			if lead := c.q.leading(); c.sorted && (lead == "" && strings.Contains(text, "TEMP B-TREE") || strings.Count(text, "TEMP B-TREE FOR ORDER BY") > 1) {
				t.Errorf("%s: sorts more than the page: %s", c.name, text)
			}
		}
	}
}

func TestRunQueriesSeekPostgres(t *testing.T) {
	db := postgresMigrationDB(t)
	pg := db.b.(*PostgresStore)
	for _, q := range []string{
		`INSERT INTO runs (id, tenant_id, principal_id, action_name, idempotency_key, input_json, input_hash, state, created_at, updated_at)
		 SELECT 'r' || i, CASE WHEN i % 10 = 0 THEN 'acme' ELSE 'globex' END, 'p', 'a', 'k' || i, '{}', 'h', 'FAILED',
		        to_char(timestamp '2026-01-01' + i * interval '1 second', 'YYYY-MM-DD"T"HH24:MI:SS".000000Z"'), '' FROM generate_series(1, 20000) i`,
		`INSERT INTO run_attributes SELECT id, tenant_id, 'customer', 'string', 'c' || (substr(id, 2)::int / 10 % 50), NULL, created_at FROM runs`,
		`INSERT INTO run_attributes SELECT id, tenant_id, 'amount', 'int', NULL, substr(id, 2)::int / 10 % 500, created_at FROM runs`,
		`INSERT INTO run_attributes SELECT id, tenant_id, 'paid', 'bool', NULL, substr(id, 2)::int / 10 % 2, created_at FROM runs`,
		`INSERT INTO run_attributes SELECT id, tenant_id, 'due', 'timestamp', NULL, 1700000000000000 - 1950000000 + substr(id, 2)::bigint * 100000, created_at FROM runs`,
		`ANALYZE runs`, `ANALYZE run_attributes`,
	} {
		if err := db.exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range planQueries() {
		for _, after := range []*runCursor{nil, {At: "2026-01-01T03:00:00.000000Z", ID: "r"}} {
			stmt, args := c.q.sql(after, 101, pgBytewise)
			rows, err := pg.pool.Query(t.Context(), `EXPLAIN `+stmt, args...)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(plan, "\n")
			if strings.Contains(text, "Seq Scan") || !strings.Contains(text, c.index) {
				t.Errorf("%s: %s", c.name, text)
			}
			if after != nil && c.sorted && !strings.Contains(text, "ROW(") {
				t.Errorf("%s: the place is not sought: %s", c.name, text)
			}
			if sorts := strings.Count(text, "Sort Key"); c.sorted && (c.q.leading() == "" && sorts > 0 || sorts > 1) {
				t.Errorf("%s: sorts more than the page: %s", c.name, text)
			}
		}
	}
}

// Runs from before the migration have no attributes, and the lists have them.
func TestMigrationV21KeepsOldRuns(t *testing.T) {
	eachMigrationDB(t, func(t *testing.T, db migrationDB) {
		for _, q := range []string{`DROP TABLE run_attributes`, `DROP INDEX idx_runs_newest`, `DROP INDEX idx_runs_tenant_newest`,
			`CREATE INDEX idx_runs_created_at ON runs(created_at DESC)`, `CREATE INDEX idx_runs_tenant_created ON runs(tenant_id, created_at DESC)`,
			`DELETE FROM schema_migrations WHERE version = 21`} {
			if err := db.exec(q); err != nil {
				t.Fatal(err)
			}
		}
		for i := range 3 {
			if err := db.b.CreateRun(t.Context(), attributeRun(fmt.Sprint("r", i), "acme", "2026-01-01T00:00:00.000000Z", nil)); err != nil {
				t.Fatal(err)
			}
		}
		b, err := db.reopen()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = b.Close() }()
		got, err := pagesOf(t.Context(), b, RunQuery{Tenant: "acme", Limit: 2})
		if err != nil || !slices.Equal(runIDs(got), []string{"r2", "r1", "r0"}) || got[0].SearchAttributes != nil {
			t.Fatalf("%+v %v", got, err)
		}
		catalog := `sqlite_master WHERE type = 'index' AND name`
		if _, isPG := b.(*PostgresStore); isPG {
			catalog = `pg_indexes WHERE schemaname = current_schema() AND indexname`
			// Whatever the locale of the database is.
			if n := db.count(`SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexdef LIKE '%created_at COLLATE "C" DESC, % COLLATE "C" DESC)%'`); n != 4 {
				t.Fatalf("%d indexes compare by bytes", n)
			}
		}
		if n := db.count(`SELECT COUNT(*) FROM ` + catalog + ` IN ('idx_runs_created_at', 'idx_runs_tenant_created')`); n != 0 {
			t.Fatalf("%d of the old indexes are still there", n)
		}
	})
}
