package store

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/model"
)

// Migration v21: search attributes, and lists of runs that are read page by page.
//
// Runs have one total order, newest first: created_at and then id, both compared by
// their bytes. A page begins after the last run of the page before it, so new runs
// never move the pages that follow. created_at and id of a run never change.

// pgBytewise makes PostgreSQL compare text like SQLite does. Its default order
// belongs to the locale of the database, and can change with the operating system.
const pgBytewise = ` COLLATE "C"`

// v21Migrations returns the statements of migration v21. The table repeats tenant_id
// and created_at of the run, so that one index has the runs with a value in their
// order. Its two indexes cover either type of value.
func v21TableMigrations(collate string) []string {
	order := func(at, id string) string { return at + collate + ` DESC, ` + id + collate + ` DESC)` }
	return []string{
		`CREATE TABLE IF NOT EXISTS run_attributes (
			run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
			tenant_id TEXT NOT NULL,
			name TEXT NOT NULL,
			type TEXT NOT NULL CHECK (type IN ('string', 'int', 'bool', 'timestamp')),
			value_text TEXT,
			value_int BIGINT,
			created_at TEXT NOT NULL,
			PRIMARY KEY (run_id, name),
			CHECK ((type = 'string') = (value_text IS NOT NULL) AND (type = 'string') = (value_int IS NULL))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_run_attributes_text ON run_attributes(tenant_id, name, value_text, ` + order("created_at", "run_id") + ` WHERE value_text IS NOT NULL`,
		`CREATE INDEX IF NOT EXISTS idx_run_attributes_int ON run_attributes(tenant_id, name, type, value_int, ` + order("created_at", "run_id") + ` WHERE value_int IS NOT NULL`,
	}
}

func v21ConcurrentIndexes(collate string) []string {
	order := func(at, id string) string { return at + collate + ` DESC, ` + id + collate + ` DESC)` }
	return []string{
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_runs_tenant_newest ON runs(tenant_id, ` + order("created_at", "id"),
		`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_runs_newest ON runs(` + order("created_at", "id"),
		// The new ones take their place.
		`DROP INDEX CONCURRENTLY IF EXISTS idx_runs_tenant_created`,
		`DROP INDEX CONCURRENTLY IF EXISTS idx_runs_created_at`,
	}
}

func v21Migrations(collate string) []string {
	order := func(at, id string) string { return at + collate + ` DESC, ` + id + collate + ` DESC)` }
	return append(v21TableMigrations(collate),
		`CREATE INDEX IF NOT EXISTS idx_runs_tenant_newest ON runs(tenant_id, `+order("created_at", "id"),
		`CREATE INDEX IF NOT EXISTS idx_runs_newest ON runs(`+order("created_at", "id"),
		// The new ones take their place.
		`DROP INDEX IF EXISTS idx_runs_tenant_created`,
		`DROP INDEX IF EXISTS idx_runs_created_at`,
	)
}

func newestFirst(at, id, collate string) string {
	return ` ORDER BY ` + at + collate + ` DESC, ` + id + collate + ` DESC`
}

func runTenantOr(tenant string) string {
	if tenant == "" {
		return "default"
	}
	return tenant
}

// insertAttributes writes the search attributes of a new run in its transaction.
func insertAttributes(ctx context.Context, tx shadowTx, r RunRecord) error {
	if len(r.SearchAttributes) == 0 {
		return nil
	}
	var args sqlArgs
	var rows []string
	for _, name := range sortedNames(r.SearchAttributes) {
		a := r.SearchAttributes[name]
		var text, number any
		if a.Type == model.AttributeString {
			text = a.Text
		} else {
			number = a.Int
		}
		rows = append(rows, `(`+strings.Join([]string{args.add(r.ID), args.add(runTenantOr(r.TenantID)), args.add(name), args.add(a.Type),
			args.add(text), args.add(number), args.add(r.CreatedAt)}, `, `)+`)`)
	}
	if _, err := tx.exec(ctx, `INSERT INTO run_attributes (run_id, tenant_id, name, type, value_text, value_int, created_at) VALUES `+strings.Join(rows, `, `), args...); err != nil {
		return fmt.Errorf("write the search attributes of run %s: %w", r.ID, err)
	}
	return nil
}

func sortedNames[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// sqlArgs collects the parameters of a statement. add returns the place of v in it.
type sqlArgs []any

func (a *sqlArgs) add(v any) string {
	*a = append(*a, v)
	return fmt.Sprintf("$%d", len(*a))
}

// AttributeFilter is what the value of an attribute must be: Is, or from Min to Max,
// both included. All that are set must have the same type, and only a number or a
// time has a range.
type AttributeFilter struct {
	Is, Min, Max *model.Attribute
}

// RunQuery says which runs QueryRuns returns. An empty field does not filter.
type RunQuery struct {
	// Tenant is the only tenant whose runs are returned. It is an error to leave it
	// out without AllTenants.
	Tenant     string
	AllTenants bool

	State     string
	Action    string // with a * at the end, a prefix
	Principal string // who sent the call
	Target    string
	// Attributes are filters by name. All of them must match.
	Attributes map[string]AttributeFilter

	Limit int // 1 to MaxRunPage; 0 means MaxRunPage
	// Cursor is RunPage.Next of the page before. It is good for the same query only.
	Cursor string
}

// MaxRunPage is how many runs a page has at most.
const MaxRunPage = 100

// RunPage is one page of runs, newest first. Next is empty on the last one.
type RunPage struct {
	Runs []RunRecord
	Next string
}

var (
	// ErrRunQuery means that a RunQuery makes no sense.
	ErrRunQuery = errors.New("invalid run query")
	// ErrRunCursor means that a cursor is damaged or belongs to another query.
	ErrRunCursor = errors.New("invalid cursor: use next_cursor of the page before, with the same filters")
)

// runCursor is the place of a run in the order of all runs. It is no secret and no
// permission: the tenant always comes from the query, so whoever makes one up only
// chooses where to begin among the runs that they may see. Query finds the honest
// mistake of using it with other filters.
type runCursor struct {
	Version int    `json:"v"`
	At      string `json:"t"`
	ID      string `json:"i"`
	Query   string `json:"q"`
}

const maxRunCursor = 2048

func (c runCursor) String() string {
	raw, _ := json.Marshal(c) // of strings and a number
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (q RunQuery) after() (*runCursor, error) {
	if q.Cursor == "" {
		return nil, nil
	}
	if len(q.Cursor) > maxRunCursor {
		return nil, ErrRunCursor
	}
	raw, err := base64.RawURLEncoding.DecodeString(q.Cursor)
	if err != nil {
		return nil, ErrRunCursor
	}
	var c runCursor
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, ErrRunCursor
	}
	// One place has one spelling.
	if c.String() != q.Cursor || c.Version != 1 || c.ID == "" || !plainText(c.At) || !plainText(c.ID) || c.Query != q.fingerprint() {
		return nil, ErrRunCursor
	}
	return &c, nil
}

// plainText reports whether a database takes s as a parameter: PostgreSQL refuses
// text with a zero byte or bad UTF-8.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// fingerprint names all that decides which runs match.
func (q RunQuery) fingerprint() string {
	parts := []string{q.Tenant, fmt.Sprint(q.AllTenants), q.State, q.Action, q.Principal, q.Target}
	for _, name := range sortedNames(q.Attributes) {
		parts = append(parts, name)
		f := q.Attributes[name]
		for _, a := range []*model.Attribute{f.Is, f.Min, f.Max} {
			if a == nil {
				parts = append(parts, "")
				continue
			}
			parts = append(parts, a.Type, a.Text, fmt.Sprint(a.Int))
		}
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q", parts))
	return hex.EncodeToString(sum[:16])
}

func (q RunQuery) check() error {
	if q.AllTenants == (q.Tenant != "") {
		return fmt.Errorf("%w: it needs a tenant, or all of them", ErrRunQuery)
	}
	if q.Limit < 0 || q.Limit > MaxRunPage {
		return fmt.Errorf("%w: the limit is 1 to %d", ErrRunQuery, MaxRunPage)
	}
	if q.State != "" && !IsKnownState(q.State) {
		return fmt.Errorf("%w: the state is one of %s", ErrRunQuery, strings.Join(AllRunStates(), ", "))
	}
	for _, s := range []string{q.Tenant, q.Action, q.Principal, q.Target} {
		if !plainText(s) {
			return fmt.Errorf("%w: a filter must be UTF-8 without control characters", ErrRunQuery)
		}
	}
	for name, f := range q.Attributes {
		if !plainText(name) {
			return fmt.Errorf("%w: the name of an attribute must be UTF-8 without control characters", ErrRunQuery)
		}
		if err := f.check(); err != nil {
			return fmt.Errorf("%w: attribute %q: %w", ErrRunQuery, name, err)
		}
	}
	return nil
}

func (f AttributeFilter) check() error {
	kind := ""
	for _, a := range []*model.Attribute{f.Is, f.Min, f.Max} {
		if a == nil {
			continue
		}
		switch a.Type {
		case model.AttributeString, model.AttributeInt, model.AttributeBool, model.AttributeTimestamp:
		default:
			return fmt.Errorf("there is no type %.80q", a.Type)
		}
		if kind != "" && a.Type != kind {
			return errors.New("its values have different types")
		}
		if a.Type == model.AttributeString && !plainText(a.Text) {
			return errors.New("its value must be UTF-8 without control characters")
		}
		kind = a.Type
	}
	ranged := f.Min != nil || f.Max != nil
	switch {
	case kind == "":
		return errors.New("it has no value")
	case f.Is != nil && ranged:
		return errors.New("a value and a range exclude each other")
	case ranged && kind != model.AttributeInt && kind != model.AttributeTimestamp:
		return errors.New("only an int or a timestamp has a range")
	}
	return nil
}

// where returns the condition on the row of table alias in run_attributes, without
// the tenant.
func (f AttributeFilter) where(alias, name string, args *sqlArgs) string {
	cond := alias + `.name = ` + args.add(name)
	if f.Is != nil && f.Is.Type == model.AttributeString {
		return cond + ` AND ` + alias + `.value_text = ` + args.add(f.Is.Text)
	}
	for i, c := range []struct {
		op string
		a  *model.Attribute
	}{{` = `, f.Is}, {` >= `, f.Min}, {` <= `, f.Max}} {
		if c.a == nil {
			continue
		}
		if i < 2 || f.Min == nil {
			cond += ` AND ` + alias + `.type = ` + args.add(c.a.Type)
		}
		cond += ` AND ` + alias + `.value_int` + c.op + args.add(c.a.Int)
	}
	return cond
}

// leading returns the attribute whose index finds the runs, or "". A single value is
// better than a range, whose runs have to be sorted, and most others have more
// different values than a bool. The indexes begin with the tenant, so without one
// they are of no use.
func (q RunQuery) leading() string {
	best, rank := "", 0
	if q.AllTenants {
		return best
	}
	for _, name := range sortedNames(q.Attributes) {
		r := 1
		if is := q.Attributes[name].Is; is != nil {
			if r = 3; is.Type == model.AttributeBool {
				r = 2
			}
		}
		if r > rank {
			best, rank = name, r
		}
	}
	return best
}

// sql returns the statement for limit runs after a place. Without an attribute it
// walks the runs of the tenant from the newest on. With one it does so in the index
// of that attribute, and reads only the rows of runs that are on the page.
func (q RunQuery) sql(after *runCursor, limit int, collate string) (string, []any) {
	var args sqlArgs
	var conds []string
	lead := q.leading()
	at, id := `runs.created_at`, `runs.id`
	if lead != "" {
		at, id = `a.created_at`, `a.run_id`
		conds = append(conds, `a.tenant_id = `+args.add(q.Tenant), q.Attributes[lead].where("a", lead, &args))
	} else if !q.AllTenants {
		conds = append(conds, `runs.tenant_id = `+args.add(q.Tenant))
	}
	if after != nil {
		conds = append(conds, `(`+at+collate+`, `+id+collate+`) < (`+args.add(after.At)+`, `+args.add(after.ID)+`)`)
	}
	if own := q.runConditions(&args); own != "" && lead != "" {
		conds = append(conds, `EXISTS (SELECT 1 FROM runs WHERE runs.id = a.run_id AND `+own+`)`)
	} else if own != "" {
		conds = append(conds, own)
	}
	for _, name := range sortedNames(q.Attributes) {
		if name != lead {
			conds = append(conds, `EXISTS (SELECT 1 FROM run_attributes b WHERE b.run_id = `+id+` AND `+q.Attributes[name].where("b", name, &args)+`)`)
		}
	}
	where := ``
	if len(conds) > 0 {
		where = ` WHERE ` + strings.Join(conds, ` AND `)
	}
	page := where + newestFirst(at, id, collate) + ` LIMIT ` + args.add(limit)
	if lead == "" {
		return selectRunSQL + page, args
	}
	return selectRunSQL + ` WHERE runs.id IN (SELECT a.run_id FROM run_attributes a` + page + `)` + newestFirst(`runs.created_at`, `runs.id`, collate), args
}

// runConditions are the filters on the row of a run itself.
func (q RunQuery) runConditions(args *sqlArgs) string {
	var conds []string
	is := func(column, value string) {
		if value != "" {
			conds = append(conds, column+` = `+args.add(value))
		}
	}
	begins := func(prefix string) string {
		p := args.add(prefix)
		return `substr(runs.action_name, 1, length(` + p + `)) = ` + p
	}
	is(`runs.state`, q.State)
	is(`runs.principal_id`, q.Principal)
	if prefix, ok := strings.CutSuffix(q.Action, "*"); ok {
		conds = append(conds, begins(prefix))
	} else {
		is(`runs.action_name`, q.Action)
	}
	if q.Target != "" { // the server names the action after the target
		conds = append(conds, `(`+begins("http:"+q.Target+":")+` OR `+begins("mcp-http:"+q.Target+":")+` OR `+begins("effect:"+q.Target+":")+`)`)
	}
	return strings.Join(conds, ` AND `)
}

type scanFunc func(...any) error

func (f scanFunc) Scan(dest ...any) error { return f(dest...) }

func queryRuns(ctx context.Context, tx shadowTx, q RunQuery, collate string) (RunPage, error) {
	if err := q.check(); err != nil {
		return RunPage{}, err
	}
	after, err := q.after()
	if err != nil {
		return RunPage{}, err
	}
	limit := q.Limit
	if limit == 0 {
		limit = MaxRunPage
	}
	var page RunPage
	stmt, args := q.sql(after, limit+1, collate) // one more says whether there is a next page
	if err := tx.query(ctx, stmt, func(scan func(...any) error) error {
		r, err := scanRun(scanFunc(scan))
		if err == nil {
			page.Runs = append(page.Runs, *r)
		}
		return err
	}, args...); err != nil {
		return RunPage{}, err
	}
	if len(page.Runs) > limit {
		page.Runs = page.Runs[:limit]
		last := page.Runs[limit-1]
		page.Next = runCursor{Version: 1, At: last.CreatedAt, ID: last.ID, Query: q.fingerprint()}.String()
	}
	ids := make([]string, len(page.Runs))
	for i, r := range page.Runs {
		ids[i] = r.ID
	}
	found, err := attributesOf(ctx, tx, ids)
	if err != nil {
		return RunPage{}, err
	}
	for i := range page.Runs {
		page.Runs[i].SearchAttributes = found[page.Runs[i].ID]
	}
	return page, nil
}

// attributesOf reads the attributes of runs. They never change, so it does not matter
// that this is a second statement.
func attributesOf(ctx context.Context, tx shadowTx, ids []string) (map[string]model.Attributes, error) {
	out := map[string]model.Attributes{}
	if len(ids) == 0 {
		return out, nil
	}
	var args sqlArgs
	places := make([]string, len(ids))
	for i, id := range ids {
		places[i] = args.add(id)
	}
	err := tx.query(ctx, `SELECT run_id, name, type, COALESCE(value_text, ''), COALESCE(value_int, 0) FROM run_attributes WHERE run_id IN (`+strings.Join(places, `, `)+`)`,
		func(scan func(...any) error) error {
			var id, name string
			var a model.Attribute
			if err := scan(&id, &name, &a.Type, &a.Text, &a.Int); err != nil {
				return err
			}
			if out[id] == nil {
				out[id] = model.Attributes{}
			}
			out[id][name] = a
			return nil
		}, args...)
	return out, err
}

// QueryRuns implements Backend.
func (s *Store) QueryRuns(ctx context.Context, q RunQuery) (page RunPage, err error) {
	err = retryBusy(ctx, func() error {
		page, err = queryRuns(ctx, sqliteShadowTx{s.rdb}, q, "")
		return err
	})
	return page, err
}

// QueryRuns implements Backend on PostgreSQL.
func (p *PostgresStore) QueryRuns(ctx context.Context, q RunQuery) (RunPage, error) {
	return queryRuns(ctx, pgShadowTx{p.pool}, q, pgBytewise)
}

// RunAttributes implements Backend.
func (s *Store) RunAttributes(ctx context.Context, runID string) (found model.Attributes, err error) {
	err = retryBusy(ctx, func() error {
		all, err := attributesOf(ctx, sqliteShadowTx{s.rdb}, []string{runID})
		found = all[runID]
		return err
	})
	return found, err
}

// RunAttributes implements Backend on PostgreSQL.
func (p *PostgresStore) RunAttributes(ctx context.Context, runID string) (model.Attributes, error) {
	all, err := attributesOf(ctx, pgShadowTx{p.pool}, []string{runID})
	return all[runID], err
}
