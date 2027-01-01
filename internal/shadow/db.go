package shadow

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/sheringfords/seigo/internal/config"
)

// database is one production database and the shadows made from it.
type database interface {
	// snapshot writes a consistent copy of production to file. Production
	// stays online and is not written to.
	snapshot(ctx context.Context, file string) error
	// clone restores a snapshot under name and returns how to connect to it.
	clone(ctx context.Context, snapshot, name string) (dbAccess, error)
	// drop removes a clone. A clone that does not exist is not an error.
	drop(ctx context.Context, name string) error
	// production connects with the credentials only the server holds.
	production(ctx context.Context) (*dbConn, error)
	// promotion connects with the role that applies an agent's SQL.
	promotion(ctx context.Context) (*dbConn, error)
	// identity names the database that the current settings lead to.
	identity() (string, error)
}

// dbAccess is what a session needs to use its clone. It never opens production.
type dbAccess struct {
	Driver   string `json:"driver"`
	Database string `json:"database"` // file path or postgres:// URL
}

func (a dbAccess) env() []string {
	return []string{"SEIGO_SHADOW_DB_DRIVER=" + a.Driver, "SEIGO_SHADOW_DATABASE=" + a.Database}
}

func (a dbAccess) open(ctx context.Context) (*dbConn, error) {
	return openConn(ctx, a.Driver, a.Database)
}

// export writes a consistent copy of the clone to file.
func (a dbAccess) export(ctx context.Context, binDir, file string) error {
	if a.Driver == "sqlite" {
		return sqliteDB{path: a.Database}.snapshot(ctx, file)
	}
	dsn, u, cfg, err := parseDSN("the copy's address", a.Database)
	if err != nil {
		return err
	}
	return pgDB{dsn: dsn, url: u, cfg: cfg, binDir: binDir}.snapshot(ctx, file)
}

func openDatabase(c *config.ShadowDatabase) (database, error) {
	if c.Driver == "sqlite" {
		return sqliteDB{path: c.Path}, nil
	}
	return openPostgres(c)
}

func openPostgres(c *config.ShadowDatabase) (pgDB, error) {
	d := pgDB{binDir: c.PGBinDir, managed: c.IsolationMode == config.IsolationManaged}
	var err error
	if d.dsn, d.url, d.cfg, err = readDSN(c.DSNEnv); err != nil {
		return pgDB{}, err
	}
	d.promotionDSN = d.dsn
	if c.PromotionDSNEnv != "" {
		var cfg *pgx.ConnConfig
		if d.promotionDSN, _, cfg, err = readDSN(c.PromotionDSNEnv); err != nil {
			return pgDB{}, err
		}
		here, err1 := pgIdentity(d.cfg)
		there, err2 := pgIdentity(cfg)
		if err := errors.Join(err1, err2); err != nil {
			return pgDB{}, err
		}
		if here != there {
			return pgDB{}, fmt.Errorf("shadow: %s and %s name different databases", c.DSNEnv, c.PromotionDSNEnv)
		}
		d.restricted = true
	}
	return d, nil
}

func readDSN(env string) (string, *url.URL, *pgx.ConnConfig, error) {
	dsn := strings.TrimSpace(os.Getenv(env))
	if dsn == "" {
		return "", nil, nil, fmt.Errorf("shadow: environment variable %s is not set", env)
	}
	return parseDSN(env, dsn)
}

func parseDSN(env, dsn string) (string, *url.URL, *pgx.ConnConfig, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return "", nil, nil, fmt.Errorf("shadow: %s must hold a postgres:// URL", env) // never echo it
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return "", nil, nil, fmt.Errorf("shadow: %s is not a valid PostgreSQL URL", env)
	}
	// With several hosts, pg_dump and the promotion could reach different
	// servers. pgx also lists the same host again to retry without TLS.
	for _, f := range cfg.Fallbacks {
		if f.Host != cfg.Host || f.Port != cfg.Port {
			return "", nil, nil, fmt.Errorf("shadow: %s must name exactly one host", env)
		}
	}
	return dsn, u, cfg, nil
}

// pgIdentity covers the one host and database of the DSN, and no credential.
func pgIdentity(cfg *pgx.ConnConfig) (string, error) {
	return digest("seigo.shadow-destination.v1", []any{"postgres", fmt.Sprintf("%s:%d", cfg.Host, cfg.Port), cfg.Database})
}

// dbConn is one connection, so that BEGIN and COMMIT apply to it.
type dbConn struct {
	dialect string
	db      *sql.DB
	conn    *sql.Conn
}

func openConn(ctx context.Context, dialect, dsn string) (*dbConn, error) {
	driver := "pgx"
	if dialect == "sqlite" {
		driver = "sqlite"
		// mode=rw: a missing file is an error, never a new empty database.
		dsn = (&url.URL{Scheme: "file", Path: dsn}).String() + "?mode=rw&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, errors.New("shadow: cannot open the database")
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		return nil, errors.New("shadow: cannot connect to the database")
	}
	return &dbConn{dialect: dialect, db: db, conn: conn}, nil
}

func (c *dbConn) close() {
	_ = c.conn.Close()
	_ = c.db.Close()
}

func (c *dbConn) exec(ctx context.Context, q string, args ...any) error {
	_, err := c.conn.ExecContext(ctx, q, args...)
	return err
}

// execOne runs exactly one statement and returns the number of affected rows.
// PostgreSQL's extended protocol refuses a second statement, so a splitting
// mistake cannot smuggle in a COMMIT.
func (c *dbConn) execOne(ctx context.Context, stmt string) (n int64, err error) {
	if c.dialect == "sqlite" {
		res, err := c.conn.ExecContext(ctx, stmt)
		if err != nil {
			return 0, err
		}
		return res.RowsAffected()
	}
	err = c.conn.Raw(func(dc any) error {
		res := dc.(*stdlib.Conn).Conn().PgConn().ExecParams(ctx, stmt, nil, nil, nil, nil).Read()
		n = res.CommandTag.RowsAffected()
		return res.Err
	})
	return n, err
}

func (c *dbConn) begin(ctx context.Context) error {
	if c.dialect == "sqlite" {
		return c.exec(ctx, "BEGIN IMMEDIATE") // no other writer until the end
	}
	if err := c.exec(ctx, "BEGIN ISOLATION LEVEL REPEATABLE READ"); err != nil {
		return err
	}
	return c.exec(ctx, "SET LOCAL lock_timeout='5s'; SET LOCAL statement_timeout='120s'; "+
		// The same meaning of literals, and the same digests, in both databases.
		"SET LOCAL TimeZone='UTC'; SET LOCAL DateStyle='ISO, YMD'; SET LOCAL extra_float_digits=1")
}

func (c *dbConn) commit(ctx context.Context) error { return c.exec(ctx, "COMMIT") }

func (c *dbConn) rollback() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = c.exec(ctx, "ROLLBACK")
}

func (c *dbConn) strings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := c.conn.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// apply runs the statements of the first phase, in order.
func (c *dbConn) apply(ctx context.Context, steps []step) (effects, error) {
	e := effects{deleted: map[string]int64{}}
	for _, s := range steps {
		n, err := c.execOne(ctx, s.text)
		if err != nil {
			return e, s.wrap(err)
		}
		if s.deletes != "" && n > 0 {
			e.deleted[s.deletes] += n
		}
	}
	if c.dialect == "postgres" { // deferred constraints must fail here, not at COMMIT
		return e, c.exec(ctx, "SET CONSTRAINTS ALL IMMEDIATE")
	}
	e.sqliteEffects(steps)
	bad, err := c.strings(ctx, `SELECT "table" FROM pragma_foreign_key_check`)
	if err == nil && len(bad) > 0 {
		err = fmt.Errorf("foreign key violation in table %s", bad[0])
	}
	return e, err
}

// tableState is one table. Content is a digest of its rows, in any order.
type tableState struct {
	Rows    int64    `json:"rows"`
	Columns []string `json:"columns"`
	Content string   `json:"content,omitempty"`

	// The rest stays out of the digest: it differs between production and its
	// copies, and says whether a table or column is still the same one.

	id      string            // pg_class.oid
	attnums map[string]int    // pg_attribute.attnum; a new column gets a new one
	types   map[string]string // PostgreSQL only
	parts   []string          // the partitions below a partitioned table
	values  map[string]int64  // rows in which the column is not NULL, if counted
}

// dbState is the schema of a database and a summary of its rows. The marker
// table is not part of it.
type dbState struct {
	Schema []string              `json:"schema"`
	Tables map[string]tableState `json:"tables"`
	// Sequences holds the position of each PostgreSQL sequence. It is read with
	// the content only: production's sequences move all the time.
	Sequences map[string]string `json:"sequences,omitempty"`
}

func (s dbState) schemaDigest() (string, error) { return digest("seigo.shadow-schema.v1", s.Schema) }

// digest covers lists, not maps: two tables may differ only in case.
func (s dbState) digest() (string, error) {
	tables, sequences := [][]any{}, [][]string{}
	for _, name := range slices.Sorted(maps.Keys(s.Tables)) {
		tables = append(tables, []any{name, s.Tables[name]})
	}
	for _, name := range slices.Sorted(maps.Keys(s.Sequences)) {
		sequences = append(sequences, []string{name, s.Sequences[name]})
	}
	return digest("seigo.shadow-db.v2", []any{s.Schema, tables, sequences})
}

// Every query returns one text column that describes one schema object.
var pgSchemaQueries = []string{
	`SELECT 'column '||c.oid::regclass||'.'||quote_ident(a.attname)||' '||row_number() OVER (PARTITION BY c.oid ORDER BY a.attnum)||' '||format_type(a.atttypid,a.atttypmod)||' '||a.attnotnull||' '||a.attidentity::text||a.attgenerated::text||' '||coalesce(pg_get_expr(d.adbin,d.adrelid),'')
	 FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
	 WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','f') AND `,
	`SELECT 'relation '||c.oid::regclass||' '||c.relkind::text||' '||c.relpersistence::text||' '||c.relrowsecurity||c.relforcerowsecurity||' '||coalesce(array_to_string(c.reloptions,','),'') FROM pg_class c WHERE c.relkind IN ('r','p','v','m','f','S') AND `,
	`SELECT 'sequence '||c.oid::regclass||' '||concat_ws(' ',s.seqtypid::regtype,s.seqstart,s.seqmin,s.seqmax,s.seqincrement,s.seqcycle,s.seqcache) FROM pg_sequence s JOIN pg_class c ON c.oid=s.seqrelid WHERE `,
	`SELECT 'view '||c.oid::regclass||' '||pg_get_viewdef(c.oid) FROM pg_class c WHERE c.relkind IN ('v','m') AND `,
	`SELECT 'index '||pg_get_indexdef(i.indexrelid)||' '||i.indisvalid FROM pg_index i JOIN pg_class c ON c.oid=i.indrelid WHERE `,
	`SELECT 'constraint '||c.oid::regclass||' '||quote_ident(k.conname)||' '||pg_get_constraintdef(k.oid)||' '||k.convalidated FROM pg_constraint k JOIN pg_class c ON c.oid=k.conrelid WHERE `,
	`SELECT 'rule '||pg_get_ruledef(r.oid)||' '||r.ev_enabled::text FROM pg_rewrite r JOIN pg_class c ON c.oid=r.ev_class WHERE r.rulename<>'_RETURN' AND `,
	`SELECT 'trigger '||pg_get_triggerdef(t.oid)||' '||t.tgenabled::text FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid WHERE NOT t.tgisinternal AND `,
	`SELECT 'policy '||c.oid::regclass||' '||quote_ident(p.polname)||' '||p.polcmd::text||p.polpermissive||' '||(SELECT string_agg(CASE r WHEN 0 THEN 'public' ELSE r::regrole::text END,',' ORDER BY r) FROM unnest(p.polroles) r)||' '||coalesce(pg_get_expr(p.polqual,p.polrelid),'')||' '||coalesce(pg_get_expr(p.polwithcheck,p.polrelid),'') FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid WHERE `,
}

var pgUserRelation = pgUserSchema("c.relnamespace") + ` AND c.relname<>'` + markerTable + `'`

const pgTypes = `SELECT 'enum '||t.oid::regtype||' '||string_agg(quote_literal(e.enumlabel),',' ORDER BY e.enumsortorder) FROM pg_type t JOIN pg_enum e ON e.enumtypid=t.oid GROUP BY t.oid`

// Code that a statement can run indirectly, and the types it works on.
var pgCodeQueries = []string{
	pgTypes,
	`SELECT 'routine '||p.oid::regprocedure||' '||p.prokind::text||' '||p.prosecdef||' '||CASE WHEN p.prokind='a' THEN
		(SELECT concat_ws(' ',a.aggtransfn::regprocedure,a.aggfinalfn::oid::regprocedure,a.aggtranstype::regtype,a.agginitval) FROM pg_aggregate a WHERE a.aggfnoid=p.oid)
		ELSE pg_get_functiondef(p.oid) END FROM pg_proc p WHERE ` + pgUserSchema("p.pronamespace"),
	`SELECT 'domain '||t.oid::regtype||' '||format_type(t.typbasetype,t.typtypmod)||' '||t.typnotnull||' '||coalesce(t.typdefault,'')||' '||
		coalesce((SELECT string_agg(k.conname||' '||pg_get_constraintdef(k.oid),',' ORDER BY k.conname) FROM pg_constraint k WHERE k.contypid=t.oid),'')
		FROM pg_type t WHERE t.typtype='d' AND ` + pgUserSchema("t.typnamespace"),
	`SELECT 'operator '||o.oid::regoperator||' '||o.oprcode::oid::regprocedure FROM pg_operator o WHERE o.oprcode<>0 AND ` + pgUserSchema("o.oprnamespace"),
	`SELECT 'cast '||k.castsource::regtype||' '||k.casttarget::regtype||' '||k.castcontext::text||k.castmethod::text||' '||k.castfunc::regprocedure FROM pg_cast k WHERE k.oid>=16384`,
	`SELECT 'event trigger '||e.evtname||' '||e.evtevent||' '||e.evtenabled::text||' '||coalesce(array_to_string(e.evttags,','),'')||' '||e.evtfoid::regprocedure FROM pg_event_trigger e`,
}

func pgUserSchema(col string) string {
	return col + ` IN (SELECT oid FROM pg_namespace WHERE nspname NOT LIKE 'pg\_%' AND nspname<>'information_schema')`
}

// state reads the schema and, with content, counts and digests every row. Run
// it inside a transaction (see begin). Without content it reads no row of a
// PostgreSQL table: in production this runs while the changes hold their locks,
// and netRows tells what they did to the rows. SQLite has no such record, so
// there the rows are counted.
func (c *dbConn) state(ctx context.Context, content bool) (dbState, error) {
	st := dbState{Schema: []string{}, Tables: map[string]tableState{}}
	if c.dialect == "sqlite" {
		return st, c.sqliteState(ctx, content, &st)
	}
	restorePath, err := c.qualifiedNames(ctx)
	if err != nil {
		return st, err
	}
	for _, q := range pgSchemaQueries {
		lines, err := c.strings(ctx, q+pgUserRelation)
		if err != nil {
			return st, fmt.Errorf("read schema: %w", err)
		}
		st.Schema = append(st.Schema, lines...)
	}
	for _, q := range pgCodeQueries {
		lines, err := c.strings(ctx, q)
		if err != nil {
			return st, fmt.Errorf("read routines and types: %w", err)
		}
		st.Schema = append(st.Schema, lines...)
	}
	slices.Sort(st.Schema)
	if st.Tables, err = c.pgTables(ctx); err != nil {
		return st, fmt.Errorf("read tables: %w", err)
	}
	if content {
		for t, ts := range st.Tables { // already quoted by regclass
			if err := c.table(ctx, t, `SELECT t::text FROM `+t+` t`, &ts, true); err != nil {
				return st, err
			}
			st.Tables[t] = ts
		}
		seqs, err := c.strings(ctx, `SELECT c.oid::regclass::text FROM pg_class c WHERE c.relkind='S' AND `+pgUserRelation)
		if err != nil {
			return st, err
		}
		st.Sequences = map[string]string{}
		for _, q := range seqs {
			if st.Sequences[q], err = c.scalar(ctx, `SELECT last_value||' '||is_called FROM `+q); err != nil {
				return st, fmt.Errorf("read sequence: %w", err)
			}
		}
	}
	return st, restorePath()
}

// pgTables reads the tables and their columns from the catalog alone.
func (c *dbConn) pgTables(ctx context.Context) (map[string]tableState, error) {
	out := map[string]tableState{}
	rows, err := c.conn.QueryContext(ctx, `SELECT c.oid::regclass::text, c.oid::text, coalesce(a.attname,''), coalesce(a.attnum,0)::int, coalesce(format_type(a.atttypid,a.atttypmod),'')
		FROM pg_class c LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
		WHERE c.relkind IN ('r','p') AND NOT c.relispartition AND `+pgUserRelation+` ORDER BY c.oid, a.attnum`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var table, id, col, typ string
		var num int
		if err := rows.Scan(&table, &id, &col, &num, &typ); err != nil {
			return nil, err
		}
		ts, ok := out[table]
		if !ok {
			ts = tableState{id: id, attnums: map[string]int{}, types: map[string]string{}}
		}
		if num > 0 {
			ts.Columns = append(ts.Columns, col)
			ts.attnums[col], ts.types[col] = num, typ
		}
		out[table] = ts
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	parts, err := c.strings(ctx, `SELECT pg_partition_root(c.oid)::regclass||' '||c.oid||' '||c.oid::regclass FROM pg_class c WHERE c.relispartition AND c.relkind IN ('r','p','f') AND `+pgUserRelation+` ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	for _, p := range parts {
		for table, ts := range out {
			if rest, ok := strings.CutPrefix(p, table+" "); ok {
				ts.parts = append(ts.parts, rest)
				out[table] = ts
			}
		}
	}
	return out, nil
}

// netRows returns how many rows this connection added to each table, less those
// it removed, also by a cascade or a trigger. PostgreSQL keeps this count
// itself, so no table is read. The count can hold rows of a transaction before
// this one that is not reported yet, so only a difference of two calls counts.
func (c *dbConn) netRows(ctx context.Context) (map[string]int64, error) {
	on, err := c.scalar(ctx, "SELECT current_setting('track_counts')")
	if err != nil {
		return nil, err
	}
	if on != "on" {
		return nil, errors.New("track_counts is off in production, so Seigo cannot see whether a change removes rows")
	}
	restorePath, err := c.qualifiedNames(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := c.conn.QueryContext(ctx, `SELECT coalesce(pg_partition_root(relid), relid)::regclass::text, (sum(n_tup_ins)-sum(n_tup_del))::bigint FROM pg_stat_xact_user_tables GROUP BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var table string
		var n int64
		if err := rows.Scan(&table, &n); err != nil {
			return nil, err
		}
		out[table] = n
	}
	return out, errors.Join(rows.Err(), rows.Close(), restorePath())
}

// qualifiedNames empties the search_path of the open transaction, which makes
// PostgreSQL print fully qualified names, and returns how to restore it.
func (c *dbConn) qualifiedNames(ctx context.Context) (restore func() error, err error) {
	prev, err := c.strings(ctx, "SELECT current_setting('search_path')")
	if err != nil {
		return nil, err
	}
	set := func(path string) error {
		_, err := c.strings(ctx, "SELECT set_config('search_path',$1,true)", path)
		return err
	}
	return func() error { return set(prev[0]) }, set("")
}

// owners is a digest of who owns each routine and relation: SECURITY DEFINER
// routines and views run with their owner's rights. A clone has other owners,
// so this is compared between production and production only.
func (c *dbConn) owners(ctx context.Context) (string, error) {
	if c.dialect == "sqlite" {
		return "", nil
	}
	restorePath, err := c.qualifiedNames(ctx)
	if err != nil {
		return "", err
	}
	lines, err := c.strings(ctx, `SELECT 'routine '||p.oid::regprocedure||' '||p.proowner::regrole FROM pg_proc p WHERE `+pgUserSchema("p.pronamespace")+
		` UNION ALL SELECT 'relation '||c.oid::regclass||' '||c.relowner::regrole FROM pg_class c WHERE c.relkind IN ('r','p','v','m','f','S') AND `+pgUserRelation)
	if err != nil {
		return "", err
	}
	slices.Sort(lines)
	d, err := digest("seigo.shadow-owners.v1", append([]string{}, lines...))
	return d, errors.Join(err, restorePath())
}

// productionOwners reads the owners in a transaction of its own.
func productionOwners(ctx context.Context, db database) (string, error) {
	conn, err := db.production(ctx)
	if err != nil {
		return "", err
	}
	defer conn.close()
	if conn.dialect == "sqlite" {
		return "", nil
	}
	if err := conn.begin(ctx); err != nil {
		return "", err
	}
	defer conn.rollback()
	return conn.owners(ctx)
}

func (c *dbConn) sqliteState(ctx context.Context, content bool, st *dbState) error {
	lines, err := c.strings(ctx, `SELECT type||' '||name||' '||tbl_name||' '||coalesce(sql,'') FROM sqlite_schema
		WHERE name NOT LIKE 'sqlite\_%' ESCAPE '\' AND tbl_name<>'`+markerTable+`'`)
	if err != nil {
		return err
	}
	slices.Sort(lines)
	st.Schema = append(st.Schema, lines...)
	tables, err := c.strings(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' AND name<>'`+markerTable+`'`)
	if err != nil {
		return err
	}
	for _, t := range tables {
		cols, err := c.strings(ctx, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, t)
		if err != nil {
			return err
		}
		q := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
		exprs := make([]string, len(cols))
		for i, col := range cols {
			exprs[i] = "typeof(" + q(col) + ")||quote(" + q(col) + ")"
		}
		ts := tableState{Columns: cols}
		if err := c.table(ctx, q(t), "SELECT "+strings.Join(exprs, "||','||")+" FROM "+q(t), &ts, content); err != nil {
			return err
		}
		st.Tables[t] = ts
	}
	return nil
}

// table counts the rows of one table, and its values by column, and optionally
// adds up the hashes of the rows: the sum does not depend on their order, and
// unlike XOR it sees duplicated rows.
func (c *dbConn) table(ctx context.Context, name, rowQuery string, ts *tableState, content bool) error {
	quote := func(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
	counts, dest := []string{"count(*)"}, []any{&ts.Rows}
	values := make([]int64, len(ts.Columns))
	for i, col := range ts.Columns {
		counts, dest = append(counts, "count("+quote(col)+")"), append(dest, &values[i])
	}
	if err := c.conn.QueryRowContext(ctx, "SELECT "+strings.Join(counts, ", ")+" FROM "+name).Scan(dest...); err != nil {
		return err
	}
	ts.values = map[string]int64{}
	for i, col := range ts.Columns {
		ts.values[col] = values[i]
	}
	if !content || len(ts.Columns) == 0 {
		return nil
	}
	rows, err := c.conn.QueryContext(ctx, rowQuery)
	if err != nil {
		return err
	}
	defer rows.Close()
	sum := new(big.Int)
	for rows.Next() {
		var row string
		if err := rows.Scan(&row); err != nil {
			return err
		}
		h := sha256.Sum256([]byte(row))
		sum.Add(sum, new(big.Int).SetBytes(h[:]))
	}
	sum.Mod(sum, new(big.Int).Lsh(big.NewInt(1), 256))
	ts.Content = fmt.Sprintf("%064x", sum)
	return rows.Err()
}

// checkInvariants returns the configured invariants that do not hold.
func (c *dbConn) checkInvariants(ctx context.Context, invs []config.ShadowInvariant) ([]string, error) {
	var failed []string
	for _, inv := range invs {
		got, err := c.scalar(ctx, inv.Query)
		if err != nil {
			return nil, fmt.Errorf("invariant %s: %w", inv.Name, err)
		}
		if got != inv.Equals {
			failed = append(failed, fmt.Sprintf("invariant %s: got %s, want %s", inv.Name, got, inv.Equals))
		}
	}
	return failed, nil
}

// scalar runs a query that must return exactly one row and column.
func (c *dbConn) scalar(ctx context.Context, q string) (string, error) {
	rows, err := c.conn.QueryContext(ctx, q)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var v any
	n := 0
	for ; rows.Next(); n++ {
		if err := rows.Scan(&v); err != nil {
			return "", err
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if n != 1 {
		return "", fmt.Errorf("query returned %d rows, want 1", n)
	}
	switch x := v.(type) {
	case nil:
		return "NULL", nil
	case []byte:
		return string(x), nil
	default:
		return fmt.Sprint(x), nil
	}
}

func (c *dbConn) hasMarker(ctx context.Context) (bool, error) {
	q := `SELECT name FROM sqlite_schema WHERE type='table' AND name='` + markerTable + `'`
	if c.dialect == "postgres" {
		q = `SELECT 'x' WHERE to_regclass('` + markerTable + `') IS NOT NULL`
	}
	found, err := c.strings(ctx, q)
	return len(found) > 0, err
}

// ensureMarker creates the table only when it is missing: a restricted role
// may be allowed to write to it but not to create it.
func (c *dbConn) ensureMarker(ctx context.Context) error {
	if ok, err := c.hasMarker(ctx); ok || err != nil {
		return err
	}
	return c.exec(ctx, `CREATE TABLE IF NOT EXISTS `+markerTable+` (session_id TEXT PRIMARY KEY, changes_digest TEXT NOT NULL, applied_at TEXT NOT NULL)`)
}

func (c *dbConn) mark(ctx context.Context, session, changesDigest, at string) error {
	q := `INSERT INTO ` + markerTable + ` VALUES (?,?,?)`
	if c.dialect == "postgres" {
		q = `INSERT INTO ` + markerTable + ` VALUES ($1,$2,$3)`
	}
	return c.exec(ctx, q, session, changesDigest, at)
}

// SessionLock is the advisory lock that a promotion holds in PostgreSQL.
func SessionLock(session string) int64 {
	h := sha256.Sum256([]byte("seigo.shadow-promotion:" + session))
	return int64(binary.BigEndian.Uint64(h[:8]))
}

// holdSession refuses to run while an earlier attempt of the same session may
// still commit: its server died, but its last command is on the way.
func (c *dbConn) holdSession(ctx context.Context, session string) error {
	if c.dialect == "sqlite" {
		return nil // BEGIN IMMEDIATE excludes every other writer
	}
	var free bool
	if err := c.conn.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", SessionLock(session)).Scan(&free); err != nil {
		return err
	}
	if !free {
		return fmt.Errorf("%w: an earlier attempt is still at work in the database", ErrIncomplete)
	}
	return nil
}

// lockSession is holdSession for longer than one transaction: until unlock, or
// until the server's process for this connection ends. A process that still
// builds an index for a client that is gone keeps the lock, so nobody else
// starts, or says what landed, while it works.
func (c *dbConn) lockSession(ctx context.Context, session string) (unlock func(), err error) {
	if c.dialect == "sqlite" {
		return func() {}, nil
	}
	var free bool
	if err := c.conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", SessionLock(session)).Scan(&free); err != nil {
		return nil, err
	}
	if !free {
		return nil, fmt.Errorf("%w: an earlier attempt is still at work in the database", ErrIncomplete)
	}
	return func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = c.exec(ctx, "SELECT pg_advisory_unlock($1)", SessionLock(session))
	}, nil
}

// applied reports whether production already holds the session's changes.
func (c *dbConn) applied(ctx context.Context, session, changesDigest string) (bool, error) {
	if ok, err := c.hasMarker(ctx); err != nil || !ok {
		return false, err
	}
	arg := "?"
	if c.dialect == "postgres" {
		arg = "$1"
	}
	got, err := c.strings(ctx, `SELECT changes_digest FROM `+markerTable+` WHERE session_id=`+arg, session)
	if err != nil || len(got) == 0 {
		return false, err
	}
	if got[0] != changesDigest {
		return false, errors.New("shadow: production records other changes for this session")
	}
	return true, nil
}

// --- SQLite ---

type sqliteDB struct{ path string }

func (d sqliteDB) production(ctx context.Context) (*dbConn, error) {
	return openConn(ctx, "sqlite", d.path)
}

func (d sqliteDB) promotion(ctx context.Context) (*dbConn, error) { return d.production(ctx) }

func (d sqliteDB) identity() (string, error) {
	path, err := filepath.EvalSymlinks(d.path)
	if err != nil {
		return "", errors.New("shadow: cannot resolve the database file")
	}
	return digest("seigo.shadow-destination.v1", []any{"sqlite", path})
}

func (d sqliteDB) snapshot(ctx context.Context, file string) error {
	c, err := d.production(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	if err := c.exec(ctx, "VACUUM INTO ?", file); err != nil {
		return fmt.Errorf("shadow: snapshot: %w", err)
	}
	return os.Chmod(file, 0o600)
}

// A SQLite clone's name is its file path.
func (d sqliteDB) clone(_ context.Context, snapshot, name string) (dbAccess, error) {
	src, err := os.Open(snapshot)
	if err != nil {
		return dbAccess{}, errors.New("shadow: the snapshot is missing")
	}
	defer src.Close()
	dst, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return dbAccess{}, errors.New("shadow: cannot create the shadow database")
	}
	_, err = io.Copy(dst, src)
	return dbAccess{Driver: "sqlite", Database: name}, errors.Join(err, dst.Close())
}

func (d sqliteDB) drop(_ context.Context, name string) error {
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := os.Remove(name + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// --- PostgreSQL ---

// pgDB clones production with pg_dump, not CREATE DATABASE ... TEMPLATE: a
// template must have no other connections and refuses new ones while it is
// copied, so cloning a live production database that way would take it offline.
// branch_template.go copies a golden database instead.
type pgDB struct {
	dsn    string
	url    *url.URL
	cfg    *pgx.ConnConfig
	binDir string
	// promotionDSN is dsn unless promotion_dsn_env names another role.
	promotionDSN string
	restricted   bool
	// managed is isolation_mode managed_postgres: see managed.go.
	managed bool
}

func (d pgDB) identity() (string, error) { return pgIdentity(d.cfg) }

// promotion refuses roles that could do more than change this database. The
// SQL gate is then not the only thing between an agent and the server.
func (d pgDB) promotion(ctx context.Context) (*dbConn, error) {
	c, err := openConn(ctx, "postgres", d.promotionDSN)
	if err != nil {
		return nil, err
	}
	powers := []string{"rolsuper", "rolreplication", "rolbypassrls", "pg_has_role(oid,'pg_execute_server_program','MEMBER')",
		"pg_has_role(oid,'pg_read_server_files','MEMBER')", "pg_has_role(oid,'pg_write_server_files','MEMBER')"}
	if d.restricted {
		powers = append(powers, "rolcreatedb", "rolcreaterole")
	}
	var tooStrong bool
	if err := c.conn.QueryRowContext(ctx, "SELECT "+strings.Join(powers, " OR ")+" FROM pg_roles WHERE rolname=session_user").Scan(&tooStrong); err != nil {
		c.close()
		return nil, errors.New("shadow: cannot check the promotion role")
	}
	if tooStrong {
		c.close()
		return nil, errors.New("shadow: the promotion role is too powerful to run an agent's SQL; use promotion_dsn_env with a role that only owns the application's tables")
	}
	return c, nil
}

func (d pgDB) production(ctx context.Context) (*dbConn, error) {
	return openConn(ctx, "postgres", d.dsn)
}

func (d pgDB) tool(ctx context.Context, name, user, password, dbname string, args ...string) error {
	if d.binDir != "" {
		name = filepath.Join(d.binDir, name)
	}
	cmd := exec.CommandContext(ctx, name, args...)
	// The password travels in the environment: arguments are visible to others.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "LC_ALL=C", "PGCONNECT_TIMEOUT=10", "PGHOST=" + d.cfg.Host, "PGPORT=" + strconv.Itoa(int(d.cfg.Port)),
		"PGUSER=" + user, "PGPASSWORD=" + password, "PGDATABASE=" + dbname}
	for k, env := range map[string]string{"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT"} {
		if v := d.url.Query().Get(k); v != "" {
			cmd.Env = append(cmd.Env, env+"="+v)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		return fmt.Errorf("shadow: %s failed: %w: %s", filepath.Base(name), err, msg[:min(len(msg), 500)])
	}
	return nil
}

func (d pgDB) snapshot(ctx context.Context, file string) error {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	return d.tool(ctx, "pg_dump", d.cfg.User, d.cfg.Password, d.cfg.Database,
		"--format=custom", "--no-owner", "--no-privileges", "--no-password", "--exclude-table=*."+markerTable, "--file="+file)
}

func ident(s string) string { return pgx.Identifier{s}.Sanitize() }

// cloneConnections is how many connections one clone may hold. The server
// refuses more, so an agent cannot take production's connections away.
const cloneConnections = 16

// cloneSettings are the defaults of a clone's sessions, with the first version
// of PostgreSQL that has them. They stop a forgotten query or transaction. An
// agent can raise them for its own session, so they are no limit on one that
// means harm; the connection limit is.
var cloneSettings = []struct {
	since       int
	name, value string
}{
	{0, "statement_timeout", "120s"},
	{0, "lock_timeout", "10s"},
	{0, "idle_in_transaction_session_timeout", "60s"},
	{140000, "idle_session_timeout", "30min"},
	{170000, "transaction_timeout", "10min"},
}

func (c *dbConn) limitClone(ctx context.Context, name string) error {
	return c.limit(ctx, "ROLE "+ident(name))
}

// limit sets cloneSettings on a role or a database.
func (c *dbConn) limit(ctx context.Context, target string) error {
	version, err := c.scalar(ctx, "SELECT current_setting('server_version_num')::int")
	if err != nil {
		return err
	}
	v, err := strconv.Atoi(version)
	if err != nil {
		return err
	}
	for _, s := range cloneSettings {
		if v < s.since {
			continue
		}
		if err := c.exec(ctx, "ALTER "+target+" SET "+s.name+" = '"+s.value+"'"); err != nil {
			return fmt.Errorf("shadow: limit the clone: %w", err)
		}
	}
	return nil
}

// scramVerifier is what PostgreSQL stores for a password (RFC 5803). A
// password in CREATE ROLE would reach the server's log and
// pg_stat_statements; the verifier cannot be used to log in.
func scramVerifier(password string) (string, error) {
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	const rounds = 4096
	salted, err := pbkdf2.Key(sha256.New, password, salt[:], rounds, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(msg string) []byte {
		h := hmac.New(sha256.New, salted)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac("Client Key"))
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", rounds, b64(salt[:]), b64(stored[:]), b64(mac("Server Key"))), nil
}

// clone makes a database owned by a new role of the same name. The role can
// reach nothing else: if it could connect to production, clone fails.
func (d pgDB) clone(ctx context.Context, snapshot, name string) (_ dbAccess, err error) {
	c, err := d.production(ctx)
	if err != nil {
		return dbAccess{}, err
	}
	defer c.close()
	like, err := c.locale(ctx)
	if err != nil {
		return dbAccess{}, err
	}
	return d.restore(ctx, c, snapshot, name, like)
}

// locale is what a database is created with.
type locale struct{ encoding, collate, ctype string }

func (c *dbConn) locale(ctx context.Context) (l locale, err error) {
	err = c.conn.QueryRowContext(ctx, "SELECT pg_encoding_to_char(encoding), datcollate, datctype FROM pg_database WHERE datname=current_database()").Scan(&l.encoding, &l.collate, &l.ctype)
	return l, err
}

// restore is clone into a database with a given locale. c is a connection of d.
func (d pgDB) restore(ctx context.Context, c *dbConn, snapshot, name string, like locale) (_ dbAccess, err error) {
	defer func() {
		if err != nil {
			err = errors.Join(err, d.undo(ctx, name))
		}
	}()
	password, err := d.newLogin(ctx, c, name)
	if err != nil {
		return dbAccess{}, err
	}
	lit := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	if err := c.newDatabase(ctx, name, "TEMPLATE template0 ENCODING "+lit(like.encoding)+" LC_COLLATE "+lit(like.collate)+" LC_CTYPE "+lit(like.ctype)); err != nil {
		return dbAccess{}, err
	}
	if err := d.tool(ctx, "pg_restore", name, password, name,
		"--no-owner", "--no-privileges", "--no-comments", "--no-password", "--exit-on-error", "--single-transaction", "--dbname="+name, snapshot); err != nil {
		return dbAccess{}, err
	}
	// After the restore, which may take longer than any of these.
	if err := c.limitClone(ctx, name); err != nil {
		return dbAccess{}, err
	}
	return dbAccess{Driver: "postgres", Database: d.address(name, password, name)}, nil
}

// restoreBase restores a dump into the new database name, masks it if mask is not
// nil, and closes it: from then on nobody can connect, and the server can still
// copy it.
func (d pgDB) restoreBase(ctx context.Context, snapshot, name string, mask func(context.Context, dbAccess) (*MaskingRecord, error)) (done *MaskingRecord, err error) {
	c, err := d.production(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	like, err := c.locale(ctx)
	if err != nil {
		return nil, err
	}
	access, err := d.restore(ctx, c, snapshot, name, like)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, d.undo(ctx, name))
		}
	}()
	if mask != nil {
		if done, err = mask(ctx, access); err != nil {
			return nil, err
		}
	}
	for _, q := range []string{
		"ALTER DATABASE " + ident(name) + " OWNER TO CURRENT_USER",
		"ALTER DATABASE " + ident(name) + " ALLOW_CONNECTIONS false",
		"ALTER ROLE " + ident(name) + " NOLOGIN PASSWORD NULL",
	} {
		if err := c.exec(ctx, q); err != nil {
			return nil, fmt.Errorf("shadow: close the source of the copies: %w", err)
		}
	}
	return done, nil
}

// cloneBase is clone of a database that restoreBase made.
func (d pgDB) cloneBase(ctx context.Context, base, name string) (_ dbAccess, err error) {
	c, err := d.production(ctx)
	if err != nil {
		return dbAccess{}, err
	}
	defer c.close()
	defer func() {
		if err != nil {
			err = errors.Join(err, d.undo(ctx, name))
		}
	}()
	password, err := d.newLogin(ctx, c, name)
	if err != nil {
		return dbAccess{}, err
	}
	if err := c.newDatabase(ctx, name, "TEMPLATE "+ident(base)); err != nil {
		return dbAccess{}, err
	}
	inside, err := openConn(ctx, "postgres", d.address(d.cfg.User, d.cfg.Password, name))
	if err != nil {
		return dbAccess{}, err
	}
	defer inside.close()
	if err := inside.takeOver(ctx, name, false); err != nil {
		return dbAccess{}, err
	}
	if err := c.limitClone(ctx, name); err != nil {
		return dbAccess{}, err
	}
	return dbAccess{Driver: "postgres", Database: d.address(name, password, name)}, nil
}

// undo drops what a failed creation left, also when ctx is over.
func (d pgDB) undo(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	return d.drop(ctx, name)
}

// newLogin creates the role that will own a copy, and returns its password.
// c is a connection of d.
func (d pgDB) newLogin(ctx context.Context, c *dbConn, name string) (string, error) {
	var secret [24]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return "", err
	}
	password := hex.EncodeToString(secret[:])
	verifier, err := scramVerifier(password)
	if err != nil {
		return "", err
	}
	if err := c.createRole(ctx, name, verifier); err != nil {
		return "", err
	}
	// Not only production: any database of the cluster that is open to every
	// role would be open to the agent.
	reachable, err := c.reachable(ctx, name)
	if err != nil {
		return "", err
	}
	if d.managed {
		return password, d.closedEnough(ctx, c, name, password, reachable)
	}
	if len(reachable) > 0 {
		return "", fmt.Errorf("shadow: a new role can connect to %s; run REVOKE CONNECT ON DATABASE ... FROM PUBLIC for each and grant CONNECT to the roles that need it (on a managed server that does not let you, see isolation_mode in docs/shadow-databases.md)", strings.Join(reachable, ", "))
	}
	return password, nil
}

// createRole creates a login without powers. It takes no password, because one
// in a statement reaches the server's log and pg_stat_statements.
func (c *dbConn) createRole(ctx context.Context, name, verifier string) error {
	if !strings.HasPrefix(verifier, "SCRAM-SHA-256$") || strings.Contains(verifier, "'") {
		return errors.New("shadow: a role needs a verifier, not a password")
	}
	if err := c.exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT %d PASSWORD '%s'",
		ident(name), cloneConnections, verifier)); err != nil {
		return fmt.Errorf("shadow: create role: %w", err)
	}
	if err := c.exec(ctx, "GRANT "+ident(name)+" TO CURRENT_USER"); err != nil {
		return fmt.Errorf("shadow: create role: %w", err)
	}
	return nil
}

// reachable lists the databases that a role may connect to.
func (c *dbConn) reachable(ctx context.Context, role string) ([]string, error) {
	return c.strings(ctx, "SELECT datname FROM pg_database WHERE datallowconn AND has_database_privilege($1, oid, 'CONNECT') ORDER BY datname", role)
}

// newDatabase creates a database that only the role of the same name, its
// owner, can open. from says what it is made of.
func (c *dbConn) newDatabase(ctx context.Context, name, from string) error {
	for _, q := range []string{
		"CREATE DATABASE " + ident(name) + " OWNER " + ident(name) + " " + from + " ALLOW_CONNECTIONS false IS_TEMPLATE false CONNECTION LIMIT " + strconv.Itoa(cloneConnections),
		"REVOKE ALL ON DATABASE " + ident(name) + " FROM PUBLIC", // before anyone can connect
		"ALTER DATABASE " + ident(name) + " ALLOW_CONNECTIONS true",
	} {
		if err := c.exec(ctx, q); err != nil {
			return fmt.Errorf("shadow: create database: %w", err)
		}
	}
	return nil
}

// address is d's URL with another login and database.
func (d pgDB) address(user, password, database string) string {
	u := *d.url
	u.User = url.UserPassword(user, password)
	u.Path = "/" + database
	q := u.Query()
	for _, k := range []string{"user", "password", "dbname", "database"} {
		q.Del(k)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

func (d pgDB) drop(ctx context.Context, name string) error {
	c, err := d.production(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	if err := c.exec(ctx, "DROP DATABASE IF EXISTS "+ident(name)+" WITH (FORCE)"); err != nil {
		return fmt.Errorf("shadow: drop database: %w", err)
	}
	if err := c.exec(ctx, "DROP ROLE IF EXISTS "+ident(name)); err != nil {
		return fmt.Errorf("shadow: drop role: %w", err)
	}
	return nil
}
