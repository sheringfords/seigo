package shadow

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"modernc.org/sqlite"

	"github.com/sheringfords/seigo/internal/config"
)

// Masking changes the columns that the operator named in a new copy, before the
// address of the copy leaves this package. It all happens in one transaction,
// and a copy that cannot be masked is removed. Production is not opened.

// MaskingRecord says what was masked in one copy. It holds no value.
type MaskingRecord struct {
	// RulesDigest covers the labels and the transforms of the configuration.
	RulesDigest string         `json:"rules_digest"`
	Columns     []MaskedColumn `json:"columns"`
	// At is when the masking was committed: before the copy was handed out.
	At string `json:"at"`
}

// MaskedColumn is a column with its transform, and the rows of its table.
type MaskedColumn struct {
	Column    string `json:"column"`
	Transform string `json:"transform"`
	Rows      int64  `json:"rows"`
}

// Digest names the record.
func (r *MaskingRecord) Digest() (string, error) { return digest("seigo.shadow-masking-record.v1", r) }

func maskingRules(c *config.ShadowDatabase) (string, error) {
	return digest("seigo.shadow-masking.v1", map[string]any{"sensitive": c.Sensitive, "tables": append([]string{}, c.SensitiveTables...), "masking": c.Masking})
}

// maskKey is the key of hash and email.
type maskKey [sha256.Size]byte

const minMaskingKey = 32

func readMaskKey(env string) (k maskKey, err error) {
	if env == "" {
		return k, nil // no transform needs one: see config.CheckMasking
	}
	secret := strings.TrimSpace(os.Getenv(env))
	if len(secret) < minMaskingKey {
		return k, fmt.Errorf("shadow: the environment variable %s must hold the masking key, at least %d characters", env, minMaskingKey)
	}
	return sha256.Sum256([]byte("seigo.shadow-masking-key.v1\x00" + secret)), nil
}

const maskDigits = 32

// hash is what the transform hash makes of a value. PostgreSQL computes the same.
func (k maskKey) hash(value string) string {
	h := hmac.New(sha256.New, k[:])
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil))[:maskDigits]
}

// pads are the two keys of HMAC (RFC 2104) for SQL without an HMAC of its own.
func (k maskKey) pads() (inner, outer []byte) {
	inner, outer = make([]byte, sha256.BlockSize), make([]byte, sha256.BlockSize)
	copy(inner, k[:])
	copy(outer, k[:])
	for i := range inner {
		inner[i] ^= 0x36
		outer[i] ^= 0x5c
	}
	return inner, outer
}

// SQLite has no cryptographic function. This one is known to every connection of
// the program, but says nothing without the key. It is not registered as
// deterministic, so no schema can depend on it.
const sqliteMask = "seigo_mask_hash"

func init() {
	sqlite.MustRegisterScalarFunction(sqliteMask, 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		raw, ok := args[0].([]byte)
		if !ok || len(raw) != sha256.Size {
			return nil, errors.New("bad key")
		}
		switch v := args[1].(type) {
		case string:
			return maskKey(raw).hash(v), nil
		case []byte:
			return maskKey(raw).hash(string(v)), nil
		}
		return nil, errors.New("bad value")
	})
}

// maskable is a column of a table, as the catalog of a copy has it.
type maskable struct {
	table     config.SensitiveTable
	column    string
	typ       string // PostgreSQL only
	partition bool   // its table is a part of another one
}

// maskUpdate is one table and what becomes of its columns.
type maskUpdate struct {
	table   config.SensitiveTable
	columns []maskable
	rules   []config.MaskRule
}

// planMask finds every column that the rules name, and makes sure that each
// column of a table that is labeled sensitive has a rule.
func planMask(c *config.ShadowDatabase, have []maskable) ([]maskUpdate, error) {
	rules, err := c.MaskRules()
	if err != nil {
		return nil, err
	}
	labeled, err := c.LabeledTables()
	if err != nil {
		return nil, err
	}
	hasTable := func(t config.SensitiveTable) bool {
		return slices.ContainsFunc(have, func(m maskable) bool { return m.table == t })
	}
	var out []maskUpdate
	for _, r := range rules {
		if !hasTable(r.SensitiveTable) {
			return nil, fmt.Errorf("shadow: masking names %s, but the copy has no table %s", r.Name, r.SensitiveTable)
		}
		if r.Column == "*" {
			continue
		}
		i := slices.IndexFunc(have, func(m maskable) bool { return m.table == r.SensitiveTable && m.column == r.Column })
		if i < 0 {
			return nil, fmt.Errorf("shadow: masking names %s, but the table has no such column, or it is a generated one", r.Name)
		}
		if r.Kind == config.MaskKeep {
			continue
		}
		at := slices.IndexFunc(out, func(u maskUpdate) bool { return u.table == r.SensitiveTable })
		if at < 0 {
			at, out = len(out), append(out, maskUpdate{table: r.SensitiveTable})
		}
		out[at].columns, out[at].rules = append(out[at].columns, have[i]), append(out[at].rules, r)
	}
	for _, t := range labeled {
		if !hasTable(t) {
			return nil, fmt.Errorf("shadow: the table %s is labeled sensitive, but the copy has none of that name", t)
		}
	}
	var open []string
	for _, m := range have {
		// With the whole database labeled, the columns of a partition are those
		// of its root.
		if !slices.Contains(labeled, m.table) && (!c.Sensitive || m.partition) {
			continue
		}
		if !slices.ContainsFunc(rules, func(r config.MaskRule) bool {
			return r.SensitiveTable == m.table && (r.Column == m.column || r.Column == "*")
		}) {
			open = append(open, m.table.String()+"."+m.column)
		}
	}
	if len(open) > 0 {
		more := ""
		if n := len(open) - 5; n > 0 {
			open, more = open[:5], fmt.Sprintf(" and %d more", n)
		}
		return nil, fmt.Errorf("shadow: masking does not cover sensitive data: say what happens to %s%s (keep leaves a column as it is)", strings.Join(open, ", "), more)
	}
	return out, nil
}

// mask changes the copy that c is connected to, or leaves it as it was.
func (c *dbConn) mask(ctx context.Context, cfg *config.ShadowDatabase, key maskKey) ([]MaskedColumn, error) {
	if c.dialect == "postgres" { // where it exists; the role of a copy has a limit
		if _, err := c.strings(ctx, "SELECT set_config(name,'0',false) FROM pg_settings WHERE name='transaction_timeout'"); err != nil {
			return nil, maskError("prepare", err)
		}
	}
	if err := c.begin(ctx); err != nil {
		return nil, maskError("begin", err)
	}
	defer c.rollback() // a no-op after the commit
	schema := func() (string, error) {
		st, err := c.state(ctx, false)
		if err != nil {
			return "", maskError("read the schema", err)
		}
		return st.schemaDigest()
	}
	before, err := schema()
	if err != nil {
		return nil, err
	}
	steps := c.sqliteMasking
	if c.dialect == "postgres" {
		steps = c.postgresMasking
	}
	var done []MaskedColumn
	err = steps(ctx, cfg, func(have []maskable) error {
		plan, err := planMask(cfg, have)
		if err != nil {
			return err
		}
		for _, u := range plan {
			q, args := u.sql(c.dialect, key)
			res, err := c.conn.ExecContext(ctx, q, args...)
			if err != nil {
				return maskError("change "+u.table.String(), err)
			}
			rows, err := res.RowsAffected()
			if err != nil {
				return maskError("change "+u.table.String(), err)
			}
			for _, r := range u.rules {
				done = append(done, MaskedColumn{Column: r.Name, Transform: r.Kind, Rows: rows})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Triggers were taken away and put back, so make sure that all of them are.
	after, err := schema()
	if err != nil {
		return nil, err
	}
	if before != after {
		return nil, errors.New("shadow: masking changed the schema of the copy")
	}
	if err := c.commit(ctx); err != nil {
		return nil, maskError("commit", err)
	}
	return done, nil
}

// maskError leaves out what a database says about the values of a row.
func maskError(what string, err error) error {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.As(err, &pg):
		why := "SQLSTATE " + pg.Code
		if pg.ConstraintName != "" {
			why += ", constraint " + pg.ConstraintName
		}
		return fmt.Errorf("shadow: masking failed: %s: %s", what, why)
	}
	return fmt.Errorf("shadow: masking failed: %s: %w", what, err)
}

// maskIdent quotes the names of a rule, which are data and never SQL.
func maskIdent(parts ...string) string {
	return pgx.Identifier(slices.DeleteFunc(parts, func(p string) bool { return p == "" })).Sanitize()
}

// sql is one UPDATE for all the columns of a table. Each reads the value from
// before the statement. Names are quoted, and everything else is a parameter.
func (u maskUpdate) sql(dialect string, key maskKey) (string, []any) {
	var args []any
	arg := func(v any, typ string) string {
		args = append(args, v)
		if dialect == "sqlite" {
			return "?"
		}
		return fmt.Sprintf("$%d::%s", len(args), typ)
	}
	hash := func(col string) string {
		if dialect == "sqlite" {
			return sqliteMask + "(" + arg(key[:], "") + ",CASE typeof(" + col + ") WHEN 'blob' THEN " + col + " ELSE CAST(" + col + " AS TEXT) END)"
		}
		inner, outer := key.pads()
		return "left(encode(sha256(" + arg(outer, "bytea") + "||sha256(" + arg(inner, "bytea") + "||convert_to(" + col + "::text,'UTF8'))),'hex')," + fmt.Sprint(maskDigits) + ")"
	}
	var sets []string
	for i, r := range u.rules {
		col := maskIdent(u.columns[i].column)
		var to string
		switch r.Kind {
		case config.MaskNull:
			sets = append(sets, col+"=NULL")
			continue
		case config.MaskRedact:
			to = arg("REDACTED", "text")
		case config.MaskConstant:
			to = arg(r.Value, "text")
		case config.MaskEmail:
			to = "'user-'||substr(" + hash(col) + ",1,24)||'@example.invalid'"
		default:
			to = hash(col)
		}
		if dialect == "postgres" {
			to = "CAST(" + to + " AS " + u.columns[i].typ + ")" // as the catalog writes it
		}
		sets = append(sets, col+"=CASE WHEN "+col+" IS NULL THEN NULL ELSE "+to+" END")
	}
	return "UPDATE " + maskIdent(u.table.Schema, u.table.Table) + " SET " + strings.Join(sets, ", "), args
}

// --- SQLite ---

// sqliteMasking runs update without the triggers of the copy: one could write the
// old value into another table.
func (c *dbConn) sqliteMasking(ctx context.Context, _ *config.ShadowDatabase, update func([]maskable) error) error {
	run := func(what, q string, args ...any) error {
		if err := c.exec(ctx, q, args...); err != nil {
			return maskError(what, err)
		}
		return nil
	}
	if err := run("defer the foreign keys", "PRAGMA defer_foreign_keys=ON"); err != nil {
		return err
	}
	tables, err := c.strings(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name NOT LIKE 'sqlite\_%' ESCAPE '\' AND name<>'`+markerTable+`' ORDER BY name`)
	if err != nil {
		return maskError("read the tables", err)
	}
	var have []maskable
	for _, t := range tables {
		cols, err := c.strings(ctx, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, t) // without generated ones
		if err != nil {
			return maskError("read the columns", err)
		}
		for _, col := range cols {
			have = append(have, maskable{table: config.SensitiveTable{Table: t}, column: col})
		}
	}
	names, err := c.strings(ctx, `SELECT name FROM sqlite_schema WHERE type='trigger' ORDER BY rowid`)
	if err != nil {
		return maskError("read the triggers", err)
	}
	texts, err := c.strings(ctx, `SELECT sql FROM sqlite_schema WHERE type='trigger' ORDER BY rowid`)
	if err != nil {
		return maskError("read the triggers", err)
	}
	for _, name := range names {
		if err := run("put the triggers aside", "DROP TRIGGER "+maskIdent(name)); err != nil {
			return err
		}
	}
	if err := update(have); err != nil {
		return err
	}
	for _, text := range texts {
		if err := run("restore the triggers", text); err != nil {
			return err
		}
	}
	// Samples of indexed values, which another build of SQLite may have left.
	samples, err := c.strings(ctx, `SELECT name FROM sqlite_schema WHERE type='table' AND name IN ('sqlite_stat3','sqlite_stat4')`)
	if err != nil {
		return maskError("read the statistics", err)
	}
	for _, name := range samples {
		if err := run("clear the statistics", "DELETE FROM "+maskIdent(name)); err != nil {
			return err
		}
	}
	return nil
}

// --- PostgreSQL ---

const pgMaskable = `SELECT n.nspname::text, c.relname::text, a.attname::text, format_type(a.atttypid,NULL), c.relispartition
	FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace
	WHERE a.attnum>0 AND NOT a.attisdropped AND a.attgenerated='' AND c.relkind IN ('r','p') AND `

// pgMaterialized lists the materialized views that hold rows, each after those
// that it reads, also through plain views.
const pgMaterialized = `WITH RECURSIVE reads AS (
		SELECT DISTINCT r.ev_class AS reader, d.refobjid AS source FROM pg_rewrite r
		JOIN pg_depend d ON d.classid='pg_rewrite'::regclass AND d.objid=r.oid AND d.refclassid='pg_class'::regclass
		WHERE r.rulename='_RETURN' AND d.refobjid<>r.ev_class
	), depth(oid,n) AS (
		SELECT oid,0 FROM pg_class WHERE relkind IN ('v','m')
		UNION SELECT reads.reader, depth.n+1 FROM depth JOIN reads ON reads.source=depth.oid
	) SELECT c.oid::regclass::text FROM pg_class c JOIN depth ON depth.oid=c.oid WHERE c.relkind='m' AND c.relispopulated AND `

// postgresMasking runs update without the triggers of the copy, and then renews
// what PostgreSQL derived from the old values: materialized views, and the
// statistics, which hold the most common values of each column.
func (c *dbConn) postgresMasking(ctx context.Context, cfg *config.ShadowDatabase, update func([]maskable) error) error {
	run := func(what, q string) error {
		if err := c.exec(ctx, q); err != nil {
			return maskError(what, err)
		}
		return nil
	}
	// row_security off: a policy that would hide rows from the UPDATE is an error.
	if err := run("prepare", "SET LOCAL statement_timeout=0; SET LOCAL row_security=off; SET CONSTRAINTS ALL DEFERRED"); err != nil {
		return err
	}
	if _, err := c.qualifiedNames(ctx); err != nil { // until the end of the transaction
		return maskError("prepare", err)
	}
	have, err := c.pgMaskables(ctx)
	if err != nil {
		return maskError("read the columns", err)
	}
	// What would keep a value, and cannot be masked.
	leaks := `SELECT 'the foreign table '||c.oid::regclass FROM pg_class c WHERE c.relkind='f' AND ` + pgUserRelation +
		` UNION ALL SELECT 'the rule '||r.rulename||' on '||c.oid::regclass FROM pg_rewrite r JOIN pg_class c ON c.oid=r.ev_class WHERE r.ev_type='2' AND r.ev_enabled<>'D' AND c.relkind IN ('r','p') AND ` + pgUserRelation
	if cfg.Sensitive {
		leaks += ` UNION ALL SELECT 'the large object '||min(oid) FROM pg_largeobject_metadata HAVING count(*)>0`
	}
	found, err := c.strings(ctx, leaks+" ORDER BY 1")
	if err != nil {
		return maskError("look for what cannot be masked", err)
	}
	if len(found) > 0 {
		return fmt.Errorf("shadow: masking cannot reach %s, which may hold or keep the old values", found[0])
	}
	// Parents first: PostgreSQL passes their state on to the partitions, and
	// before version 15 it calls the triggers there internal. Those of foreign and
	// unique keys stay at work.
	triggers := ` FROM pg_trigger t JOIN pg_class c ON c.oid=t.tgrelid
		WHERE NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.oid=t.tgconstraint AND k.contype<>'t') AND c.relkind IN ('r','p') AND ` + pgUserRelation +
		` ORDER BY (SELECT count(*) FROM pg_partition_ancestors(c.oid)), c.oid, t.oid`
	aside, err := c.strings(ctx, `SELECT 'ALTER TABLE '||c.oid::regclass||' DISABLE TRIGGER '||quote_ident(t.tgname)`+triggers)
	if err != nil {
		return maskError("read the triggers", err)
	}
	states := `SELECT 'ALTER TABLE '||c.oid::regclass||CASE t.tgenabled WHEN 'O' THEN ' ENABLE' WHEN 'R' THEN ' ENABLE REPLICA' WHEN 'A' THEN ' ENABLE ALWAYS' ELSE ' DISABLE' END||' TRIGGER '||quote_ident(t.tgname)` + triggers
	back, err := c.strings(ctx, states)
	if err != nil {
		return maskError("read the triggers", err)
	}
	for _, q := range aside {
		if err := run("put the triggers aside", q); err != nil {
			return err
		}
	}
	if err := update(have); err != nil {
		return err
	}
	if err := run("check the constraints", "SET CONSTRAINTS ALL IMMEDIATE"); err != nil {
		return err
	}
	for _, q := range back {
		if err := run("restore the triggers", q); err != nil {
			return err
		}
	}
	if now, err := c.strings(ctx, states); err != nil {
		return maskError("read the triggers", err)
	} else if !slices.Equal(now, back) {
		return errors.New("shadow: masking could not restore the triggers of the copy")
	}
	views, err := c.strings(ctx, pgMaterialized+pgUserRelation+` GROUP BY c.oid ORDER BY max(depth.n), c.oid`)
	if err != nil {
		return maskError("read the materialized views", err)
	}
	// Emptied first, so that one which reads another in a way that the catalog
	// does not show fails, and does not take its old rows.
	for _, how := range []string{" WITH NO DATA", " WITH DATA"} {
		for _, v := range views {
			if err := run("refresh "+v, "REFRESH MATERIALIZED VIEW "+v+how); err != nil {
				return err
			}
		}
	}
	return c.renewStatistics(ctx, cfg)
}

// pgSampled are the relations whose statistics may hold a value that was masked:
// the masked tables, what inherits from them (such as partitions), the parents
// of all these, every materialized view, and the indexes of all of them. An
// index on an expression has statistics of its own. pgSampledColumns has their
// columns; of a table only the masked and the generated ones. $1 to $3 are the
// masked columns.
const pgSampled = `WITH RECURSIVE masked(oid,col,above) AS (
		SELECT c.oid, m.col::name, false FROM unnest($1::text[],$2::text[],$3::text[]) m(nsp,rel,col)
		JOIN pg_namespace n ON n.nspname=m.nsp JOIN pg_class c ON c.relnamespace=n.oid AND c.relname=m.rel
		UNION SELECT CASE i.inhrelid WHEN masked.oid THEN i.inhparent ELSE i.inhrelid END, masked.col, i.inhrelid=masked.oid
		FROM masked JOIN pg_inherits i ON i.inhrelid=masked.oid OR i.inhparent=masked.oid AND NOT masked.above
	), holder(oid) AS (
		SELECT oid FROM masked UNION SELECT c.oid FROM pg_class c WHERE c.relkind='m' AND `
const pgSampledColumns = `
	), sampled AS (
		SELECT n.nspname, c.oid, c.relname, c.relkind, c.relispopulated, c.reltuples, a.attname, a.attstattarget
		FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
		WHERE c.oid IN (SELECT oid FROM holder) AND (c.relkind='m' OR a.attgenerated<>'' OR (c.oid,a.attname) IN (SELECT oid,col FROM masked))
		OR c.relkind='i' AND c.oid IN (SELECT indexrelid FROM pg_index WHERE indrelid IN (SELECT oid FROM holder))
	) `

// pgStale lists what ANALYZE left as it was, and so may be from before the
// masking. ANALYZE writes statistics only if it got a row, and reltuples is 0 if
// it got none. It passes over a view without data, and a column or an object
// with the target 0. The statistics that a table has together with its children
// come from the rows of all of them. The rows of a table with forced row
// security are hidden from pg_stats, but the owner can lift that.
const pgStale = `SELECT s.oid::regclass::text FROM sampled s LEFT JOIN pg_stats p ON p.schemaname=s.nspname AND p.tablename=s.relname AND p.attname=s.attname
	WHERE (p.attname IS NOT NULL OR row_security_active(s.oid)) AND (s.attstattarget=0 OR NOT s.relispopulated OR
		CASE WHEN p.inherited AND s.relkind='r' THEN NOT EXISTS (SELECT 1 FROM pg_inherits WHERE inhparent=s.oid) OR NOT EXISTS (
			WITH RECURSIVE tree(oid) AS (SELECT s.oid UNION SELECT i.inhrelid FROM tree JOIN pg_inherits i ON i.inhparent=tree.oid)
			SELECT 1 FROM tree JOIN pg_class k ON k.oid=tree.oid WHERE k.reltuples>0)
		ELSE s.reltuples<=0 END)
	UNION SELECT c.oid::regclass::text FROM pg_statistic_ext e JOIN pg_class c ON c.oid=e.stxrelid JOIN pg_namespace n ON n.oid=e.stxnamespace
	WHERE c.oid IN (SELECT oid FROM holder) AND (e.stxstattarget=0 OR NOT c.relispopulated OR c.reltuples<=0
		OR EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid=c.oid AND a.attnum=ANY(e.stxkeys) AND a.attstattarget=0))
	AND (EXISTS (SELECT 1 FROM pg_stats_ext p WHERE p.statistics_schemaname=n.nspname AND p.statistics_name=e.stxname AND p.most_common_vals IS NOT NULL)
		OR EXISTS (SELECT 1 FROM pg_stats_ext_exprs p WHERE p.statistics_schemaname=n.nspname AND p.statistics_name=e.stxname
			AND (p.most_common_vals IS NOT NULL OR p.histogram_bounds IS NOT NULL OR p.most_common_elems IS NOT NULL)))
	ORDER BY 1`

// renewStatistics makes sure that no statistics are left from before the
// masking. From version 18 on the owner can clear them; before, statistics that
// ANALYZE does not replace are an error.
func (c *dbConn) renewStatistics(ctx context.Context, cfg *config.ShadowDatabase) error {
	rules, err := cfg.MaskRules()
	if err != nil {
		return err
	}
	schemas, tables, columns := []string{}, []string{}, []string{}
	for _, r := range rules {
		if r.Kind != config.MaskKeep {
			schemas, tables, columns = append(schemas, r.Schema), append(tables, r.Table), append(columns, r.Column)
		}
	}
	sampled := pgSampled + pgUserRelation + pgSampledColumns
	clears, err := c.strings(ctx, "SELECT 'x' WHERE has_function_privilege(to_regprocedure('pg_clear_attribute_stats(text,text,text,boolean)'),'EXECUTE')")
	if err != nil {
		return maskError("clear the statistics", err)
	}
	if len(clears) > 0 {
		if _, err := c.strings(ctx, sampled+`SELECT count(pg_clear_attribute_stats(nspname::text,relname::text,attname::text,inherited))::text FROM sampled, (VALUES (true),(false)) v(inherited)`, schemas, tables, columns); err != nil {
			return maskError("clear the statistics", err)
		}
	}
	if err := c.exec(ctx, "ANALYZE"); err != nil {
		return maskError("renew the statistics", err)
	}
	stale, err := c.strings(ctx, sampled+pgStale, schemas, tables, columns)
	if err != nil {
		return maskError("check the statistics", err)
	}
	if len(stale) > 0 {
		return fmt.Errorf("shadow: masking cannot renew the statistics of %s, which may hold old values: ANALYZE gets no row there, or its statistics target is 0; see masking in docs/shadow-databases.md", strings.Join(stale, ", "))
	}
	return nil
}

func (c *dbConn) pgMaskables(ctx context.Context) ([]maskable, error) {
	rows, err := c.conn.QueryContext(ctx, pgMaskable+pgUserRelation+` ORDER BY 1, 2, a.attnum`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []maskable
	for rows.Next() {
		var m maskable
		if err := rows.Scan(&m.table.Schema, &m.table.Table, &m.column, &m.typ, &m.partition); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// --- Copies ---

// rawCopy is where a SQLite copy is while it is masked. An agent can open the
// file of its copy as soon as it exists, so it must not exist earlier. Nor may
// it be the file that was masked: that one still has the old values in pages
// that are not in use.
func (m *Manager) rawCopy(session, name string) string {
	return filepath.Join(m.dir(session), "server", filepath.Base(name)+".raw")
}

// maskCopy masks a new copy. If that fails, the caller removes the copy.
func (m *Manager) maskCopy(ctx context.Context, cfg *config.ShadowDatabase, copied dbAccess, key maskKey) (*MaskingRecord, error) {
	r := &MaskingRecord{}
	var err error
	if r.RulesDigest, err = maskingRules(cfg); err != nil {
		return nil, err
	}
	conn, err := copied.open(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.close()
	if r.Columns, err = conn.mask(ctx, cfg, key); err != nil {
		return nil, err
	}
	r.At = m.timestamp()
	return r, nil
}

// wrongMasking says why the agent's copy was not masked as the configuration
// asks for now, or returns "". The agent has seen that copy, so a verification
// cannot repair it. A session that a push started has none.
func (s *Session) wrongMasking(cfg *config.ShadowDatabase) (string, error) {
	if cfg == nil || cfg.Masking == nil || s.GitRemote && s.Branch != sessionBranch+s.ID {
		return "", nil
	}
	want, err := maskingRules(cfg)
	if err != nil || s.Masking != nil && s.Masking.RulesDigest == want {
		return "", err
	}
	return "the session's database copy was made with other masking than is configured now; create a new session", nil
}
