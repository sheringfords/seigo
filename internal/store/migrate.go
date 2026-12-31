package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Schema migrations. Each one commits together with its row in
// schema_migrations, so a crash leaves it either applied and recorded or not
// applied at all. Processes that open the same database at the same time take
// turns: SQLite by BEGIN IMMEDIATE, PostgreSQL by an advisory lock.

type migration struct {
	version int
	stmts   []string
}

// V11MigrationsSQL returns the statements of migration v11, the same for both
// databases: indexes for the circuit breaker (which PostgreSQL already had),
// for the rate limit and for the run list of one tenant.
func V11MigrationsSQL() []string {
	return []string{
		`CREATE INDEX IF NOT EXISTS idx_runs_state_action ON runs(state, action_name)`,
		`CREATE INDEX IF NOT EXISTS idx_runs_action_created ON runs(action_name, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_runs_tenant_created ON runs(tenant_id, created_at DESC)`,
	}
}

func sqliteMigrations() []migration {
	return []migration{
		{1, []string{sqliteBaseSchema}},
		{2, []string{`ALTER TABLE runs ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0`}},
		{3, []string{
			`ALTER TABLE runs ADD COLUMN dispatch_owner TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE runs ADD COLUMN dispatch_generation INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE runs ADD COLUMN lease_expires_at TEXT NOT NULL DEFAULT ''`,
		}},
		{4, []string{`CREATE TABLE IF NOT EXISTS kv_state (
			namespace TEXT NOT NULL,
			key TEXT NOT NULL,
			value_json TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (namespace, key)
		);`}},
		{5, RelationalMigrationsSQL()},
		{6, Stage2SQLiteMigrationsSQL()},
		{7, []string{`ALTER TABLE memory_entries ADD COLUMN meta_json TEXT NOT NULL DEFAULT ''`}},
		{8, V8SQLiteMigrationsSQL()},
		{9, V9SQLiteMigrationsSQL()},
		{10, V10MigrationsSQL()},
		{11, V11MigrationsSQL()},
		{12, V12SQLiteMigrationsSQL()},
		{13, v13Migrations(false)},
		{14, V14MigrationsSQL()},
		{15, V15MigrationsSQL()},
		{16, V16MigrationsSQL()},
		{17, nil}, // only for PostgreSQL
		{18, V18SQLiteMigrationsSQL()},
		{19, V19MigrationsSQL()},
		{20, V20MigrationsSQL()},
		{21, v21Migrations("")},
		{22, v22SQLiteMigrations()},
		{23, v23Migrations(`INTEGER`)},
		{24, V24MigrationsSQL()},
		{25, v25Migrations("")},
	}
}

func postgresMigrations() []migration {
	return []migration{
		{1, []string{PostgresSchemaSQL()}},
		{2, []string{`ALTER TABLE runs ADD COLUMN IF NOT EXISTS retry_count INTEGER NOT NULL DEFAULT 0`}},
		{3, []string{
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS dispatch_owner TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS dispatch_generation BIGINT NOT NULL DEFAULT 0`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS lease_expires_at TEXT NOT NULL DEFAULT ''`,
		}},
		{4, nil}, // kv_state is part of the first schema
		{5, RelationalMigrationsSQL()},
		{6, Stage2PostgresMigrationsSQL()},
		{7, []string{`ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS meta_json TEXT NOT NULL DEFAULT ''`}},
		{8, V8PostgresMigrationsSQL()},
		{9, V9PostgresMigrationsSQL()},
		{10, V10MigrationsSQL()},
		{11, V11MigrationsSQL()},
		{12, V12PostgresMigrationsSQL()},
		{13, v13Migrations(true)},
		{14, V14MigrationsSQL()},
		{15, V15MigrationsSQL()},
		{16, V16MigrationsSQL()},
		{17, V17PostgresMigrationsSQL()},
		{18, V18PostgresMigrationsSQL()},
		{19, V19MigrationsSQL()},
		{20, V20MigrationsSQL()},
		{21, v21Migrations(pgBytewise)},
		{22, v22PostgresMigrations()},
		{23, v23Migrations(`BIGINT`)},
		{24, V24MigrationsSQL()},
		{25, v25Migrations(pgBytewise)},
	}
}

// ErrSchemaTooNew is returned for a database that a later version of Seigo has
// migrated. This version does not know what the later schema means: a column
// that it does not write can be the one that a later rule relies on.
var ErrSchemaTooNew = errors.New("the database was migrated by a later version of Seigo")

// checkSchemaVersion refuses a database with a migration after the last of list.
func checkSchemaVersion(applied int, list []migration) error {
	if last := list[len(list)-1].version; applied > last {
		return fmt.Errorf("%w: it has schema version %d and this program knows %d; run the later version, or restore a backup from before the upgrade", ErrSchemaTooNew, applied, last)
	}
	return nil
}

// sqliteSchemaVersion returns the highest applied migration, or 0 for a new
// database. It writes nothing.
func sqliteSchemaVersion(ctx context.Context, db *sql.DB) (version int, err error) {
	err = retryBusy(ctx, func() error {
		var tables int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&tables); err != nil || tables == 0 {
			return err
		}
		return db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&version)
	})
	return version, err
}

// checkPostgresSchema is checkSchemaVersion for PostgreSQL.
func checkPostgresSchema(ctx context.Context, pool *pgxpool.Pool, list []migration) error {
	done, err := pgAppliedVersions(ctx, pool)
	if err != nil {
		return err
	}
	applied := 0
	for v := range done {
		applied = max(applied, v)
	}
	return checkSchemaVersion(applied, list)
}

const createMigrationsTable = `CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)`

var addColumn = regexp.MustCompile(`(?i)^\s*ALTER\s+TABLE\s+(\w+)\s+ADD\s+COLUMN\s+(\w+)\s`)

// sqliteHasColumn reports whether stmt adds a column that its table already
// has. A new database has some columns from its first schema, and a version
// before v11 that crashed inside a migration left its first columns behind.
func sqliteHasColumn(ctx context.Context, conn *sql.Conn, stmt string) (bool, error) {
	m := addColumn.FindStringSubmatch(stmt)
	if m == nil {
		return false, nil
	}
	var n int
	err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE lower(name) = lower(?)`, m[1], m[2]).Scan(&n)
	return n > 0, err
}

func (s *Store) migrate(ctx context.Context, list []migration) error {
	if err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, createMigrationsTable)
		return err
	}); err != nil {
		return err
	}
	for _, m := range list {
		if err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
			var done int
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM schema_migrations WHERE version = ?`, m.version).Scan(&done); err != nil || done > 0 {
				return err
			}
			for _, stmt := range m.stmts {
				if has, err := sqliteHasColumn(ctx, conn, stmt); err != nil {
					return err
				} else if has {
					continue
				}
				if _, err := conn.ExecContext(ctx, stmt); err != nil {
					return err
				}
			}
			if step := migrationSteps[m.version]; step != nil {
				if err := step(ctx, sqliteShadowTx{conn}); err != nil {
					return err
				}
			}
			_, err := conn.ExecContext(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, m.version, time.Now().UTC().Format(time.RFC3339Nano))
			return err
		}); err != nil {
			return fmt.Errorf("sqlite migration v%d: %w", m.version, err)
		}
	}
	return nil
}

// pgMigrationLock is the advisory lock that migrations hold ("seigomig"). It
// belongs to the transaction and not to the session, so it also works behind
// a pooler and cannot be left behind.
const pgMigrationLock int64 = 0x73656967_6f6d6967

func migratePostgres(ctx context.Context, pool *pgxpool.Pool, list []migration) error {
	done, err := pgAppliedVersions(ctx, pool)
	if err != nil {
		return err
	}
	for _, m := range list {
		if done[m.version] {
			continue // no lock and no DDL rights needed when all are applied
		}
		if err := pgMigrateOne(ctx, pool, m); err != nil {
			return fmt.Errorf("postgres migration v%d: %w", m.version, err)
		}
	}
	return nil
}

func pgAppliedVersions(ctx context.Context, pool *pgxpool.Pool) (map[int]bool, error) {
	out := map[int]bool{}
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT to_regclass('schema_migrations') IS NOT NULL`).Scan(&exists); err != nil || !exists {
		return out, err
	}
	rows, err := pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return nil, err
	}
	versions, err := pgx.CollectRows(rows, pgx.RowTo[int])
	for _, v := range versions {
		out[v] = true
	}
	return out, err
}

func pgMigrateOne(ctx context.Context, pool *pgxpool.Pool, m migration) error {
	// READ COMMITTED: what is read after the lock was granted includes what
	// its last holder committed, whatever the server's default level is.
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer rollback(ctx, tx)
	if _, err := tx.Exec(ctx, withoutTimeouts); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, pgMigrationLock); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, createMigrationsTable); err != nil {
		return err
	}
	var done bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, m.version).Scan(&done); err != nil || done {
		return err
	}
	for _, stmt := range m.stmts {
		if _, err := tx.Exec(ctx, strings.TrimSpace(stmt)); err != nil {
			return err
		}
	}
	if step := migrationSteps[m.version]; step != nil {
		if err := step(ctx, pgShadowTx{tx}); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING`, m.version, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
