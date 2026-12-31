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
	version    int
	stmts      []string
	concurrent []string                                            // PostgreSQL only: CREATE/DROP INDEX CONCURRENTLY outside a tx
	backfill   func(ctx context.Context, pool *pgxpool.Pool) error // PostgreSQL only: batched backfill outside a tx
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
		{version: 1, stmts: []string{sqliteBaseSchema}},
		{version: 2, stmts: []string{`ALTER TABLE runs ADD COLUMN retry_count INTEGER NOT NULL DEFAULT 0`}},
		{version: 3, stmts: []string{
			`ALTER TABLE runs ADD COLUMN dispatch_owner TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE runs ADD COLUMN dispatch_generation INTEGER NOT NULL DEFAULT 0`,
			`ALTER TABLE runs ADD COLUMN lease_expires_at TEXT NOT NULL DEFAULT ''`,
		}},
		{version: 4, stmts: []string{`CREATE TABLE IF NOT EXISTS kv_state (
			namespace TEXT NOT NULL,
			key TEXT NOT NULL,
			value_json TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (namespace, key)
		);`}},
		{version: 5, stmts: RelationalMigrationsSQL()},
		{version: 6, stmts: Stage2SQLiteMigrationsSQL()},
		{version: 7, stmts: []string{`ALTER TABLE memory_entries ADD COLUMN meta_json TEXT NOT NULL DEFAULT ''`}},
		{version: 8, stmts: V8SQLiteMigrationsSQL()},
		{version: 9, stmts: V9SQLiteMigrationsSQL()},
		{version: 10, stmts: V10MigrationsSQL()},
		{version: 11, stmts: V11MigrationsSQL()},
		{version: 12, stmts: V12SQLiteMigrationsSQL()},
		{version: 13, stmts: v13Migrations(false)},
		{version: 14, stmts: V14MigrationsSQL()},
		{version: 15, stmts: V15MigrationsSQL()},
		{version: 16, stmts: V16MigrationsSQL()},
		{version: 17, stmts: nil}, // only for PostgreSQL
		{version: 18, stmts: V18SQLiteMigrationsSQL()},
		{version: 19, stmts: V19MigrationsSQL()},
		{version: 20, stmts: V20MigrationsSQL()},
		{version: 21, stmts: v21Migrations("")},
		{version: 22, stmts: v22SQLiteMigrations()},
		{version: 23, stmts: v23Migrations(`INTEGER`)},
		{version: 24, stmts: V24MigrationsSQL()},
		{version: 25, stmts: v25Migrations("")},
		{version: 26, stmts: V26MigrationsSQL()},
	}
}

func postgresMigrations() []migration {
	return []migration{
		{version: 1, stmts: []string{PostgresSchemaSQL()}},
		{version: 2, stmts: []string{`ALTER TABLE runs ADD COLUMN IF NOT EXISTS retry_count INTEGER NOT NULL DEFAULT 0`}},
		{version: 3, stmts: []string{
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS dispatch_owner TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS dispatch_generation BIGINT NOT NULL DEFAULT 0`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS lease_expires_at TEXT NOT NULL DEFAULT ''`,
		}},
		{version: 4, stmts: nil}, // kv_state is part of the first schema
		{version: 5, stmts: RelationalMigrationsSQL()},
		{version: 6, stmts: Stage2PostgresMigrationsSQL()},
		{version: 7, stmts: []string{`ALTER TABLE memory_entries ADD COLUMN IF NOT EXISTS meta_json TEXT NOT NULL DEFAULT ''`}},
		{version: 8, stmts: V8PostgresMigrationsSQL()},
		{version: 9, stmts: V9PostgresMigrationsSQL()},
		{version: 10, stmts: V10MigrationsSQL()},
		{version: 11, concurrent: []string{
			`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_runs_state_action ON runs(state, action_name)`,
			`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_runs_action_created ON runs(action_name, created_at)`,
			`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_runs_tenant_created ON runs(tenant_id, created_at DESC)`,
		}},
		{version: 12, stmts: V12PostgresMigrationsSQL()},
		{version: 13, stmts: v13Migrations(true)},
		{version: 14, stmts: V14MigrationsSQL()},
		{version: 15, stmts: []string{`ALTER TABLE runs ADD COLUMN IF NOT EXISTS dispatch_spent BIGINT NOT NULL DEFAULT 0`}, backfill: v15BackfillPostgres},
		{version: 16, stmts: V16MigrationsSQL()},
		{version: 17, stmts: V17PostgresMigrationsSQL()},
		{version: 18, stmts: V18PostgresMigrationsSQL()},
		{version: 19, stmts: V19MigrationsSQL()},
		{version: 20, stmts: []string{
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS attempt_deadline_at TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS total_deadline_at TEXT NOT NULL DEFAULT ''`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS heartbeat_timeout_ms BIGINT NOT NULL DEFAULT 0`,
			`ALTER TABLE runs ADD COLUMN IF NOT EXISTS last_heartbeat_at TEXT NOT NULL DEFAULT ''`,
		}, concurrent: []string{
			`CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_runs_overdue ON runs(id) WHERE ` + overdueStates,
		}},
		{version: 21, stmts: v21TableMigrations(pgBytewise), concurrent: v21ConcurrentIndexes(pgBytewise)},
		{version: 22, stmts: v22PostgresMigrations()},
		{version: 23, stmts: v23Migrations(`BIGINT`)},
		{version: 24, stmts: V24MigrationsSQL()},
		{version: 25, stmts: v25Migrations(pgBytewise)},
		{version: 26, stmts: V26PostgresMigrationsSQL()},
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
	var pending []migration
	for _, m := range list {
		if !done[m.version] {
			pending = append(pending, m)
		}
	}
	if len(pending) == 0 {
		return nil // no lock and no DDL rights needed when all are applied
	}
	// Hold pgMigrationLock on one dedicated connection outside any transaction
	// for the whole migration pass. That way concurrent openers never hold an
	// open transaction while waiting on pgMigrationLock, which would otherwise
	// deadlock with CREATE INDEX CONCURRENTLY.
	conn, release, err := acquirePGMigrationConn(ctx, pool)
	if err != nil {
		return err
	}
	defer release()
	for _, m := range pending {
		if err := pgMigrateOneOnConn(ctx, pool, conn, m); err != nil {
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

func acquirePGMigrationConn(ctx context.Context, pool *pgxpool.Pool) (*pgxpool.Conn, func(), error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return nil, nil, err
	}
	release := func() {
		_ = conn.Conn().Close(context.Background())
		conn.Release()
	}
	if _, err := conn.Exec(ctx, `SET lock_timeout = 0; SET statement_timeout = 0`); err != nil {
		release()
		return nil, nil, err
	}
	if err := acquirePGMigrationLock(ctx, conn); err != nil {
		release()
		return nil, nil, err
	}
	if _, err := conn.Exec(ctx, createMigrationsTable); err != nil {
		release()
		return nil, nil, err
	}
	return conn, release, nil
}

func pgMigrateOne(ctx context.Context, pool *pgxpool.Pool, m migration) error {
	conn, release, err := acquirePGMigrationConn(ctx, pool)
	if err != nil {
		return err
	}
	defer release()
	return pgMigrateOneOnConn(ctx, pool, conn, m)
}

// acquirePGMigrationLock takes pgMigrationLock using non-blocking
// pg_try_advisory_lock polling so waiting connections never hold an active
// PostgreSQL virtualxid that would deadlock with CREATE INDEX CONCURRENTLY.
func acquirePGMigrationLock(ctx context.Context, conn *pgxpool.Conn) error {
	for {
		var got bool
		if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, pgMigrationLock).Scan(&got); err != nil {
			return err
		}
		if got {
			return nil
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func pgMigrateOneOnConn(ctx context.Context, pool *pgxpool.Pool, conn *pgxpool.Conn, m migration) error {
	if len(m.concurrent) > 0 || m.backfill != nil {
		return pgMigrateNonBlocking(ctx, pool, conn, m)
	}
	// READ COMMITTED: what is read after the lock was granted includes what
	// its last holder committed, whatever the server's default level is.
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer rollback(ctx, tx)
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

var createConcurrentIndex = regexp.MustCompile(`(?i)^\s*CREATE\s+INDEX\s+CONCURRENTLY\s+IF\s+NOT\s+EXISTS\s+(\w+)\s`)

// pgMigrateNonBlocking runs a migration that creates or drops indexes
// CONCURRENTLY or performs a batched backfill outside a single transaction,
// so live writes to existing tables are not blocked. The caller holds
// pgMigrationLock on conn outside any transaction.
func pgMigrateNonBlocking(ctx context.Context, pool *pgxpool.Pool, conn *pgxpool.Conn, m migration) error {
	var done bool
	if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, m.version).Scan(&done); err != nil || done {
		return err
	}
	if len(m.stmts) > 0 || migrationSteps[m.version] != nil {
		tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			return err
		}
		defer rollback(ctx, tx)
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
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	if m.backfill != nil {
		if err := m.backfill(ctx, pool); err != nil {
			return err
		}
	}
	for _, stmt := range m.concurrent {
		trimmed := strings.TrimSpace(stmt)
		// If a prior crash left an INVALID index, drop it before recreating.
		if match := createConcurrentIndex.FindStringSubmatch(trimmed); match != nil {
			var invalid bool
			if err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid WHERE c.relname = $1 AND NOT i.indisvalid)`, match[1]).Scan(&invalid); err != nil {
				return err
			}
			if invalid {
				if _, err := conn.Exec(ctx, `DROP INDEX CONCURRENTLY IF EXISTS `+match[1]); err != nil {
					return err
				}
			}
		}
		if _, err := conn.Exec(ctx, trimmed); err != nil {
			return err
		}
	}
	_, err := conn.Exec(ctx, `INSERT INTO schema_migrations(version, applied_at) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING`, m.version, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

// v15BackfillBatchSize bounds each backfill transaction on PostgreSQL so live
// writes are not blocked by a single table-wide UPDATE.
const v15BackfillBatchSize = 1000

func v15BackfillPostgres(ctx context.Context, pool *pgxpool.Pool) error {
	for {
		tag, err := pool.Exec(ctx, `UPDATE runs SET dispatch_spent = dispatch_generation
			WHERE id IN (SELECT id FROM runs WHERE dispatch_spent < dispatch_generation LIMIT $1)`, v15BackfillBatchSize)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
	}
}
