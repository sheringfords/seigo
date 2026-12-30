package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// What Seigo needs of a PostgreSQL connection. "Recorded before it is sent" holds
// only if a commit that was answered is on the disk of the server, so each connection
// asks for that itself, and a server that does not sync at all is refused.

// PostgresOptions are the settings of the connections to PostgreSQL. The zero value is
// for a command that does one thing at a time.
type PostgresOptions struct {
	// Connections is the most that the pool opens. A DSN with pool_max_conns wins.
	Connections int
	// OperatorConnections are kept apart for the contexts of ForOperators. With 0 all
	// share one pool.
	OperatorConnections int
	// AllowFsyncOff opens a server that runs with fsync=off. A crash of its machine can
	// then lose commits, and Seigo can send a call a second time. It is for tests.
	AllowFsyncOff bool
}

const (
	// UnsafeFsyncOff is the environment variable that sets AllowFsyncOff for every
	// command when it is "1".
	UnsafeFsyncOff = "SEIGO_UNSAFE_ALLOW_FSYNC_OFF"

	fewConnections  = 8
	connectTimeout  = 5 * time.Second
	statementWithin = "30s"
	lockWithin      = "10s"
)

// ErrNotDurable means that PostgreSQL may forget a commit that it has answered.
var ErrNotDurable = errors.New("PostgreSQL does not keep what it has committed")

// prepareConnection makes the settings of a new connection. remote_apply promises
// more than on, so it stays. A timeout that the role, the database or the DSN sets
// stays as well.
const prepareConnection = `SELECT
	set_config('synchronous_commit', CASE current_setting('synchronous_commit') WHEN 'remote_apply' THEN 'remote_apply' ELSE 'on' END, false),
	set_config('statement_timeout', CASE current_setting('statement_timeout') WHEN '0' THEN '` + statementWithin + `' ELSE current_setting('statement_timeout') END, false),
	set_config('lock_timeout', CASE current_setting('lock_timeout') WHEN '0' THEN '` + lockWithin + `' ELSE current_setting('lock_timeout') END, false)`

// withoutTimeouts is for a migration, which can take long and waits for the one of
// another server.
const withoutTimeouts = `SELECT set_config('statement_timeout', '0', true), set_config('lock_timeout', '0', true)`

func postgresPool(ctx context.Context, dsn string, connections int) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres DSN: %w", err)
	}
	cfg.MaxConns = int32(min(connections, 10000))
	if cfg.ConnConfig.ConnectTimeout == 0 {
		cfg.ConnConfig.ConnectTimeout = connectTimeout
	}
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, prepareConnection)
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect postgres: %w", err)
	}
	return pool, nil
}

// connections is the size of the main pool.
func (o PostgresOptions) connections(dsn string) int {
	if strings.Contains(dsn, "pool_max_conns") {
		if cfg, err := pgxpool.ParseConfig(dsn); err == nil {
			return int(cfg.MaxConns)
		}
	}
	if o.Connections > 0 {
		return o.Connections
	}
	return fewConnections
}

// checkDurable asks the server for its settings, on a connection of the pool.
func checkDurable(ctx context.Context, pool *pgxpool.Pool, allowFsyncOff bool) error {
	setting := func(name string) (v string, err error) {
		err = pool.QueryRow(ctx, `SHOW `+name).Scan(&v)
		return v, err
	}
	fsync, err := setting("fsync")
	if err != nil {
		return err
	}
	commit, err := setting("synchronous_commit")
	if err != nil {
		return err
	}
	return durable(fsync, commit, allowFsyncOff)
}

// durable judges the settings of a server and of a session on it.
func durable(fsync, commit string, allowFsyncOff bool) error {
	if fsync != "on" && !allowFsyncOff {
		return fmt.Errorf("%w: it runs with fsync=%s, so a crash of its machine can lose the record of a call that was sent. Set fsync=on. For a test database only, there is seigo serve --unsafe-allow-fsync-off or %s=1", ErrNotDurable, fsync, UnsafeFsyncOff)
	}
	if commit != "on" && commit != "remote_apply" {
		return fmt.Errorf("%w: synchronous_commit is %s, although each connection sets it to on; does a pooler in front of the server drop the settings of a session?", ErrNotDurable, commit)
	}
	return nil
}

type operatorsKey struct{}

// ForOperators returns a context whose statements use the connections that are kept
// for operators, so that agents cannot keep a person from stopping them.
func ForOperators(ctx context.Context) context.Context {
	return context.WithValue(ctx, operatorsKey{}, true)
}

// of is the pool for ctx.
func (p fencedPool) of(ctx context.Context) *pgxpool.Pool {
	if mark, _ := ctx.Value(operatorsKey{}).(bool); mark && p.operators != nil {
		return p.operators
	}
	return p.Pool
}
