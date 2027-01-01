package store

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// noSyncDSN names a second PostgreSQL server for tests that runs with fsync=off.
const noSyncDSN = "SEIGO_TEST_PG_NOSYNC_DSN"

func TestOnlyADurableServer(t *testing.T) {
	for _, c := range []struct {
		fsync, commit string
		allow, ok     bool
	}{
		{"on", "on", false, true},
		{"on", "remote_apply", false, true},
		{"off", "on", false, false},
		{"off", "on", true, true},
		{"on", "off", false, false},
		{"on", "local", true, false},
		{"on", "remote_write", false, false},
	} {
		err := durable(c.fsync, c.commit, c.allow)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrNotDurable) {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// A real server with fsync=off is refused, also by a command that has no flag for it,
// and only the explicit setting opens it.
func TestServerWithoutFsyncIsRefused(t *testing.T) {
	dsn := os.Getenv(noSyncDSN)
	if dsn == "" {
		t.Skip(noSyncDSN + " not set")
	}
	ctx, scoped := context.Background(), testSchema(t, dsn)
	if _, err := OpenPostgres(ctx, scoped); !errors.Is(err, ErrNotDurable) || !strings.Contains(err.Error(), "fsync=off") {
		t.Fatalf("opened: %v", err)
	}
	if _, _, err := OpenBackend(ctx, t.TempDir(), scoped); !errors.Is(err, ErrNotDurable) {
		t.Fatalf("opened by a command: %v", err)
	}
	pg, err := OpenPostgresWith(ctx, scoped, PostgresOptions{AllowFsyncOff: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = pg.Close()
	for value, ok := range map[string]bool{"1": true, "true": false, "0": false} {
		t.Setenv(UnsafeFsyncOff, value)
		pg, err := OpenPostgres(ctx, scoped)
		if (err == nil) != ok {
			t.Errorf("%s=%s: %v", UnsafeFsyncOff, value, err)
		}
		if err == nil {
			_ = pg.Close()
		}
	}
}

func settingOf(t *testing.T, p fencedPool, ctx context.Context, name string) (v string) {
	t.Helper()
	if err := p.QueryRow(ctx, `SELECT current_setting($1)`, name).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Each connection of both pools has the settings, whatever the DSN says, and not only
// the first one.
func TestEachConnectionIsPrepared(t *testing.T) {
	dsn, ctx := TestPostgres(t), context.Background()
	for option, want := range map[string]map[string]string{
		"": {"synchronous_commit": "on", "statement_timeout": "30s", "lock_timeout": "10s"},
		"&synchronous_commit=off&statement_timeout=7000&lock_timeout=3000": {"synchronous_commit": "on", "statement_timeout": "7s", "lock_timeout": "3s"},
		"&synchronous_commit=local":                                        {"synchronous_commit": "on"},
		"&synchronous_commit=remote_apply":                                 {"synchronous_commit": "remote_apply"},
	} {
		pg, err := OpenPostgresWith(ctx, dsn+option, PostgresOptions{Connections: 5, OperatorConnections: 2})
		if err != nil {
			t.Fatalf("%q: %v", option, err)
		}
		for _, c := range []struct {
			ctx context.Context
			n   int32
		}{{ctx, 5}, {ForOperators(ctx), 2}} {
			pool := pg.pool.of(c.ctx)
			if got := pool.Config().MaxConns; got != c.n {
				t.Errorf("%q: %d connections, want %d", option, got, c.n)
			}
			if got := pool.Config().ConnConfig.ConnectTimeout; got != connectTimeout {
				t.Errorf("%q: connect timeout %s", option, got)
			}
			var held []pgx.Tx
			for range c.n { // all of them at once
				tx, err := pg.pool.BeginTx(c.ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
				if err != nil {
					t.Fatal(err)
				}
				held = append(held, tx)
				for name, v := range want {
					var got string
					if err := tx.QueryRow(ctx, `SELECT current_setting($1)`, name).Scan(&got); err != nil || got != v {
						t.Errorf("%q: %s is %q, want %q: %v", option, name, got, v, err)
					}
				}
			}
			for _, tx := range held {
				_ = tx.Rollback(ctx)
			}
		}
		_ = pg.Close()
	}
	for _, c := range []struct {
		dsn  string
		o    PostgresOptions
		want int
	}{
		{dsn, PostgresOptions{}, fewConnections},
		{dsn, PostgresOptions{Connections: 36}, 36},
		{dsn + "&pool_max_conns=3", PostgresOptions{Connections: 36}, 3},
	} {
		if got := c.o.connections(c.dsn); got != c.want {
			t.Errorf("%+v: %d connections, want %d", c.o, got, c.want)
		}
	}
}

// Agents that use up their connections, or that all wait for one lock, do not keep an
// operator from reading, stopping and settling runs.
func TestOperatorsHaveTheirOwnConnections(t *testing.T) {
	dsn, ctx := TestPostgres(t), context.Background()
	pg, err := OpenPostgresWith(ctx, dsn, PostgresOptions{Connections: 3, OperatorConnections: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	at := time.Now().UTC().Format(time.RFC3339Nano)
	run := RunRecord{ID: "r", ActionName: "pay", IdempotencyKey: "k", InputHash: "h", Inputs: map[string]string{}, State: StatePending, CreatedAt: at, UpdatedAt: at}
	if err := pg.CreateRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	busy, release := context.WithCancel(ctx)
	var agents sync.WaitGroup
	for range 3 {
		tx, err := pg.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		agents.Go(func() {
			<-busy.Done()
			_ = tx.Rollback(ctx)
		})
	}
	defer func() { release(); agents.Wait() }()

	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	if _, err := pg.GetRunByID(short, "r"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the agents have a connection left: %v", err)
	}
	operator, cancel := context.WithTimeout(ForOperators(ctx), 5*time.Second)
	defer cancel()
	begun := time.Now()
	if err := pg.Ping(operator); err != nil {
		t.Errorf("health: %v", err)
	}
	if _, err := pg.GetRunByID(operator, "r"); err != nil {
		t.Errorf("show: %v", err)
	}
	if _, err := pg.ListRuns(operator, 10); err != nil {
		t.Errorf("list: %v", err)
	}
	if ok, err := pg.TransitionWithEvent(operator, nil, "r", StatePending, StateFailed, "stopped", at); err != nil || !ok {
		t.Errorf("deny: %v %v", ok, err)
	}
	if took := time.Since(begun); took > 2*time.Second {
		t.Errorf("the operator waited %s", took)
	}
}

// A statement that waits for a lock, or that takes too long, ends.
func TestStatementsEnd(t *testing.T) {
	dsn, ctx := TestPostgres(t), context.Background()
	pg, err := OpenPostgres(ctx, dsn+"&lock_timeout=200&statement_timeout=600")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	if _, err := pg.pool.Exec(ctx, `SELECT pg_sleep(20)`); err == nil || !strings.Contains(err.Error(), "statement timeout") {
		t.Errorf("a slow statement: %v", err)
	}
	tx, err := pg.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE runs IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.pool.Exec(ctx, `SELECT 1 FROM runs`); err == nil || !strings.Contains(err.Error(), "lock timeout") {
		t.Errorf("a lock that is held: %v", err)
	}
}

// A server that accepts the connection and says nothing does not hold up the start.
func TestSilentServerEndsTheStart(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	begun := time.Now()
	pg, err := OpenPostgres(context.Background(), "postgres://seigo@"+l.Addr().String()+"/x?sslmode=disable&connect_timeout=1")
	if err == nil {
		_ = pg.Close()
		t.Fatal("opened")
	}
	if took := time.Since(begun); took > 4*time.Second {
		t.Errorf("it took %s: %v", took, err)
	}
}

// A server that starts while another one migrates waits for it, however short its
// statements are.
func TestMigrationWaitsForAnotherOne(t *testing.T) {
	dsn, ctx := TestPostgres(t), context.Background()
	other, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close(ctx) }()
	if _, err := other.Exec(ctx, `SELECT pg_advisory_lock($1)`, pgMigrationLock); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	time.AfterFunc(1500*time.Millisecond, func() {
		_, err := other.Exec(ctx, `SELECT pg_advisory_unlock($1)`, pgMigrationLock)
		released <- err
	})
	pg, err := OpenPostgres(ctx, dsn+"&lock_timeout=300&statement_timeout=600")
	if err != nil {
		t.Errorf("the start did not wait: %v", err)
	} else {
		// A step of a migration may take longer than a statement of a request.
		slow := migration{version: 1 << 20, stmts: []string{`SELECT pg_sleep(1)`}}
		if err := pgMigrateOne(ctx, pg.pool.Pool, slow); err != nil {
			t.Errorf("a long step was cut off: %v", err)
		}
		if _, err := pg.pool.Exec(ctx, `DELETE FROM schema_migrations WHERE version = $1`, slow.version); err != nil {
			t.Error(err)
		}
		_ = pg.Close()
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
}
