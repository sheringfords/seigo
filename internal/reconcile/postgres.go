package reconcile

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// PostgresDriver runs a parameterized read-only SQL query inside a
// `SET TRANSACTION READ ONLY` transaction via pgx/v5. It answers
// CONFIRMED_ABSENT only on a primary, and only after every transaction that was
// writing when it looked has ended.
type PostgresDriver struct {
	DSN     string
	Query   string
	Args    []string
	Timeout time.Duration
}

func (d *PostgresDriver) Name() string { return "postgres" }

func (d *PostgresDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	query := strings.TrimSpace(d.Query)
	if !isReadOnlySQL(query) {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     "Postgres probe query rejected: must be a single read-only SELECT/WITH statement",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	vars := templateVars(req)
	dsn, err := renderValue(strings.TrimSpace(d.DSN), vars)
	if err != nil || dsn == "" {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("invalid postgres DSN: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	boundArgs := make([]any, 0, len(d.Args))
	for _, a := range d.Args {
		rv, err := renderValue(a, vars)
		if err != nil {
			return ProbeResult{
				Verdict:    VerdictInconclusive,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("render postgres arg %q: %v", a, err),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		boundArgs = append(boundArgs, rv)
	}

	conn, err := pgx.Connect(probeCtx, dsn)
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("connect postgres: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer func() { _ = conn.Close(context.Background()) }()

	evidence := map[string]any{"query": query, "read_only": true}
	result := func(v Verdict, format string, args ...any) ProbeResult {
		return ProbeResult{Verdict: v, Driver: d.Name(), Reason: fmt.Sprintf(format, args...), Evidence: evidence, DurationMS: time.Since(start).Milliseconds()}
	}

	// READ COMMITTED whatever the server's default is: every statement below
	// must see what has been committed by then.
	tx, err := conn.BeginTx(probeCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadOnly})
	if err != nil {
		return result(VerdictInconclusive, "begin read-only transaction: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	lookup := func() (bool, error) {
		var raw any
		if err := tx.QueryRow(probeCtx, query, boundArgs...).Scan(&raw); err != nil {
			return false, fmt.Errorf("postgres probe query failed: %w", err)
		}
		exists, ok := interpretExistsValue(raw)
		if !ok {
			return false, fmt.Errorf("postgres probe returned non-boolean/non-numeric value (%T)", raw)
		}
		evidence["exists"] = exists
		return exists, nil
	}
	const committed = "Postgres read-only probe confirmed target effect exists"

	exists, err := lookup()
	if err != nil {
		return result(VerdictInconclusive, "%v", err)
	}
	if exists {
		return result(VerdictConfirmedCommitted, committed)
	}

	// A row that is not there proves nothing on a standby, which lags behind.
	var standby bool
	if err := tx.QueryRow(probeCtx, "SELECT pg_is_in_recovery()").Scan(&standby); err != nil {
		return result(VerdictInconclusive, "cannot tell whether the server is a standby: %v", err)
	}
	evidence["standby"] = standby
	if standby {
		return result(VerdictInconclusive, "the probe reached a standby, which may lag behind: an absent row proves nothing there")
	}

	// Nor does it while the transaction that writes it is still open or
	// prepared. Wait for every transaction that is writing now, then look again.
	// One that begins to write later is a matter of the delivery quiescence that
	// the caller waits for.
	open, err := writingTransactions(probeCtx, tx)
	if err != nil {
		return result(VerdictInconclusive, "cannot list open transactions: %v", err)
	}
	giveUp := start.Add(timeout * 3 / 4) // leaves time for the last look
	for now := open; len(now) > 0; {
		if time.Now().After(giveUp) {
			evidence["open_transactions"] = len(now)
			return result(VerdictInconclusive, "the row is absent, but %d transactions that were writing are still open; one of them may hold it", len(now))
		}
		time.Sleep(25 * time.Millisecond)
		later, err := writingTransactions(probeCtx, tx)
		if err != nil {
			return result(VerdictInconclusive, "cannot list open transactions: %v", err)
		}
		now = slices.DeleteFunc(now, func(xid string) bool { return !slices.Contains(later, xid) })
	}
	if exists, err = lookup(); err != nil {
		return result(VerdictInconclusive, "%v", err)
	}
	if exists {
		return result(VerdictConfirmedCommitted, committed)
	}
	return result(VerdictConfirmedAbsent, "Postgres read-only probe confirmed target effect is absent")
}

// writingTransactions lists the transactions of the whole server that have a
// transaction ID and have not ended, prepared ones included. Each holds a lock
// on its own ID, which every role may see, unlike the details in
// pg_stat_activity. A snapshot would not do: it does not list an open
// transaction that is newer than the last one that ended.
func writingTransactions(ctx context.Context, tx pgx.Tx) ([]string, error) {
	rows, err := tx.Query(ctx, "SELECT transactionid::text FROM pg_catalog.pg_locks WHERE locktype = 'transactionid' AND mode = 'ExclusiveLock' AND granted")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
