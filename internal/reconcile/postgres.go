package reconcile

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// PostgresDriver runs a parameterized read-only SQL query inside a
// `SET TRANSACTION READ ONLY` transaction via pgx/v5.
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

	tx, err := conn.BeginTx(probeCtx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("begin read-only transaction: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	var rawVal any
	err = tx.QueryRow(probeCtx, query, boundArgs...).Scan(&rawVal)
	durMS := time.Since(start).Milliseconds()
	evidence := map[string]any{
		"query":     query,
		"read_only": true,
	}
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("postgres probe query failed: %v", err),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	exists, ok := interpretExistsValue(rawVal)
	if !ok {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("postgres probe returned non-boolean/non-numeric value (%T)", rawVal),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	evidence["exists"] = exists
	if exists {
		return ProbeResult{
			Verdict:    VerdictConfirmedCommitted,
			Driver:     d.Name(),
			Reason:     "Postgres read-only probe confirmed target effect exists",
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	return ProbeResult{
		Verdict:    VerdictConfirmedAbsent,
		Driver:     d.Name(),
		Reason:     "Postgres read-only probe confirmed target effect is absent",
		Evidence:   evidence,
		DurationMS: durMS,
	}
}
