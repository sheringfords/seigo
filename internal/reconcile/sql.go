package reconcile

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// SQLDriver runs a read-only verification query (e.g. SELECT EXISTS(...)) against
// a target SQLite/SQL database to confirm whether an uncertain write committed.
type SQLDriver struct {
	DriverName string // defaults to "sqlite"
	DSN        string
	Query      string
	Args       []string // template strings bound as parameterized SQL arguments
	Timeout    time.Duration
}

func (d *SQLDriver) Name() string { return "sql" }

// Probe executes the configured read-only SQL query and interprets a positive
// integer/boolean result as CONFIRMED_COMMITTED, zero/false as CONFIRMED_ABSENT,
// and any error/timeout as INCONCLUSIVE.
func (d *SQLDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// PostgreSQL needs the checks of its own driver before "absent" means it.
	switch strings.TrimSpace(d.DriverName) {
	case "pgx", "pgx/v5", "postgres":
		return (&PostgresDriver{DSN: d.DSN, Query: d.Query, Args: d.Args, Timeout: d.Timeout}).Probe(ctx, req)
	}

	query := strings.TrimSpace(d.Query)
	if !isReadOnlySQL(query) {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     "SQL probe query rejected: must be a single read-only SELECT/WITH statement",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	vars := templateVars(req)
	dsn, err := renderValue(strings.TrimSpace(d.DSN), vars)
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("render SQL DSN: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	if dsn == "" {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     "SQL probe DSN is empty",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	driverName := strings.TrimSpace(d.DriverName)
	if driverName == "" {
		driverName = "sqlite"
	}

	// Resolve relative SQLite file paths against WorkDir when not a URI or :memory:.
	if driverName == "sqlite" && req.WorkDir != "" && !filepath.IsAbs(dsn) &&
		!strings.HasPrefix(dsn, "file:") && dsn != ":memory:" {
		dsn = filepath.Join(req.WorkDir, dsn)
	}

	boundArgs := make([]any, 0, len(d.Args))
	for _, a := range d.Args {
		rv, err := renderValue(a, vars)
		if err != nil {
			return ProbeResult{
				Verdict:    VerdictInconclusive,
				Driver:     d.Name(),
				Reason:     fmt.Sprintf("render SQL arg %q: %v", a, err),
				DurationMS: time.Since(start).Milliseconds(),
			}
		}
		boundArgs = append(boundArgs, rv)
	}

	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return ProbeResult{
			Verdict: VerdictInconclusive,
			Driver:  d.Name(),
			Reason:  fmt.Sprintf("open SQL target: %v", err),
			Evidence: map[string]any{
				"sql_driver": driverName,
			},
			DurationMS: time.Since(start).Milliseconds(),
		}
	}
	defer func() { _ = db.Close() }()

	if driverName == "sqlite" {
		_, _ = db.ExecContext(probeCtx, "PRAGMA query_only=ON;")
		_, _ = db.ExecContext(probeCtx, "PRAGMA busy_timeout=3000;")
	}

	var rawVal any
	err = db.QueryRowContext(probeCtx, query, boundArgs...).Scan(&rawVal)
	durMS := time.Since(start).Milliseconds()
	evidence := map[string]any{
		"sql_driver": driverName,
		"query":      query,
	}

	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("SQL probe query failed: %v", err),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	exists, ok := interpretExistsValue(rawVal)
	if !ok {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("SQL probe returned non-boolean/non-numeric value (%T)", rawVal),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	evidence["exists"] = exists

	if exists {
		return ProbeResult{
			Verdict:    VerdictConfirmedCommitted,
			Driver:     d.Name(),
			Reason:     "SQL probe confirmed target row/effect exists",
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}
	return ProbeResult{
		Verdict:    VerdictConfirmedAbsent,
		Driver:     d.Name(),
		Reason:     "SQL probe confirmed target row/effect is absent",
		Evidence:   evidence,
		DurationMS: durMS,
	}
}

func isReadOnlySQL(q string) bool {
	trimmed := strings.TrimSpace(q)
	trimmed = strings.TrimSuffix(trimmed, ";")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" {
		return false
	}
	// Reject multi-statement queries.
	if strings.Contains(trimmed, ";") {
		return false
	}
	upper := strings.ToUpper(trimmed)
	return strings.HasPrefix(upper, "SELECT ") || strings.HasPrefix(upper, "SELECT\t") ||
		strings.HasPrefix(upper, "SELECT\n") || strings.HasPrefix(upper, "WITH ")
}

func interpretExistsValue(v any) (bool, bool) {
	switch val := v.(type) {
	case int64:
		return val > 0, true
	case int:
		return val > 0, true
	case bool:
		return val, true
	case float64:
		return val > 0, true
	case []byte:
		s := strings.TrimSpace(string(val))
		if s == "1" || strings.EqualFold(s, "true") {
			return true, true
		}
		if s == "0" || strings.EqualFold(s, "false") {
			return false, true
		}
		return false, false
	case string:
		s := strings.TrimSpace(val)
		if s == "1" || strings.EqualFold(s, "true") {
			return true, true
		}
		if s == "0" || strings.EqualFold(s, "false") {
			return false, true
		}
		return false, false
	default:
		return false, false
	}
}
