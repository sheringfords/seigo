package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Migration v8 (Phase B):
//   - runs.semantic_snapshot: the semantic snapshot pinned at admission
//     (B1). Rows written before v8 keep '' and are treated as legacy.
//   - resource_frontiers: per (tenant, resource) the highest epoch that has
//     been claimed for dispatch against the resource (B2). The server passes
//     a resource_key that includes the checkpoint session, because epochs of
//     different sessions are not comparable.

// V8SQLiteMigrationsSQL returns the SQLite statements of migration v8.
func V8SQLiteMigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN semantic_snapshot TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS resource_frontiers (
			tenant_id TEXT NOT NULL,
			resource_key TEXT NOT NULL,
			epoch INTEGER NOT NULL,
			run_id TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, resource_key)
		)`,
	}
}

// V8PostgresMigrationsSQL returns the PostgreSQL statements of migration v8.
func V8PostgresMigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN IF NOT EXISTS semantic_snapshot TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS resource_frontiers (
			tenant_id TEXT NOT NULL,
			resource_key TEXT NOT NULL,
			epoch BIGINT NOT NULL,
			run_id TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (tenant_id, resource_key)
		)`,
	}
}

// ErrStaleResourceFrontier is returned when a write's epoch is older than
// the epoch already claimed for dispatch against the same resource.
var ErrStaleResourceFrontier = errors.New("store: stale resource frontier")

// ResourceFrontier is the dispatch frontier of one resource.
type ResourceFrontier struct {
	TenantID    string
	ResourceKey string
	Epoch       uint64
	RunID       string
	UpdatedAt   string
}

// maxFrontierEpoch keeps epochs inside the signed 64-bit range of both
// databases.
const maxFrontierEpoch = 1<<63 - 1

func checkFrontierArgs(tenant, resource string, epoch uint64) (string, error) {
	if strings.TrimSpace(resource) == "" || epoch == 0 || epoch > maxFrontierEpoch {
		return "", fmt.Errorf("resource frontier: resource key and an epoch in 1..2^63-1 are required")
	}
	if strings.TrimSpace(tenant) == "" {
		tenant = "default"
	}
	return tenant, nil
}

const frontierUpsertSQL = `
INSERT INTO resource_frontiers (tenant_id, resource_key, epoch, run_id, updated_at)
VALUES (%[1]s, %[2]s, %[3]s, %[4]s, %[5]s)
ON CONFLICT (tenant_id, resource_key) DO UPDATE
SET epoch = excluded.epoch, run_id = excluded.run_id, updated_at = excluded.updated_at
WHERE resource_frontiers.epoch <= excluded.epoch`

// ClaimResourceFrontier atomically advances the frontier of (tenant,
// resource) to epoch when epoch is not older than it. An older epoch fails
// with ErrStaleResourceFrontier and the current frontier.
func (s *Store) ClaimResourceFrontier(ctx context.Context, tenant, resource string, epoch uint64, runID, now string) (ResourceFrontier, error) {
	tenant, err := checkFrontierArgs(tenant, resource, epoch)
	if err != nil {
		return ResourceFrontier{}, err
	}
	var out ResourceFrontier
	err = s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, fmt.Sprintf(frontierUpsertSQL, "?", "?", "?", "?", "?"), tenant, resource, int64(epoch), runID, now)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		var ep int64
		if err := conn.QueryRowContext(ctx, `SELECT epoch, run_id, updated_at FROM resource_frontiers WHERE tenant_id = ? AND resource_key = ?`, tenant, resource).Scan(&ep, &out.RunID, &out.UpdatedAt); err != nil {
			return err
		}
		out.TenantID, out.ResourceKey, out.Epoch = tenant, resource, uint64(ep)
		if n == 0 {
			return ErrStaleResourceFrontier
		}
		return nil
	})
	return out, err
}

// GetResourceFrontier returns the frontier of (tenant, resource).
func (s *Store) GetResourceFrontier(ctx context.Context, tenant, resource string) (ResourceFrontier, bool, error) {
	if strings.TrimSpace(tenant) == "" {
		tenant = "default"
	}
	var out ResourceFrontier
	var ep int64
	err := s.rdb.QueryRowContext(ctx, `SELECT epoch, run_id, updated_at FROM resource_frontiers WHERE tenant_id = ? AND resource_key = ?`, tenant, resource).Scan(&ep, &out.RunID, &out.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ResourceFrontier{}, false, nil
	}
	if err != nil {
		return ResourceFrontier{}, false, err
	}
	out.TenantID, out.ResourceKey, out.Epoch = tenant, resource, uint64(ep)
	return out, true, nil
}

// ClaimResourceFrontier implements Backend on PostgreSQL.
func (p *PostgresStore) ClaimResourceFrontier(ctx context.Context, tenant, resource string, epoch uint64, runID, now string) (ResourceFrontier, error) {
	tenant, err := checkFrontierArgs(tenant, resource, epoch)
	if err != nil {
		return ResourceFrontier{}, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return ResourceFrontier{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tag, err := tx.Exec(ctx, fmt.Sprintf(frontierUpsertSQL, "$1", "$2", "$3", "$4", "$5"), tenant, resource, int64(epoch), runID, now)
	if err != nil {
		return ResourceFrontier{}, err
	}
	var out ResourceFrontier
	var ep int64
	if err := tx.QueryRow(ctx, `SELECT epoch, run_id, updated_at FROM resource_frontiers WHERE tenant_id = $1 AND resource_key = $2`, tenant, resource).Scan(&ep, &out.RunID, &out.UpdatedAt); err != nil {
		return ResourceFrontier{}, err
	}
	out.TenantID, out.ResourceKey, out.Epoch = tenant, resource, uint64(ep)
	if tag.RowsAffected() == 0 {
		return out, ErrStaleResourceFrontier
	}
	return out, tx.Commit(ctx)
}

// GetResourceFrontier implements Backend on PostgreSQL.
func (p *PostgresStore) GetResourceFrontier(ctx context.Context, tenant, resource string) (ResourceFrontier, bool, error) {
	if strings.TrimSpace(tenant) == "" {
		tenant = "default"
	}
	var out ResourceFrontier
	var ep int64
	err := p.pool.QueryRow(ctx, `SELECT epoch, run_id, updated_at FROM resource_frontiers WHERE tenant_id = $1 AND resource_key = $2`, tenant, resource).Scan(&ep, &out.RunID, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ResourceFrontier{}, false, nil
	}
	if err != nil {
		return ResourceFrontier{}, false, err
	}
	out.TenantID, out.ResourceKey, out.Epoch = tenant, resource, uint64(ep)
	return out, true, nil
}
