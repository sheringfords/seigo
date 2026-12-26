package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---------- Memory (memory_entries, memory_fences) ----------

func (p *PostgresStore) InsertMemoryEntry(ctx context.Context, row MemoryEntryRow, perPrincipalCap, perPartitionCap, maxPartitions int) (uint64, error) {
	expiresAt, err := fixedTimeOrEmpty(row.ExpiresAt)
	if err != nil {
		return 0, err
	}
	row.ExpiresAt = expiresAt
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Transaction-scoped advisory locks (PgBouncer transaction-pooling safe:
	// released on COMMIT or ROLLBACK) serialize writes of this principal.
	// Writes of other principals run in parallel; a revocation or rollback
	// fence in this tenant, or a global prune or import, waits for this
	// write. See memoryLock.
	if err := lockMemoryPrincipal(memoryTenant(row.MetaJSON), row.Principal).acquire(ctx, tx); err != nil {
		return 0, err
	}
	if err := propagateMemory(pgMemorySQL(ctx, tx), principalMemory(row.Principal)); err != nil {
		return 0, err
	}
	if err := indexMemory(pgMemorySQL(ctx, tx), row); err != nil {
		return 0, err
	}

	if !row.Grounded {
		var fenced int
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM memory_fences
			WHERE tenant_id IN ($6, '*') AND (
			      (fence_kind = 'epoch' AND (principal = '' OR principal = $1) AND session_id = $2 AND branch_id = $3 AND from_epoch <= $4)
			   OR (fence_kind = 'tx' AND (principal = '' OR principal = $1) AND tx_id <> '' AND tx_id = $5))`,
			row.Principal, row.SessionID, row.BranchID, row.Epoch, row.TxID, memoryTenant(row.MetaJSON),
		).Scan(&fenced); err != nil {
			return 0, err
		}
		if fenced > 0 {
			return 0, ErrMemoryRolledBack
		}
	}

	var dup int
	if row.Grounded && row.EventHash != "" {
		if err := tx.QueryRow(ctx, `
			SELECT COUNT(*) FROM memory_entries
			WHERE id = $1 OR (principal = $2 AND event_hash = $3)`,
			row.ID, row.Principal, row.EventHash,
		).Scan(&dup); err != nil {
			return 0, err
		}
	} else {
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM memory_entries WHERE id = $1`, row.ID).Scan(&dup); err != nil {
			return 0, err
		}
	}
	if dup > 0 {
		return 0, ErrMemoryEntryExists
	}

	rows, err := tx.Query(ctx, `
		SELECT id, partition_key, sequence, evictable
		FROM memory_entries
		WHERE principal = $1
		ORDER BY sequence ASC`, row.Principal)
	if err != nil {
		return 0, err
	}
	type existingMeta struct {
		id        string
		partition string
		seq       uint64
		evictable bool
	}
	var existing []existingMeta
	parts := map[string]bool{}
	partCount := 0
	for rows.Next() {
		var em existingMeta
		var ev int
		if err := rows.Scan(&em.id, &em.partition, &em.seq, &ev); err != nil {
			rows.Close()
			return 0, err
		}
		em.evictable = ev != 0
		existing = append(existing, em)
		parts[em.partition] = true
		if em.partition == row.Partition {
			partCount++
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if !parts[row.Partition] && maxPartitions > 0 && len(parts) >= maxPartitions {
		return 0, ErrMemoryCapacity
	}
	count := len(existing)
	for (perPrincipalCap > 0 && count >= perPrincipalCap) || (perPartitionCap > 0 && partCount >= perPartitionCap) {
		victimIdx := -1
		for i, em := range existing {
			if !em.evictable {
				continue
			}
			if perPartitionCap > 0 && partCount >= perPartitionCap && em.partition != row.Partition {
				continue
			}
			victimIdx = i
			break
		}
		if victimIdx == -1 {
			return 0, ErrMemoryCapacity
		}
		victim := existing[victimIdx]
		if _, err := tx.Exec(ctx, `DELETE FROM memory_entries WHERE id = $1`, victim.id); err != nil {
			return 0, err
		}
		if victim.partition == row.Partition {
			partCount--
		}
		count--
		existing = append(existing[:victimIdx], existing[victimIdx+1:]...)
	}

	var maxSeq int64
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM memory_entries WHERE principal = $1`, row.Principal).Scan(&maxSeq); err != nil {
		return 0, err
	}
	seq := uint64(maxSeq) + 1
	createdAt := row.CreatedAt
	if createdAt == "" {
		createdAt = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO memory_entries (
			id, principal, session_id, branch_id, epoch, tx_id,
			entry_kind, provenance, content, taint_labels_json,
			run_id, event_hash, sequence, quarantined, expires_at,
			created_at, grounded, partition_key, evictable, meta_json, tenant_id
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
		row.ID, row.Principal, row.SessionID, row.BranchID, row.Epoch, row.TxID,
		row.EntryKind, row.Provenance, row.Content, row.TaintLabelsJSON,
		row.RunID, row.EventHash, seq, boolInt(row.Quarantined), row.ExpiresAt,
		createdAt, boolInt(row.Grounded), row.Partition, boolInt(row.Evictable), row.MetaJSON, memoryTenant(row.MetaJSON),
	); err != nil {
		return 0, err
	}
	if err := propagateMemory(pgMemorySQL(ctx, tx), principalMemory(row.Principal)); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return seq, nil
}

func (p *PostgresStore) QueryMemoryEntries(ctx context.Context, principal string, includeQuarantined bool) ([]MemoryEntryRow, error) {
	query := `
		SELECT id, principal, session_id, branch_id, epoch, tx_id,
		       entry_kind, provenance, content, taint_labels_json,
		       run_id, event_hash, sequence, quarantined, expires_at,
		       created_at, grounded, partition_key, evictable, meta_json
		FROM memory_entries
		WHERE principal = $1`
	if !includeQuarantined {
		query += ` AND quarantined = 0 AND id NOT IN (` + invalidMemoryCTE(` AND c.principal = $1`) + `SELECT id FROM invalid)`
	}
	query += ` ORDER BY sequence DESC`
	rows, err := p.pool.Query(ctx, query, principal)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MemoryEntryRow
	for rows.Next() {
		var r MemoryEntryRow
		var q, g, ev int
		if err := rows.Scan(
			&r.ID, &r.Principal, &r.SessionID, &r.BranchID, &r.Epoch, &r.TxID,
			&r.EntryKind, &r.Provenance, &r.Content, &r.TaintLabelsJSON,
			&r.RunID, &r.EventHash, &r.Sequence, &q, &r.ExpiresAt,
			&r.CreatedAt, &g, &r.Partition, &ev, &r.MetaJSON,
		); err != nil {
			return nil, err
		}
		r.Quarantined = q != 0
		r.Grounded = g != 0
		r.Evictable = ev != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) AddMemoryEpochFence(ctx context.Context, tenant, principal, sessionID, branchID string, fromEpoch uint64, nowUTC string) error {
	tenant = normalizeMemoryTenant(tenant)
	fenceID := memoryFenceID("epoch", tenant, principal, sessionID, branchID)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockMemoryTenant(tenant).acquire(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO memory_fences (id, fence_kind, principal, session_id, branch_id, from_epoch, tx_id, created_at, tenant_id)
		VALUES ($1, 'epoch', $2, $3, $4, $5, '', $6, $7)
		ON CONFLICT(id) DO UPDATE SET from_epoch = LEAST(memory_fences.from_epoch, EXCLUDED.from_epoch)`,
		fenceID, principal, sessionID, branchID, fromEpoch, nowUTC, tenant,
	); err != nil {
		return err
	}
	if principal != "" {
		_, err = tx.Exec(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE grounded = 0 AND tenant_id = $1 AND principal = $2 AND session_id = $3 AND branch_id = $4 AND epoch >= $5`,
			tenant, principal, sessionID, branchID, fromEpoch)
	} else {
		_, err = tx.Exec(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE grounded = 0 AND tenant_id = $1 AND session_id = $2 AND branch_id = $3 AND epoch >= $4`,
			tenant, sessionID, branchID, fromEpoch)
	}
	if err != nil {
		return err
	}
	if err := propagateMemory(pgMemorySQL(ctx, tx), tenantMemory(tenant)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) AddMemoryTxFence(ctx context.Context, tenant, principal, txID string, nowUTC string) error {
	tenant = normalizeMemoryTenant(tenant)
	fenceID := memoryFenceID("tx", tenant, principal, txID)
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockMemoryTenant(tenant).acquire(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO memory_fences (id, fence_kind, principal, session_id, branch_id, from_epoch, tx_id, created_at, tenant_id)
		VALUES ($1, 'tx', $2, '', '', 0, $3, $4, $5)
		ON CONFLICT(id) DO NOTHING`,
		fenceID, principal, txID, nowUTC, tenant,
	); err != nil {
		return err
	}
	if principal != "" {
		_, err = tx.Exec(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE grounded = 0 AND tenant_id = $1 AND principal = $2 AND tx_id = $3`, tenant, principal, txID)
	} else {
		_, err = tx.Exec(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE grounded = 0 AND tenant_id = $1 AND tx_id = $2`, tenant, txID)
	}
	if err != nil {
		return err
	}
	if err := propagateMemory(pgMemorySQL(ctx, tx), tenantMemory(tenant)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) QuarantineMemoryEntries(ctx context.Context, principal string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	lock, scope := lockAllMemory(), allMemory
	if principal != "" {
		lock, scope = memoryLock{principal: &principal}, principalMemory(principal)
	}
	if err := lock.acquire(ctx, tx); err != nil {
		return err
	}
	for _, id := range ids {
		if principal != "" {
			if _, err := tx.Exec(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE principal = $1 AND id = $2`, principal, id); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE id = $1`, id); err != nil {
				return err
			}
		}
	}
	if err := propagateMemory(pgMemorySQL(ctx, tx), scope); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) PruneExpiredMemory(ctx context.Context, nowUTC string) (int64, error) {
	if err := fixedTimes(&nowUTC); err != nil {
		return 0, err
	}
	var deleted int64
	err := p.memoryTransaction(ctx, lockAllMemory(), func(db memorySQL) error {
		rows, err := db.strings(`DELETE FROM memory_entries WHERE expires_at <> '' AND expires_at <= ? RETURNING id`, nowUTC)
		if err != nil {
			return err
		}
		deleted = int64(len(rows))
		return propagateMemory(db, allMemory)
	})
	return deleted, err
}

func (p *PostgresStore) ImportLegacyMemory(ctx context.Context, entries []MemoryEntryRow, fences []MemoryFenceRow) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lockAllMemory().acquire(ctx, tx); err != nil {
		return err
	}
	for _, f := range fences {
		if _, err := tx.Exec(ctx, `
			INSERT INTO memory_fences (id, fence_kind, principal, session_id, branch_id, from_epoch, tx_id, created_at, tenant_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
			ON CONFLICT(id) DO NOTHING`,
			f.ID, f.FenceKind, f.Principal, f.SessionID, f.BranchID, f.FromEpoch, f.TxID, f.CreatedAt, f.TenantID,
		); err != nil {
			return err
		}
	}
	for _, r := range entries {
		if v, err := fixedTimeOrEmpty(r.ExpiresAt); err == nil {
			r.ExpiresAt = v // an unreadable one is kept as it was
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO memory_entries (
				id, principal, session_id, branch_id, epoch, tx_id,
				entry_kind, provenance, content, taint_labels_json,
				run_id, event_hash, sequence, quarantined, expires_at,
				created_at, grounded, partition_key, evictable, meta_json, tenant_id
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
			ON CONFLICT(id) DO NOTHING`,
			r.ID, r.Principal, r.SessionID, r.BranchID, r.Epoch, r.TxID,
			r.EntryKind, r.Provenance, r.Content, r.TaintLabelsJSON,
			r.RunID, r.EventHash, r.Sequence, boolInt(r.Quarantined), r.ExpiresAt,
			r.CreatedAt, boolInt(r.Grounded), r.Partition, boolInt(r.Evictable), r.MetaJSON, memoryTenant(r.MetaJSON),
		); err != nil {
			return err
		}
	}
	if err := indexImportedMemory(pgMemorySQL(ctx, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ---------- Airlock (airlock_provenance, airlock_quarantines) ----------

func (p *PostgresStore) UpsertProvenanceNode(ctx context.Context, row ProvenanceRow) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO airlock_provenance (id, agent_id, run_id, tx_id, parent_agent_id, parent_run_id, target, recorded_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT(id) DO UPDATE SET
			agent_id = EXCLUDED.agent_id,
			run_id = EXCLUDED.run_id,
			tx_id = EXCLUDED.tx_id,
			parent_agent_id = EXCLUDED.parent_agent_id,
			parent_run_id = EXCLUDED.parent_run_id,
			target = EXCLUDED.target,
			recorded_at = EXCLUDED.recorded_at`,
		row.ID, row.AgentID, row.RunID, row.TxID, row.ParentAgentID, row.ParentRunID, row.Target, row.RecordedAt,
	)
	return err
}

func (p *PostgresStore) ListProvenanceNodes(ctx context.Context) ([]ProvenanceRow, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, agent_id, run_id, tx_id, parent_agent_id, parent_run_id, target, recorded_at FROM airlock_provenance`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProvenanceRow
	for rows.Next() {
		var r ProvenanceRow
		if err := rows.Scan(&r.ID, &r.AgentID, &r.RunID, &r.TxID, &r.ParentAgentID, &r.ParentRunID, &r.Target, &r.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpsertQuarantines(ctx context.Context, rows []QuarantineRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, r := range rows {
		if _, err := tx.Exec(ctx, `
			INSERT INTO airlock_quarantines (target_id, kind, reason, actor, quarantined_at, active)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT(target_id) DO UPDATE SET
				kind = EXCLUDED.kind,
				reason = EXCLUDED.reason,
				actor = EXCLUDED.actor,
				quarantined_at = EXCLUDED.quarantined_at,
				active = EXCLUDED.active`,
			r.TargetID, r.Kind, r.Reason, r.Actor, r.QuarantinedAt, boolInt(r.Active),
		); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func (p *PostgresStore) ListActiveQuarantines(ctx context.Context) ([]QuarantineRow, error) {
	rows, err := p.pool.Query(ctx, `SELECT target_id, kind, reason, actor, quarantined_at, active FROM airlock_quarantines WHERE active = 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QuarantineRow
	for rows.Next() {
		var r QuarantineRow
		var active int
		if err := rows.Scan(&r.TargetID, &r.Kind, &r.Reason, &r.Actor, &r.QuarantinedAt, &active); err != nil {
			return nil, err
		}
		r.Active = active != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) IsAnyQuarantined(ctx context.Context, targetIDs []string) (string, string, bool, error) {
	clean := make([]string, 0, len(targetIDs))
	for _, id := range targetIDs {
		if id = strings.TrimSpace(id); id != "" {
			clean = append(clean, id)
		}
	}
	if len(clean) == 0 {
		return "", "", false, nil
	}
	var hitID, hitReason string
	err := p.pool.QueryRow(ctx, `SELECT target_id, reason FROM airlock_quarantines WHERE active = 1 AND target_id = ANY($1) LIMIT 1`, clean).Scan(&hitID, &hitReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return hitID, hitReason, true, nil
}

func (p *PostgresStore) ClearQuarantine(ctx context.Context, targetID string) error {
	_, err := p.pool.Exec(ctx, `UPDATE airlock_quarantines SET active = 0 WHERE target_id = $1`, targetID)
	return err
}

// ---------- Capability Leases & DPoP Replay ----------

func (p *PostgresStore) InsertLease(ctx context.Context, row LeaseRow) error {
	if err := fixedTimes(&row.ExpiresAt); err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `
		INSERT INTO capability_leases (lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT(lease_id) DO NOTHING`,
		row.LeaseID, row.ParentID, row.LeaseJSON, row.UsedCalls, row.MaxCalls, boolInt(row.Revoked), row.ExpiresAt, row.UpdatedAt,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseDuplicate
	}
	return nil
}

func (p *PostgresStore) GetLease(ctx context.Context, leaseID string) (*LeaseRow, bool, error) {
	var r LeaseRow
	var rev int
	err := p.pool.QueryRow(ctx, `
		SELECT lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at
		FROM capability_leases WHERE lease_id = $1`, leaseID).Scan(
		&r.LeaseID, &r.ParentID, &r.LeaseJSON, &r.UsedCalls, &r.MaxCalls, &rev, &r.ExpiresAt, &r.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	r.Revoked = rev != 0
	return &r, true, nil
}

func (p *PostgresStore) ListLeases(ctx context.Context) ([]LeaseRow, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at
		FROM capability_leases`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LeaseRow
	for rows.Next() {
		var r LeaseRow
		var rev int
		if err := rows.Scan(&r.LeaseID, &r.ParentID, &r.LeaseJSON, &r.UsedCalls, &r.MaxCalls, &rev, &r.ExpiresAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Revoked = rev != 0
		out = append(out, r)
	}
	return out, rows.Err()
}

func (p *PostgresStore) ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error {
	nowTime, err := time.Parse(time.RFC3339Nano, nowUTC)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(ancestorIDs)+1)
	seen := map[string]bool{}
	for _, id := range append(append([]string(nil), ancestorIDs...), leaseID) {
		if id != "" && !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, id := range ids {
		var used, maxCalls, rev int
		var expStr string
		err := tx.QueryRow(ctx, `SELECT used_calls, max_calls, revoked, expires_at FROM capability_leases WHERE lease_id = $1 FOR UPDATE`, id).Scan(&used, &maxCalls, &rev, &expStr)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrLeaseNotFound
		}
		if err != nil {
			return err
		}
		if rev != 0 {
			return ErrLeaseRevoked
		}
		exp, parseErr := time.Parse(time.RFC3339Nano, expStr)
		if parseErr != nil || nowTime.After(exp) {
			return ErrLeaseExpired
		}
		if used >= maxCalls {
			return ErrLeaseExhausted
		}
	}
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `UPDATE capability_leases SET used_calls = used_calls + 1, updated_at = $1 WHERE lease_id = $2`, nowUTC, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// RefundLeaseCall takes one row lock at a time, so it cannot deadlock with a
// charge. If it stops halfway, some leases stay charged, which is the safe side.
func (p *PostgresStore) RefundLeaseCall(ctx context.Context, leaseIDs []string, nowUTC string) error {
	for _, id := range leaseIDs {
		if _, err := p.pool.Exec(ctx, `UPDATE capability_leases SET used_calls = used_calls - 1, updated_at = $1 WHERE lease_id = $2 AND used_calls > 0`, nowUTC, id); err != nil {
			return err
		}
	}
	return nil
}

func (p *PostgresStore) RevokeLease(ctx context.Context, leaseID string, nowUTC string) (uint64, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO capability_leases (lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at)
		VALUES ($1, '', '{}', 0, 0, 1, '', $2)
		ON CONFLICT(lease_id) DO UPDATE SET revoked = 1, updated_at = EXCLUDED.updated_at`, leaseID, nowUTC); err != nil {
		return 0, err
	}
	var seq uint64
	if err := tx.QueryRow(ctx, `
		INSERT INTO capability_revocation_meta (id, revocation_seq, updated_at) VALUES (1, 1, $1)
		ON CONFLICT(id) DO UPDATE SET revocation_seq = capability_revocation_meta.revocation_seq + 1, updated_at = EXCLUDED.updated_at
		RETURNING revocation_seq`, nowUTC).Scan(&seq); err != nil {
		return 0, err
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return seq, nil
}

func (p *PostgresStore) GetRevocationSeq(ctx context.Context) (uint64, error) {
	var seq uint64
	err := p.pool.QueryRow(ctx, `SELECT revocation_seq FROM capability_revocation_meta WHERE id = 1`).Scan(&seq)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return seq, err
}

func (p *PostgresStore) PruneExpiredLeases(ctx context.Context, nowUTC string) (int64, error) {
	if err := fixedTimes(&nowUTC); err != nil {
		return 0, err
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM capability_leases WHERE expires_at <= $1 AND revoked = 0`, nowUTC)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) ClaimDPoPJTI(ctx context.Context, jtiHash, expiresAtUTC, nowUTC string) (bool, error) {
	if err := fixedTimes(&expiresAtUTC, &nowUTC); err != nil {
		return false, err
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `DELETE FROM dpop_jti_replay WHERE jti_hash = $1 AND expires_at <= $2`, jtiHash, nowUTC); err != nil {
		return false, err
	}
	tag, err := tx.Exec(ctx, `
		INSERT INTO dpop_jti_replay (jti_hash, expires_at, created_at)
		VALUES ($1, $2, $3)
		ON CONFLICT(jti_hash) DO NOTHING`, jtiHash, expiresAtUTC, nowUTC)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (p *PostgresStore) PruneDPoPJTI(ctx context.Context, nowUTC string) (int64, error) {
	if err := fixedTimes(&nowUTC); err != nil {
		return 0, err
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM dpop_jti_replay WHERE expires_at <= $1`, nowUTC)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) CountDPoPJTI(ctx context.Context) (int64, error) {
	var count int64
	err := p.pool.QueryRow(ctx, `SELECT COUNT(*) FROM dpop_jti_replay`).Scan(&count)
	return count, err
}

// ---------- PgBouncer-Safe Fenced Leader Leases (leader_leases) ----------

func (p *PostgresStore) AcquireLeaderLease(ctx context.Context, name, owner string, ttl time.Duration, _ time.Time) (Leadership, bool, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return Leadership{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var dbNow time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		return Leadership{}, false, err
	}
	dbNow = dbNow.UTC()
	nowStr := dbNow.Format(time.RFC3339Nano)
	expUTC := dbNow.Add(ttl)
	expStr := expUTC.Format(time.RFC3339Nano)

	tag, err := tx.Exec(ctx, `
		INSERT INTO leader_leases (name, owner, epoch, expires_at, authority_incarnation, updated_at)
		VALUES ($1, $2, 1, $3, 1, $4)
		ON CONFLICT(name) DO NOTHING`, name, owner, expStr, nowStr)
	if err != nil {
		return Leadership{}, false, err
	}
	if tag.RowsAffected() == 1 {
		if err := tx.Commit(ctx); err != nil {
			return Leadership{}, false, err
		}
		return Leadership{Owner: owner, Epoch: 1, ExpiresAt: expUTC, AuthorityIncarnation: 1}, true, nil
	}

	var curOwner, curExpStr string
	var curEpoch, curInc uint64
	if err := tx.QueryRow(ctx, `SELECT owner, epoch, expires_at, authority_incarnation FROM leader_leases WHERE name = $1 FOR UPDATE`, name).Scan(&curOwner, &curEpoch, &curExpStr, &curInc); err != nil {
		return Leadership{}, false, err
	}
	if curOwner != "" && curExpStr != "" {
		if curExp, parseErr := time.Parse(time.RFC3339Nano, curExpStr); parseErr == nil && curExp.After(dbNow) {
			return Leadership{}, false, nil
		}
	}
	if curEpoch == ^uint64(0) {
		return Leadership{}, false, errors.New("leadership epoch exhausted")
	}
	nextEpoch := curEpoch + 1
	if _, err := tx.Exec(ctx, `
		UPDATE leader_leases SET owner = $1, epoch = $2, expires_at = $3, updated_at = $4
		WHERE name = $5 AND epoch = $6`, owner, nextEpoch, expStr, nowStr, name, curEpoch); err != nil {
		return Leadership{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Leadership{}, false, err
	}
	return Leadership{Owner: owner, Epoch: nextEpoch, ExpiresAt: expUTC, AuthorityIncarnation: curInc}, true, nil
}

func (p *PostgresStore) RenewLeaderLease(ctx context.Context, name, owner string, epoch uint64, ttl time.Duration, _ time.Time) (Leadership, bool, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return Leadership{}, false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var dbNow time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		return Leadership{}, false, err
	}
	dbNow = dbNow.UTC()
	nowStr := dbNow.Format(time.RFC3339Nano)
	expUTC := dbNow.Add(ttl)
	expStr := expUTC.Format(time.RFC3339Nano)

	var curOwner, curExpStr string
	var curEpoch, curInc uint64
	err = tx.QueryRow(ctx, `SELECT owner, epoch, expires_at, authority_incarnation FROM leader_leases WHERE name = $1 FOR UPDATE`, name).Scan(&curOwner, &curEpoch, &curExpStr, &curInc)
	if errors.Is(err, pgx.ErrNoRows) {
		return Leadership{}, false, nil
	}
	if err != nil {
		return Leadership{}, false, err
	}
	curExp, parseErr := time.Parse(time.RFC3339Nano, curExpStr)
	if curOwner != owner || curEpoch != epoch || parseErr != nil || !curExp.After(dbNow) {
		return Leadership{}, false, nil
	}
	if _, err := tx.Exec(ctx, `
		UPDATE leader_leases SET expires_at = $1, updated_at = $2
		WHERE name = $3 AND owner = $4 AND epoch = $5`, expStr, nowStr, name, owner, epoch); err != nil {
		return Leadership{}, false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Leadership{}, false, err
	}
	return Leadership{Owner: owner, Epoch: epoch, ExpiresAt: expUTC, AuthorityIncarnation: curInc}, true, nil
}

func (p *PostgresStore) ReleaseLeaderLease(ctx context.Context, name, owner string, epoch uint64, _ time.Time) error {
	var dbNow time.Time
	if err := p.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&dbNow); err != nil {
		return err
	}
	nowStr := dbNow.UTC().Format(time.RFC3339Nano)
	tag, err := p.pool.Exec(ctx, `
		UPDATE leader_leases SET owner = '', expires_at = $1, updated_at = $1
		WHERE name = $2 AND owner = $3 AND epoch = $4`, nowStr, name, owner, epoch)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrLeadershipLost
	}
	return nil
}

func (p *PostgresStore) GetLeaderLease(ctx context.Context, name string) (Leadership, bool, error) {
	var out Leadership
	var expStr string
	err := p.pool.QueryRow(ctx, `SELECT owner, epoch, expires_at, authority_incarnation FROM leader_leases WHERE name = $1`, name).Scan(
		&out.Owner, &out.Epoch, &expStr, &out.AuthorityIncarnation,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return Leadership{}, false, nil
	}
	if err != nil {
		return Leadership{}, false, err
	}
	if expStr != "" {
		if t, parseErr := time.Parse(time.RFC3339Nano, expStr); parseErr == nil {
			out.ExpiresAt = t
		}
	}
	return out, true, nil
}

func (p *PostgresStore) BumpLeaderAuthorityIncarnation(ctx context.Context, name string, now time.Time) (uint64, error) {
	nowStr, floor := now.UTC().Format(time.RFC3339Nano), incarnationFloor(now)
	var inc uint64
	err := p.pool.QueryRow(ctx, `
		INSERT INTO leader_leases (name, owner, epoch, expires_at, authority_incarnation, updated_at)
		VALUES ($1, '', 0, '', $2, $3)
		ON CONFLICT(name) DO UPDATE SET authority_incarnation = GREATEST(leader_leases.authority_incarnation + 1, EXCLUDED.authority_incarnation), updated_at = EXCLUDED.updated_at
		RETURNING authority_incarnation`, name, floor, nowStr).Scan(&inc)
	return inc, err
}

// ---------- Async Webhook Outbox (webhook_outbox) ----------

func (p *PostgresStore) EnqueueWebhookOutbox(ctx context.Context, row OutboxRow) error {
	if err := fixedTimes(&row.NextAttemptAt, &row.ExpiresAt); err != nil {
		return err
	}
	_, err := p.pool.Exec(ctx, `
		INSERT INTO webhook_outbox (
			id, event_id, kind, url, format, chat_id, event_json,
			status, attempts, max_attempts, next_attempt_at, expires_at,
			last_error, created_at, updated_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
		ON CONFLICT(id) DO NOTHING`,
		row.ID, row.EventID, row.Kind, row.URL, row.Format, row.ChatID, row.EventJSON,
		row.Status, row.Attempts, row.MaxAttempts, row.NextAttemptAt, row.ExpiresAt,
		row.LastError, row.CreatedAt, row.UpdatedAt,
	)
	return err
}

func (p *PostgresStore) PruneWebhookOutbox(ctx context.Context, nowUTC string) (int64, error) {
	if err := fixedTimes(&nowUTC); err != nil {
		return 0, err
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM webhook_outbox WHERE expires_at <= $1`, nowUTC)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
