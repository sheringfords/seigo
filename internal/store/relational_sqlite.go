package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------- Memory (memory_entries, memory_fences) ----------

func (s *Store) InsertMemoryEntry(ctx context.Context, row MemoryEntryRow, perPrincipalCap, perPartitionCap, maxPartitions int) (uint64, error) {
	var seq uint64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		// 1. Check rollback fences for non-grounded entries.
		if !row.Grounded {
			var fenced int
			if err := conn.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM memory_fences
				WHERE tenant_id IN (?, '*') AND (
				      (fence_kind = 'epoch' AND (principal = '' OR principal = ?) AND session_id = ? AND branch_id = ? AND from_epoch <= ?)
				   OR (fence_kind = 'tx' AND (principal = '' OR principal = ?) AND tx_id <> '' AND tx_id = ?))`,
				memoryTenant(row.MetaJSON), row.Principal, row.SessionID, row.BranchID, row.Epoch, row.Principal, row.TxID,
			).Scan(&fenced); err != nil {
				return err
			}
			if fenced > 0 {
				return ErrMemoryRolledBack
			}
		}

		// 2. Check duplicate ID or receipt event_hash for this principal.
		var dup int
		if row.Grounded && row.EventHash != "" {
			if err := conn.QueryRowContext(ctx, `
				SELECT COUNT(*) FROM memory_entries
				WHERE id = ? OR (principal = ? AND event_hash = ?)`,
				row.ID, row.Principal, row.EventHash,
			).Scan(&dup); err != nil {
				return err
			}
		} else {
			if err := conn.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_entries WHERE id = ?`, row.ID).Scan(&dup); err != nil {
				return err
			}
		}
		if dup > 0 {
			return ErrMemoryEntryExists
		}

		// 3. Enforce per-principal occupancy, partition cap, and oldest-evictable eviction.
		rows, err := conn.QueryContext(ctx, `
			SELECT id, partition_key, sequence, evictable
			FROM memory_entries
			WHERE principal = ?
			ORDER BY sequence ASC`, row.Principal)
		if err != nil {
			return err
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
				_ = rows.Close()
				return err
			}
			em.evictable = ev != 0
			existing = append(existing, em)
			parts[em.partition] = true
			if em.partition == row.Partition {
				partCount++
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if !parts[row.Partition] && maxPartitions > 0 && len(parts) >= maxPartitions {
			return ErrMemoryCapacity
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
				break // ordered by sequence ASC
			}
			if victimIdx == -1 {
				return ErrMemoryCapacity
			}
			victim := existing[victimIdx]
			if _, err := conn.ExecContext(ctx, `DELETE FROM memory_entries WHERE id = ?`, victim.id); err != nil {
				return err
			}
			if victim.partition == row.Partition {
				partCount--
			}
			count--
			existing = append(existing[:victimIdx], existing[victimIdx+1:]...)
		}

		// 4. Assign monotonic sequence and insert.
		var maxSeq int64
		if err := conn.QueryRowContext(ctx, `SELECT COALESCE(MAX(sequence), 0) FROM memory_entries`).Scan(&maxSeq); err != nil {
			return err
		}
		seq = uint64(maxSeq) + 1
		createdAt := row.CreatedAt
		if createdAt == "" {
			createdAt = time.Now().UTC().Format(time.RFC3339Nano)
		}
		_, err = conn.ExecContext(ctx, `
			INSERT INTO memory_entries (
				id, principal, session_id, branch_id, epoch, tx_id,
				entry_kind, provenance, content, taint_labels_json,
				run_id, event_hash, sequence, quarantined, expires_at,
				created_at, grounded, partition_key, evictable, meta_json, tenant_id
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			row.ID, row.Principal, row.SessionID, row.BranchID, row.Epoch, row.TxID,
			row.EntryKind, row.Provenance, row.Content, row.TaintLabelsJSON,
			row.RunID, row.EventHash, seq, boolInt(row.Quarantined), row.ExpiresAt,
			createdAt, boolInt(row.Grounded), row.Partition, boolInt(row.Evictable), row.MetaJSON, memoryTenant(row.MetaJSON),
		)
		return err
	})
	return seq, err
}

func (s *Store) QueryMemoryEntries(ctx context.Context, principal string, includeQuarantined bool) ([]MemoryEntryRow, error) {
	var out []MemoryEntryRow
	err := retryBusy(ctx, func() error {
		query := `
			SELECT id, principal, session_id, branch_id, epoch, tx_id,
			       entry_kind, provenance, content, taint_labels_json,
			       run_id, event_hash, sequence, quarantined, expires_at,
			       created_at, grounded, partition_key, evictable, meta_json
			FROM memory_entries
			WHERE principal = ?`
		if !includeQuarantined {
			query += ` AND quarantined = 0`
		}
		query += ` ORDER BY sequence DESC`
		rows, err := s.rdb.QueryContext(ctx, query, principal)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var r MemoryEntryRow
			var q, g, ev int
			if err := rows.Scan(
				&r.ID, &r.Principal, &r.SessionID, &r.BranchID, &r.Epoch, &r.TxID,
				&r.EntryKind, &r.Provenance, &r.Content, &r.TaintLabelsJSON,
				&r.RunID, &r.EventHash, &r.Sequence, &q, &r.ExpiresAt,
				&r.CreatedAt, &g, &r.Partition, &ev, &r.MetaJSON,
			); err != nil {
				return err
			}
			r.Quarantined = q != 0
			r.Grounded = g != 0
			r.Evictable = ev != 0
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) AddMemoryEpochFence(ctx context.Context, tenant, principal, sessionID, branchID string, fromEpoch uint64, nowUTC string) error {
	tenant = normalizeMemoryTenant(tenant)
	fenceID := memoryFenceID("epoch", tenant, principal, sessionID, branchID)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var existing uint64
		err := conn.QueryRowContext(ctx, `SELECT from_epoch FROM memory_fences WHERE id = ?`, fenceID).Scan(&existing)
		switch {
		case err == nil:
			if fromEpoch < existing {
				if _, err := conn.ExecContext(ctx, `UPDATE memory_fences SET from_epoch = ? WHERE id = ?`, fromEpoch, fenceID); err != nil {
					return err
				}
			}
		case errors.Is(err, sql.ErrNoRows):
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO memory_fences (id, fence_kind, principal, session_id, branch_id, from_epoch, tx_id, created_at, tenant_id)
				VALUES (?, 'epoch', ?, ?, ?, ?, '', ?, ?)`,
				fenceID, principal, sessionID, branchID, fromEpoch, nowUTC, tenant,
			); err != nil {
				return err
			}
		default:
			return err
		}
		if principal != "" {
			_, err = conn.ExecContext(ctx, `
				UPDATE memory_entries SET quarantined = 1
				WHERE grounded = 0 AND tenant_id = ? AND principal = ? AND session_id = ? AND branch_id = ? AND epoch >= ?`,
				tenant, principal, sessionID, branchID, fromEpoch)
		} else {
			_, err = conn.ExecContext(ctx, `
				UPDATE memory_entries SET quarantined = 1
				WHERE grounded = 0 AND tenant_id = ? AND session_id = ? AND branch_id = ? AND epoch >= ?`,
				tenant, sessionID, branchID, fromEpoch)
		}
		return err
	})
}

func (s *Store) AddMemoryTxFence(ctx context.Context, tenant, principal, txID string, nowUTC string) error {
	tenant = normalizeMemoryTenant(tenant)
	fenceID := memoryFenceID("tx", tenant, principal, txID)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO memory_fences (id, fence_kind, principal, session_id, branch_id, from_epoch, tx_id, created_at, tenant_id)
			VALUES (?, 'tx', ?, '', '', 0, ?, ?, ?)
			ON CONFLICT(id) DO NOTHING`,
			fenceID, principal, txID, nowUTC, tenant,
		); err != nil {
			return err
		}
		if principal != "" {
			_, err := conn.ExecContext(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE grounded = 0 AND tenant_id = ? AND principal = ? AND tx_id = ?`, tenant, principal, txID)
			return err
		}
		_, err := conn.ExecContext(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE grounded = 0 AND tenant_id = ? AND tx_id = ?`, tenant, txID)
		return err
	})
}

func (s *Store) QuarantineMemoryEntries(ctx context.Context, principal string, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		for _, id := range ids {
			if principal != "" {
				if _, err := conn.ExecContext(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE principal = ? AND id = ?`, principal, id); err != nil {
					return err
				}
			} else {
				if _, err := conn.ExecContext(ctx, `UPDATE memory_entries SET quarantined = 1 WHERE id = ?`, id); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (s *Store) PruneExpiredMemory(ctx context.Context, nowUTC string) (int64, error) {
	var deleted int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `DELETE FROM memory_entries WHERE expires_at <> '' AND expires_at <= ?`, nowUTC)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

func (s *Store) ImportLegacyMemory(ctx context.Context, entries []MemoryEntryRow, fences []MemoryFenceRow) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		for _, f := range fences {
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO memory_fences (id, fence_kind, principal, session_id, branch_id, from_epoch, tx_id, created_at, tenant_id)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(id) DO NOTHING`,
				f.ID, f.FenceKind, f.Principal, f.SessionID, f.BranchID, f.FromEpoch, f.TxID, f.CreatedAt, f.TenantID,
			); err != nil {
				return err
			}
		}
		for _, r := range entries {
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO memory_entries (
					id, principal, session_id, branch_id, epoch, tx_id,
					entry_kind, provenance, content, taint_labels_json,
					run_id, event_hash, sequence, quarantined, expires_at,
					created_at, grounded, partition_key, evictable, meta_json, tenant_id
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(id) DO NOTHING`,
				r.ID, r.Principal, r.SessionID, r.BranchID, r.Epoch, r.TxID,
				r.EntryKind, r.Provenance, r.Content, r.TaintLabelsJSON,
				r.RunID, r.EventHash, r.Sequence, boolInt(r.Quarantined), r.ExpiresAt,
				r.CreatedAt, boolInt(r.Grounded), r.Partition, boolInt(r.Evictable), r.MetaJSON, memoryTenant(r.MetaJSON),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// ---------- Airlock (airlock_provenance, airlock_quarantines) ----------

func (s *Store) UpsertProvenanceNode(ctx context.Context, row ProvenanceRow) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO airlock_provenance (id, agent_id, run_id, tx_id, parent_agent_id, parent_run_id, target, recorded_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				agent_id = excluded.agent_id,
				run_id = excluded.run_id,
				tx_id = excluded.tx_id,
				parent_agent_id = excluded.parent_agent_id,
				parent_run_id = excluded.parent_run_id,
				target = excluded.target,
				recorded_at = excluded.recorded_at`,
			row.ID, row.AgentID, row.RunID, row.TxID, row.ParentAgentID, row.ParentRunID, row.Target, row.RecordedAt,
		)
		return err
	})
}

func (s *Store) ListProvenanceNodes(ctx context.Context) ([]ProvenanceRow, error) {
	var out []ProvenanceRow
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, `SELECT id, agent_id, run_id, tx_id, parent_agent_id, parent_run_id, target, recorded_at FROM airlock_provenance`)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var r ProvenanceRow
			if err := rows.Scan(&r.ID, &r.AgentID, &r.RunID, &r.TxID, &r.ParentAgentID, &r.ParentRunID, &r.Target, &r.RecordedAt); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) UpsertQuarantines(ctx context.Context, rows []QuarantineRow) error {
	if len(rows) == 0 {
		return nil
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		for _, r := range rows {
			if _, err := conn.ExecContext(ctx, `
				INSERT INTO airlock_quarantines (target_id, kind, reason, actor, quarantined_at, active)
				VALUES (?, ?, ?, ?, ?, ?)
				ON CONFLICT(target_id) DO UPDATE SET
					kind = excluded.kind,
					reason = excluded.reason,
					actor = excluded.actor,
					quarantined_at = excluded.quarantined_at,
					active = excluded.active`,
				r.TargetID, r.Kind, r.Reason, r.Actor, r.QuarantinedAt, boolInt(r.Active),
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) ListActiveQuarantines(ctx context.Context) ([]QuarantineRow, error) {
	var out []QuarantineRow
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, `SELECT target_id, kind, reason, actor, quarantined_at, active FROM airlock_quarantines WHERE active = 1`)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var r QuarantineRow
			var active int
			if err := rows.Scan(&r.TargetID, &r.Kind, &r.Reason, &r.Actor, &r.QuarantinedAt, &active); err != nil {
				return err
			}
			r.Active = active != 0
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) IsAnyQuarantined(ctx context.Context, targetIDs []string) (string, string, bool, error) {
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
	var found bool
	err := retryBusy(ctx, func() error {
		placeholders := make([]string, len(clean))
		args := make([]any, len(clean))
		for i, id := range clean {
			placeholders[i] = "?"
			args[i] = id
		}
		q := fmt.Sprintf(`SELECT target_id, reason FROM airlock_quarantines WHERE active = 1 AND target_id IN (%s) LIMIT 1`, strings.Join(placeholders, ","))
		err := s.rdb.QueryRowContext(ctx, q, args...).Scan(&hitID, &hitReason)
		if errors.Is(err, sql.ErrNoRows) {
			found = false
			return nil
		}
		if err != nil {
			return err
		}
		found = true
		return nil
	})
	return hitID, hitReason, found, err
}

func (s *Store) ClearQuarantine(ctx context.Context, targetID string) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `UPDATE airlock_quarantines SET active = 0 WHERE target_id = ?`, targetID)
		return err
	})
}

// ---------- Capability Leases & DPoP Replay ----------

func (s *Store) InsertLease(ctx context.Context, row LeaseRow) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			INSERT INTO capability_leases (lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(lease_id) DO NOTHING`,
			row.LeaseID, row.ParentID, row.LeaseJSON, row.UsedCalls, row.MaxCalls, boolInt(row.Revoked), row.ExpiresAt, row.UpdatedAt,
		)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrLeaseDuplicate
		}
		return nil
	})
}

func (s *Store) GetLease(ctx context.Context, leaseID string) (*LeaseRow, bool, error) {
	var out *LeaseRow
	var exists bool
	err := retryBusy(ctx, func() error {
		var r LeaseRow
		var rev int
		err := s.rdb.QueryRowContext(ctx, `
			SELECT lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at
			FROM capability_leases WHERE lease_id = ?`, leaseID).Scan(
			&r.LeaseID, &r.ParentID, &r.LeaseJSON, &r.UsedCalls, &r.MaxCalls, &rev, &r.ExpiresAt, &r.UpdatedAt,
		)
		if errors.Is(err, sql.ErrNoRows) {
			exists = false
			out = nil
			return nil
		}
		if err != nil {
			return err
		}
		r.Revoked = rev != 0
		out = &r
		exists = true
		return nil
	})
	return out, exists, err
}

func (s *Store) ListLeases(ctx context.Context) ([]LeaseRow, error) {
	var out []LeaseRow
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, `
			SELECT lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at
			FROM capability_leases`)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var r LeaseRow
			var rev int
			if err := rows.Scan(&r.LeaseID, &r.ParentID, &r.LeaseJSON, &r.UsedCalls, &r.MaxCalls, &rev, &r.ExpiresAt, &r.UpdatedAt); err != nil {
				return err
			}
			r.Revoked = rev != 0
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error {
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
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		for _, id := range ids {
			var used, maxCalls, rev int
			var expStr string
			err := conn.QueryRowContext(ctx, `SELECT used_calls, max_calls, revoked, expires_at FROM capability_leases WHERE lease_id = ?`, id).Scan(&used, &maxCalls, &rev, &expStr)
			if errors.Is(err, sql.ErrNoRows) {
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
			if _, err := conn.ExecContext(ctx, `UPDATE capability_leases SET used_calls = used_calls + 1, updated_at = ? WHERE lease_id = ?`, nowUTC, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RefundLeaseCall(ctx context.Context, leaseIDs []string, nowUTC string) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		for _, id := range leaseIDs {
			if _, err := conn.ExecContext(ctx, `UPDATE capability_leases SET used_calls = used_calls - 1, updated_at = ? WHERE lease_id = ? AND used_calls > 0`, nowUTC, id); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) RevokeLease(ctx context.Context, leaseID string, nowUTC string) (uint64, error) {
	var seq uint64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO capability_leases (lease_id, parent_id, lease_json, used_calls, max_calls, revoked, expires_at, updated_at)
			VALUES (?, '', '{}', 0, 0, 1, '', ?)
			ON CONFLICT(lease_id) DO UPDATE SET revoked = 1, updated_at = excluded.updated_at`, leaseID, nowUTC); err != nil {
			return err
		}
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO capability_revocation_meta (id, revocation_seq, updated_at) VALUES (1, 1, ?)
			ON CONFLICT(id) DO UPDATE SET revocation_seq = revocation_seq + 1, updated_at = excluded.updated_at`, nowUTC); err != nil {
			return err
		}
		return conn.QueryRowContext(ctx, `SELECT revocation_seq FROM capability_revocation_meta WHERE id = 1`).Scan(&seq)
	})
	return seq, err
}

func (s *Store) GetRevocationSeq(ctx context.Context) (uint64, error) {
	var seq uint64
	err := retryBusy(ctx, func() error {
		err := s.rdb.QueryRowContext(ctx, `SELECT revocation_seq FROM capability_revocation_meta WHERE id = 1`).Scan(&seq)
		if errors.Is(err, sql.ErrNoRows) {
			seq = 0
			return nil
		}
		return err
	})
	return seq, err
}

func (s *Store) PruneExpiredLeases(ctx context.Context, nowUTC string) (int64, error) {
	var deleted int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `DELETE FROM capability_leases WHERE expires_at <= ? AND revoked = 0`, nowUTC)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

func (s *Store) ClaimDPoPJTI(ctx context.Context, jtiHash, expiresAtUTC, nowUTC string) (bool, error) {
	var claimed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		// Reclaim if previously expired, otherwise insert atomically.
		_, _ = conn.ExecContext(ctx, `DELETE FROM dpop_jti_replay WHERE jti_hash = ? AND expires_at <= ?`, jtiHash, nowUTC)
		res, err := conn.ExecContext(ctx, `
			INSERT INTO dpop_jti_replay (jti_hash, expires_at, created_at)
			VALUES (?, ?, ?)
			ON CONFLICT(jti_hash) DO NOTHING`, jtiHash, expiresAtUTC, nowUTC)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		claimed = n > 0
		return nil
	})
	return claimed, err
}

func (s *Store) PruneDPoPJTI(ctx context.Context, nowUTC string) (int64, error) {
	var deleted int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `DELETE FROM dpop_jti_replay WHERE expires_at <= ?`, nowUTC)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

func (s *Store) CountDPoPJTI(ctx context.Context) (int64, error) {
	var count int64
	err := retryBusy(ctx, func() error {
		return s.rdb.QueryRowContext(ctx, `SELECT COUNT(*) FROM dpop_jti_replay`).Scan(&count)
	})
	return count, err
}

// ---------- Fenced Leader Leases (leader_leases) ----------

func (s *Store) AcquireLeaderLease(ctx context.Context, name, owner string, ttl time.Duration, now time.Time) (Leadership, bool, error) {
	nowUTC := now.UTC()
	nowStr := nowUTC.Format(time.RFC3339Nano)
	expUTC := nowUTC.Add(ttl)
	expStr := expUTC.Format(time.RFC3339Nano)
	var token Leadership
	var acquired bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			INSERT INTO leader_leases (name, owner, epoch, expires_at, authority_incarnation, updated_at)
			VALUES (?, ?, 1, ?, 1, ?)
			ON CONFLICT(name) DO NOTHING`, name, owner, expStr, nowStr)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 1 {
			token = Leadership{Owner: owner, Epoch: 1, ExpiresAt: expUTC, AuthorityIncarnation: 1}
			acquired = true
			return nil
		}
		var curOwner, curExpStr string
		var curEpoch, curInc uint64
		if err := conn.QueryRowContext(ctx, `SELECT owner, epoch, expires_at, authority_incarnation FROM leader_leases WHERE name = ?`, name).Scan(&curOwner, &curEpoch, &curExpStr, &curInc); err != nil {
			return err
		}
		if curOwner != "" && curExpStr != "" {
			if curExp, parseErr := time.Parse(time.RFC3339Nano, curExpStr); parseErr == nil && curExp.After(nowUTC) {
				acquired = false
				return nil
			}
		}
		if curEpoch == ^uint64(0) {
			return errors.New("leadership epoch exhausted")
		}
		nextEpoch := curEpoch + 1
		if _, err := conn.ExecContext(ctx, `
			UPDATE leader_leases SET owner = ?, epoch = ?, expires_at = ?, updated_at = ?
			WHERE name = ? AND epoch = ?`, owner, nextEpoch, expStr, nowStr, name, curEpoch); err != nil {
			return err
		}
		token = Leadership{Owner: owner, Epoch: nextEpoch, ExpiresAt: expUTC, AuthorityIncarnation: curInc}
		acquired = true
		return nil
	})
	return token, acquired, err
}

func (s *Store) RenewLeaderLease(ctx context.Context, name, owner string, epoch uint64, ttl time.Duration, now time.Time) (Leadership, bool, error) {
	nowUTC := now.UTC()
	nowStr := nowUTC.Format(time.RFC3339Nano)
	expUTC := nowUTC.Add(ttl)
	expStr := expUTC.Format(time.RFC3339Nano)
	var token Leadership
	var renewed bool
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		var curOwner, curExpStr string
		var curEpoch, curInc uint64
		err := conn.QueryRowContext(ctx, `SELECT owner, epoch, expires_at, authority_incarnation FROM leader_leases WHERE name = ?`, name).Scan(&curOwner, &curEpoch, &curExpStr, &curInc)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		curExp, parseErr := time.Parse(time.RFC3339Nano, curExpStr)
		if curOwner != owner || curEpoch != epoch || parseErr != nil || !curExp.After(nowUTC) {
			return nil
		}
		if _, err := conn.ExecContext(ctx, `
			UPDATE leader_leases SET expires_at = ?, updated_at = ?
			WHERE name = ? AND owner = ? AND epoch = ?`, expStr, nowStr, name, owner, epoch); err != nil {
			return err
		}
		token = Leadership{Owner: owner, Epoch: epoch, ExpiresAt: expUTC, AuthorityIncarnation: curInc}
		renewed = true
		return nil
	})
	return token, renewed, err
}

func (s *Store) ReleaseLeaderLease(ctx context.Context, name, owner string, epoch uint64, now time.Time) error {
	nowStr := now.UTC().Format(time.RFC3339Nano)
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE leader_leases SET owner = '', expires_at = ?, updated_at = ?
			WHERE name = ? AND owner = ? AND epoch = ?`, nowStr, nowStr, name, owner, epoch)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrLeadershipLost
		}
		return nil
	})
}

func (s *Store) GetLeaderLease(ctx context.Context, name string) (Leadership, bool, error) {
	var out Leadership
	var exists bool
	err := retryBusy(ctx, func() error {
		var expStr string
		err := s.rdb.QueryRowContext(ctx, `SELECT owner, epoch, expires_at, authority_incarnation FROM leader_leases WHERE name = ?`, name).Scan(
			&out.Owner, &out.Epoch, &expStr, &out.AuthorityIncarnation,
		)
		if errors.Is(err, sql.ErrNoRows) {
			exists = false
			return nil
		}
		if err != nil {
			return err
		}
		if expStr != "" {
			if t, parseErr := time.Parse(time.RFC3339Nano, expStr); parseErr == nil {
				out.ExpiresAt = t
			}
		}
		exists = true
		return nil
	})
	return out, exists, err
}

func (s *Store) BumpLeaderAuthorityIncarnation(ctx context.Context, name string, now time.Time) (uint64, error) {
	nowStr := now.UTC().Format(time.RFC3339Nano)
	var inc uint64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO leader_leases (name, owner, epoch, expires_at, authority_incarnation, updated_at)
			VALUES (?, '', 0, '', 2, ?)
			ON CONFLICT(name) DO UPDATE SET authority_incarnation = authority_incarnation + 1, updated_at = excluded.updated_at`,
			name, nowStr); err != nil {
			return err
		}
		return conn.QueryRowContext(ctx, `SELECT authority_incarnation FROM leader_leases WHERE name = ?`, name).Scan(&inc)
	})
	return inc, err
}

// ---------- Async Webhook Outbox (webhook_outbox) ----------

func (s *Store) EnqueueWebhookOutbox(ctx context.Context, row OutboxRow) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			INSERT INTO webhook_outbox (
				id, event_id, kind, url, format, chat_id, event_json,
				status, attempts, max_attempts, next_attempt_at, expires_at,
				last_error, created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(id) DO NOTHING`,
			row.ID, row.EventID, row.Kind, row.URL, row.Format, row.ChatID, row.EventJSON,
			row.Status, row.Attempts, row.MaxAttempts, row.NextAttemptAt, row.ExpiresAt,
			row.LastError, row.CreatedAt, row.UpdatedAt,
		)
		return err
	})
}

func (s *Store) ListDueWebhookOutbox(ctx context.Context, nowUTC string, limit int) ([]OutboxRow, error) {
	if limit <= 0 {
		limit = 32
	}
	var out []OutboxRow
	err := retryBusy(ctx, func() error {
		rows, err := s.rdb.QueryContext(ctx, `
			SELECT id, event_id, kind, url, format, chat_id, event_json,
			       status, attempts, max_attempts, next_attempt_at, expires_at,
			       last_error, created_at, updated_at
			FROM webhook_outbox
			WHERE status = 'pending' AND next_attempt_at <= ? AND expires_at > ?
			ORDER BY next_attempt_at ASC
			LIMIT ?`, nowUTC, nowUTC, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = nil
		for rows.Next() {
			var r OutboxRow
			if err := rows.Scan(
				&r.ID, &r.EventID, &r.Kind, &r.URL, &r.Format, &r.ChatID, &r.EventJSON,
				&r.Status, &r.Attempts, &r.MaxAttempts, &r.NextAttemptAt, &r.ExpiresAt,
				&r.LastError, &r.CreatedAt, &r.UpdatedAt,
			); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

func (s *Store) MarkWebhookOutboxDelivered(ctx context.Context, id, nowUTC string) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			UPDATE webhook_outbox SET status = 'delivered', last_error = '', updated_at = ?
			WHERE id = ?`, nowUTC, id)
		return err
	})
}

func (s *Store) RecordWebhookOutboxFailure(ctx context.Context, id, nextAttemptAtUTC, lastError, nowUTC string, dead bool) error {
	status := "pending"
	if dead {
		status = "dead"
	}
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		_, err := conn.ExecContext(ctx, `
			UPDATE webhook_outbox
			SET status = ?, attempts = attempts + 1, next_attempt_at = ?, last_error = ?, updated_at = ?
			WHERE id = ?`, status, nextAttemptAtUTC, lastError, nowUTC, id)
		return err
	})
}

func (s *Store) PruneWebhookOutbox(ctx context.Context, nowUTC string) (int64, error) {
	var deleted int64
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			DELETE FROM webhook_outbox
			WHERE expires_at <= ?`, nowUTC)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}
