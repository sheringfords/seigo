package store

import (
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
)

// Migration v26: the upstream Content-Type and whether a 2xx response body was
// truncated (because it exceeded the max body size or timed out mid-stream).
// Adding columns with NOT NULL DEFAULT is metadata-only on PostgreSQL 11+ and
// SQLite and takes no long write-blocking lock.

func V26MigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN target_output_content_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runs ADD COLUMN target_output_truncated INTEGER NOT NULL DEFAULT 0`,
	}
}

func V26PostgresMigrationsSQL() []string {
	return []string{
		`ALTER TABLE runs ADD COLUMN IF NOT EXISTS target_output_content_type TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runs ADD COLUMN IF NOT EXISTS target_output_truncated INTEGER NOT NULL DEFAULT 0`,
	}
}

// approvalDeadlineFromEvents returns the default approval deadline carried in
// EventApprovalRequested when transitioning into AWAITING_APPROVAL.
func approvalDeadlineFromEvents(toState string, evs []proof.Event) string {
	if toState != StateAwaitingApproval {
		return ""
	}
	for _, ev := range evs {
		if ev.EventType == proof.EventApprovalRequested {
			if v, ok := ev.Details["total_deadline_at"].(string); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}
