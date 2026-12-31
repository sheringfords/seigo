package store

import (
	"context"
	"errors"
	"time"
)

// Relational storage errors shared by SQLite and PostgreSQL implementations.
var (
	ErrMemoryEntryExists = errors.New("memory entry already exists")
	ErrMemoryRolledBack  = errors.New("memory epoch, branch, or transaction was rolled back")
	ErrMemoryCapacity    = errors.New("memory occupancy limit reached")
	ErrLeaseNotFound     = errors.New("capability lease not found")
	ErrLeaseDuplicate    = errors.New("capability lease already exists")
	ErrLeaseRevoked      = errors.New("capability lease has been revoked")
	ErrLeaseExpired      = errors.New("capability lease has expired")
	ErrLeaseExhausted    = errors.New("capability lease call budget exhausted")
	ErrLeaseTotal        = errors.New("capability lease total amount or tokens exceeded")
)

// MemoryEntryRow is the indexed relational representation of an agent memory entry.
type MemoryEntryRow struct {
	ID              string
	Principal       string
	SessionID       string
	BranchID        string
	Epoch           uint64
	TxID            string
	EntryKind       string
	Provenance      string
	Content         string
	TaintLabelsJSON string
	RunID           string
	EventHash       string
	Sequence        uint64
	Quarantined     bool
	ExpiresAt       string
	CreatedAt       string
	Grounded        bool
	Partition       string
	Evictable       bool
	// MetaJSON (migration v7) holds retrieval metadata: tenant, readers,
	// origin, derived-from references and memory class (T12).
	MetaJSON string
}

// MemoryFenceRow represents an epoch or transaction rollback fence.
type MemoryFenceRow struct {
	ID        string
	FenceKind string // "epoch" or "tx"
	Principal string
	SessionID string
	BranchID  string
	FromEpoch uint64
	TxID      string
	CreatedAt string
	// TenantID (migration v9) is the tenant the fence covers; "*" covers
	// every tenant and is used only for fences written before v9.
	TenantID string
}

// ProvenanceRow represents a single node in the Airlock provenance DAG.
type ProvenanceRow struct {
	ID            string
	AgentID       string
	RunID         string
	TxID          string
	ParentAgentID string
	ParentRunID   string
	Target        string
	RecordedAt    string
}

// QuarantineRow represents an active or historical Airlock quarantine record.
type QuarantineRow struct {
	TargetID      string
	Kind          string // "agent", "run", "tx"
	Reason        string
	Actor         string
	QuarantinedAt string
	Active        bool
}

// LeaseRow represents a single capability lease in the indexed capability_leases table.
type LeaseRow struct {
	LeaseID   string
	ParentID  string
	LeaseJSON string
	UsedCalls int
	MaxCalls  int
	Used      LeaseSpend // InsertLease does not take it
	Revoked   bool
	ExpiresAt string
	UpdatedAt string
}

// OutboxRow represents a durable outbound webhook notification in webhook_outbox.
type OutboxRow struct {
	ID            string
	EventID       string
	Kind          string
	URL           string
	Format        string
	ChatID        string
	EventJSON     string
	Status        string // "pending", "delivered", "dead"
	Attempts      int
	MaxAttempts   int
	NextAttemptAt string
	ExpiresAt     string
	LastError     string
	CreatedAt     string
	UpdatedAt     string
}

// RelationalStore is implemented by both *Store (SQLite WAL) and *PostgresStore
// (PostgreSQL). Mock/fault-injection backends that only implement Backend fall
// back to transactional KV seamlessly.
type RelationalStore interface {
	// Memory tables (memory_entries, memory_fences)
	InsertMemoryEntry(ctx context.Context, row MemoryEntryRow, perPrincipalCap, perPartitionCap, maxPartitions int) (uint64, error)
	QueryMemoryEntries(ctx context.Context, principal string, includeQuarantined bool) ([]MemoryEntryRow, error)
	// Rollback fences cover, and quarantine, entries of one tenant only (""
	// is the default tenant), whatever IDs other tenants use.
	AddMemoryEpochFence(ctx context.Context, tenant, principal, sessionID, branchID string, fromEpoch uint64, nowUTC string) error
	AddMemoryTxFence(ctx context.Context, tenant, principal, txID string, nowUTC string) error
	QuarantineMemoryEntries(ctx context.Context, principal string, ids []string) error
	PruneExpiredMemory(ctx context.Context, nowUTC string) (int64, error)
	ImportLegacyMemory(ctx context.Context, entries []MemoryEntryRow, fences []MemoryFenceRow) error

	// Airlock tables (airlock_provenance, airlock_quarantines)
	// UpsertProvenanceNode records where a run came from, once. A second record
	// for the run changes nothing: a retry that names another parent or agent
	// must not take the run out of the lineage that a quarantine follows.
	UpsertProvenanceNode(ctx context.Context, row ProvenanceRow) error
	ListProvenanceNodes(ctx context.Context) ([]ProvenanceRow, error)
	UpsertQuarantines(ctx context.Context, rows []QuarantineRow) error
	ListActiveQuarantines(ctx context.Context) ([]QuarantineRow, error)
	IsAnyQuarantined(ctx context.Context, targetIDs []string) (targetID, reason string, quarantined bool, err error)
	ClearQuarantine(ctx context.Context, targetID string) error

	// Capability lease & DPoP JTI replay tables (capability_leases, dpop_jti_replay)
	InsertLease(ctx context.Context, row LeaseRow) error
	GetLease(ctx context.Context, leaseID string) (*LeaseRow, bool, error)
	ListLeases(ctx context.Context) ([]LeaseRow, error)
	ConsumeLeaseCall(ctx context.Context, leaseID string, ancestorIDs []string, nowUTC string) error
	// ReserveLeaseCall is ConsumeLeaseCall for one dispatch: whoever reserves the
	// same key again is not charged again. Without a hold it is spent at once.
	ReserveLeaseCall(ctx context.Context, hold LeaseHold, charge LeaseCharge, nowUTC string) error
	// SettleLeaseCall ends the part of a holder in that charge. Unless it was
	// spent, the last one to do so gives the call back to the leases that were
	// charged. Settling twice changes nothing.
	SettleLeaseCall(ctx context.Context, hold LeaseHold, spent bool, nowUTC string) error
	RevokeLease(ctx context.Context, leaseID string, nowUTC string) (uint64, error)
	GetRevocationSeq(ctx context.Context) (uint64, error)
	// PruneExpiredLeases also forgets charges that were never settled. Their calls
	// stay spent.
	PruneExpiredLeases(ctx context.Context, nowUTC string) (int64, error)
	ClaimDPoPJTI(ctx context.Context, jtiHash, expiresAtUTC, nowUTC string) (bool, error)
	PruneDPoPJTI(ctx context.Context, nowUTC string) (int64, error)
	CountDPoPJTI(ctx context.Context) (int64, error)

	// PgBouncer-safe fenced leader lease table (leader_leases)
	AcquireLeaderLease(ctx context.Context, name, owner string, ttl time.Duration, now time.Time) (Leadership, bool, error)
	RenewLeaderLease(ctx context.Context, name, owner string, epoch uint64, ttl time.Duration, now time.Time) (Leadership, bool, error)
	ReleaseLeaderLease(ctx context.Context, name, owner string, epoch uint64, now time.Time) error
	GetLeaderLease(ctx context.Context, name string) (Leadership, bool, error)
	// BeginLife raises the incarnation of name by at least
	// one, and to no less than now in milliseconds. A database that was restored
	// from a backup therefore does not give out again the numbers that it forgot.
	// It has a new random nonce.
	BeginLife(ctx context.Context, name string, now time.Time) (Life, error)

	// Async transactional webhook outbox table (webhook_outbox)
	EnqueueWebhookOutbox(ctx context.Context, row OutboxRow) error
	// ClaimDueWebhookOutbox gives up to limit due rows to claimToken alone for
	// claimFor. The outcome of a row is recorded with the same token, once: a
	// later or a second outcome fails with ErrOutboxClaimLost.
	ClaimDueWebhookOutbox(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error)
	// ClaimDueCallbacks is ClaimDueWebhookOutbox for the callbacks to callers, which
	// that one leaves out. So neither kind is sent in the way of the other, and
	// neither keeps the other waiting.
	ClaimDueCallbacks(ctx context.Context, nowUTC, claimToken string, claimFor time.Duration, limit int) ([]OutboxRow, error)
	// AwakeableWork reports whether RetireAwakeables or ClaimDueCallbacks has something
	// to do. It writes nothing.
	AwakeableWork(ctx context.Context, now time.Time) (retire, callbacks bool, err error)
	// RetireAwakeables ends the awakeables of older authority incarnations. Whoever
	// left a URL with one gets a CallbackStale. It returns how many there were, at
	// most a batch.
	RetireAwakeables(ctx context.Context, now time.Time) (stale int, err error)
	MarkWebhookOutboxDelivered(ctx context.Context, id, claimToken, nowUTC string) error
	RecordWebhookOutboxFailure(ctx context.Context, id, claimToken, nextAttemptAtUTC, lastError, nowUTC string, dead bool) error
	// PruneWebhookOutbox deletes the rows that are past their expiry, and returns how
	// many. lost are those among them for which no delivery is on record.
	PruneWebhookOutbox(ctx context.Context, nowUTC string) (deleted int64, lost []OutboxRow, err error)
}

var _ RelationalStore = (*Store)(nil)
var _ RelationalStore = (*PostgresStore)(nil)

// RelationalMigrationsSQL returns the v5 idempotent DDL statements shared by
// SQLite and PostgreSQL for all Stage 1 indexed relational tables.
func RelationalMigrationsSQL() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS memory_entries (
			id TEXT PRIMARY KEY,
			principal TEXT NOT NULL,
			session_id TEXT NOT NULL DEFAULT '',
			branch_id TEXT NOT NULL DEFAULT '',
			epoch BIGINT NOT NULL DEFAULT 0,
			tx_id TEXT NOT NULL DEFAULT '',
			entry_kind TEXT NOT NULL,
			provenance TEXT NOT NULL,
			content TEXT NOT NULL,
			taint_labels_json TEXT NOT NULL DEFAULT '[]',
			run_id TEXT NOT NULL DEFAULT '',
			event_hash TEXT NOT NULL DEFAULT '',
			sequence BIGINT NOT NULL,
			quarantined INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			grounded INTEGER NOT NULL DEFAULT 0,
			partition_key TEXT NOT NULL DEFAULT '',
			evictable INTEGER NOT NULL DEFAULT 0
		);`,
		`CREATE INDEX IF NOT EXISTS idx_memory_entries_scope ON memory_entries(principal, session_id, branch_id, epoch);`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_entries_receipt_unique ON memory_entries(principal, event_hash) WHERE event_hash <> '';`,
		`CREATE INDEX IF NOT EXISTS idx_memory_entries_tx ON memory_entries(tx_id) WHERE tx_id <> '';`,
		`CREATE INDEX IF NOT EXISTS idx_memory_entries_expires ON memory_entries(expires_at) WHERE expires_at <> '';`,

		`CREATE TABLE IF NOT EXISTS memory_fences (
			id TEXT PRIMARY KEY,
			fence_kind TEXT NOT NULL,
			principal TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			branch_id TEXT NOT NULL DEFAULT '',
			from_epoch BIGINT NOT NULL DEFAULT 0,
			tx_id TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_memory_fences_epoch ON memory_fences(session_id, branch_id, from_epoch) WHERE fence_kind = 'epoch';`,
		`CREATE INDEX IF NOT EXISTS idx_memory_fences_tx ON memory_fences(tx_id) WHERE fence_kind = 'tx';`,

		`CREATE TABLE IF NOT EXISTS airlock_provenance (
			id TEXT PRIMARY KEY,
			agent_id TEXT NOT NULL,
			run_id TEXT NOT NULL DEFAULT '',
			tx_id TEXT NOT NULL DEFAULT '',
			parent_agent_id TEXT NOT NULL DEFAULT '',
			parent_run_id TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			recorded_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_airlock_prov_agent ON airlock_provenance(agent_id);`,
		`CREATE INDEX IF NOT EXISTS idx_airlock_prov_tx ON airlock_provenance(tx_id) WHERE tx_id <> '';`,
		`CREATE INDEX IF NOT EXISTS idx_airlock_prov_run ON airlock_provenance(run_id) WHERE run_id <> '';`,

		`CREATE TABLE IF NOT EXISTS airlock_quarantines (
			target_id TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			actor TEXT NOT NULL DEFAULT '',
			quarantined_at TEXT NOT NULL,
			active INTEGER NOT NULL DEFAULT 1
		);`,
		`CREATE INDEX IF NOT EXISTS idx_airlock_quarantines_active ON airlock_quarantines(active, target_id);`,

		`CREATE TABLE IF NOT EXISTS capability_leases (
			lease_id TEXT PRIMARY KEY,
			parent_id TEXT NOT NULL DEFAULT '',
			lease_json TEXT NOT NULL,
			used_calls INTEGER NOT NULL DEFAULT 0,
			max_calls INTEGER NOT NULL DEFAULT 0,
			revoked INTEGER NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_capability_leases_parent ON capability_leases(parent_id) WHERE parent_id <> '';`,
		`CREATE INDEX IF NOT EXISTS idx_capability_leases_expires ON capability_leases(expires_at);`,

		`CREATE TABLE IF NOT EXISTS capability_revocation_meta (
			id INTEGER PRIMARY KEY,
			revocation_seq BIGINT NOT NULL DEFAULT 0,
			updated_at TEXT NOT NULL
		);`,

		`CREATE TABLE IF NOT EXISTS dpop_jti_replay (
			jti_hash TEXT PRIMARY KEY,
			expires_at TEXT NOT NULL,
			created_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_dpop_jti_expires ON dpop_jti_replay(expires_at);`,

		`CREATE TABLE IF NOT EXISTS leader_leases (
			name TEXT PRIMARY KEY,
			owner TEXT NOT NULL DEFAULT '',
			epoch BIGINT NOT NULL DEFAULT 0,
			expires_at TEXT NOT NULL DEFAULT '',
			authority_incarnation BIGINT NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL
		);`,

		`CREATE TABLE IF NOT EXISTS webhook_outbox (
			id TEXT PRIMARY KEY,
			event_id TEXT NOT NULL,
			kind TEXT NOT NULL,
			url TEXT NOT NULL,
			format TEXT NOT NULL DEFAULT 'generic',
			chat_id TEXT NOT NULL DEFAULT '',
			event_json TEXT NOT NULL,
			status TEXT NOT NULL DEFAULT 'pending',
			attempts INTEGER NOT NULL DEFAULT 0,
			max_attempts INTEGER NOT NULL DEFAULT 8,
			next_attempt_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			last_error TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_webhook_outbox_due ON webhook_outbox(status, next_attempt_at);`,
		`CREATE INDEX IF NOT EXISTS idx_webhook_outbox_expires ON webhook_outbox(expires_at);`,
	}
}
