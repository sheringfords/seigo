package store

import (
	"context"
	"os"
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
)

// Backend is the durable storage interface implemented by both local SQLite WAL
// (*Store) and distributed PostgreSQL (*PostgresStore).
type Backend interface {
	Close() error
	CreateRun(ctx context.Context, r RunRecord) error
	CreateRunIfNotExists(ctx context.Context, r RunRecord) (RunRecord, bool, error)
	ClaimTransition(ctx context.Context, runID, fromState, toState string, dispatchPID int, errorSummary, updatedAt string) (bool, error)
	TransitionRunState(ctx context.Context, runID, fromState, toState, errorSummary, updatedAt string) (bool, error)
	ClaimDispatchLease(ctx context.Context, runID, fromState, ownerID, leaseExpiresAt, updatedAt string) (int64, bool, error)
	RenewDispatchLease(ctx context.Context, runID, ownerID string, generation int64, leaseExpiresAt, updatedAt string) (bool, error)
	CompleteDispatchedRun(ctx context.Context, ownerID string, generation int64, r RunRecord) error
	UpdateRun(ctx context.Context, r RunRecord) error
	GetRunByID(ctx context.Context, id string) (*RunRecord, error)
	GetRunByIdempotencyKey(ctx context.Context, key string) (*RunRecord, error)
	ListRuns(ctx context.Context, limit int) ([]RunRecord, error)
	CountRunsSince(ctx context.Context, actionName, sinceUTC string) (int, error)
	CountOpenUncertain(ctx context.Context, actionName string) (int, error)
	AppendEvent(ctx context.Context, id *proof.Identity, ev proof.Event) (proof.Event, error)
	Reconcile(ctx context.Context, id *proof.Identity, r RunRecord, ev proof.Event) error
	AutoReconcile(ctx context.Context, id *proof.Identity, r RunRecord, probeEv, reconcileEv proof.Event) (bool, error)
	ClaimAbsentRetry(ctx context.Context, id *proof.Identity, runID string, dispatchPID int, updatedAt string, maxRetries int, probeEv proof.Event) (bool, error)
	ClaimAbsentRetryLease(ctx context.Context, id *proof.Identity, runID, ownerID, leaseExpiresAt, updatedAt string, maxRetries int, probeEv proof.Event) (int64, bool, error)
	ListEvents(ctx context.Context, runID string) ([]proof.Event, error)
	LatestEventID(ctx context.Context) (int64, error)
	ListEventsSince(ctx context.Context, afterID int64, limit int) ([]StoredEvent, error)
	CheckHealth(ctx context.Context) (*HealthReport, error)
	// Transactional KV persistence for durable v0.6 primitives (sagas, airlock, leases, locks, epochs).
	GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error)
	ListKV(ctx context.Context, namespace string) (map[string][]byte, error)
	UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error
}

var _ Backend = (*Store)(nil)
var _ Backend = (*PostgresStore)(nil)

// ResolveDSN returns explicitDSN if non-empty, otherwise SEIGO_DSN.
func ResolveDSN(explicitDSN string) string {
	if s := strings.TrimSpace(explicitDSN); s != "" {
		return s
	}
	return strings.TrimSpace(os.Getenv("SEIGO_DSN"))
}

// OpenBackend opens a PostgreSQL backend when dsn (or SEIGO_DSN) is a postgres://
// or postgresql:// URL, otherwise opens the local SQLite WAL store in stateDir.
func OpenBackend(ctx context.Context, stateDir, explicitDSN string) (Backend, string, error) {
	dsn := ResolveDSN(explicitDSN)
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		pg, err := OpenPostgres(ctx, dsn)
		if err != nil {
			return nil, "postgres", err
		}
		return pg, "postgres", nil
	}
	st, err := Open(stateDir)
	if err != nil {
		return nil, "sqlite", err
	}
	return st, "sqlite", nil
}
