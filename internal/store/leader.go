package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrLeadershipLost = errors.New("sweeper leadership lost")

const leaderNamespace = "mesh_leaders"

func incarnationFloor(now time.Time) int64 { return max(2, now.UnixMilli()) }

// Leadership is a fencing token. Downstream writes must reject older Epochs;
// cancellation alone cannot stop an in-flight external effect after a partition.
type Leadership struct {
	Owner                string    `json:"owner"`
	Epoch                uint64    `json:"epoch"`
	ExpiresAt            time.Time `json:"expires_at"`
	AuthorityIncarnation uint64    `json:"authority_incarnation,omitempty"`

	// Name is the lease that was won. WithLeadership needs it.
	Name string `json:"-"`
	// Deadline ends the leadership on the monotonic clock of this process.
	// ExpiresAt is in the time of the database.
	Deadline time.Time `json:"-"`
}

// Leader uses a PgBouncer-safe relational leader_leases table with atomic SQL
// CAS acquire/renew/release on both PostgreSQL and SQLite (falling back to
// transactional KV only for mock/fault-injection backends).
// Create a distinct instance per contender. Do not copy a Leader.
type Leader struct {
	backend     Backend
	name        string
	owner       string
	ttl         time.Duration
	now         func() time.Time
	mu          sync.Mutex
	held        Leadership
	conn        *pgx.Conn
	advisoryKey int64
}

func NewLeader(backend Backend, name string, ttl time.Duration) (*Leader, error) {
	if backend == nil || name == "" || ttl < 30*time.Millisecond || ttl > 24*time.Hour {
		return nil, errors.New("backend, leader name, and TTL between 30ms and 24h required")
	}
	var owner [24]byte
	if _, err := rand.Read(owner[:]); err != nil {
		return nil, err
	}
	return &Leader{backend: backend, name: name, owner: hex.EncodeToString(owner[:]), ttl: ttl, now: time.Now, advisoryKey: lockNumber(leaderNamespace, name)}, nil
}

// TryAcquire returns acquired=false for a healthy competing leader. Epochs are
// retained on release and strictly increase on every fresh acquisition.
func (l *Leader) TryAcquire(ctx context.Context) (token Leadership, acquired bool, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held.Owner != "" {
		return Leadership{}, false, errors.New("leader already held; use Renew")
	}
	if rel, ok := l.backend.(RelationalStore); ok {
		localDeadline := time.Now().Add(l.ttl)
		token, acquired, err = rel.AcquireLeaderLease(ctx, l.name, l.owner, l.ttl, l.now().UTC())
		if err != nil || !acquired {
			return Leadership{}, false, err
		}
		return l.hold(token, localDeadline), true, nil
	}
	localDeadline := time.Now().Add(l.ttl)
	err = l.backend.UpdateKV(ctx, leaderNamespace, l.name, func(current []byte, exists bool) ([]byte, error) {
		var old Leadership
		if exists {
			if json.Unmarshal(current, &old) != nil || old.Epoch == 0 {
				return nil, errors.New("invalid leadership record")
			}
		}
		now, err := l.clock(ctx)
		if err != nil {
			return nil, err
		}
		if old.Owner != "" && old.ExpiresAt.After(now) {
			return nil, ErrLeadershipLost
		}
		if old.Epoch == ^uint64(0) {
			return nil, errors.New("leadership epoch exhausted")
		}
		inc := old.AuthorityIncarnation
		if inc == 0 {
			inc = 1
		}
		token = Leadership{Owner: l.owner, Epoch: old.Epoch + 1, ExpiresAt: now.Add(l.ttl), AuthorityIncarnation: inc}
		return json.Marshal(token)
	})
	if err != nil {
		if errors.Is(err, ErrLeadershipLost) {
			return Leadership{}, false, nil
		}
		return Leadership{}, false, err
	}
	return l.hold(token, localDeadline), true, nil
}

func (l *Leader) hold(token Leadership, deadline time.Time) Leadership {
	token.Name, token.Deadline = l.name, deadline
	l.held = token
	return token
}

func (l *Leader) clock(ctx context.Context) (time.Time, error) {
	if l.conn != nil {
		var now time.Time
		err := l.conn.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
		return now, err
	}
	return l.now().UTC(), nil
}

// Renew refuses expired leases, even if no successor has acquired them yet.
func (l *Leader) Renew(ctx context.Context) (Leadership, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held.Owner == "" {
		return Leadership{}, ErrLeadershipLost
	}
	if rel, ok := l.backend.(RelationalStore); ok {
		localDeadline := time.Now().Add(l.ttl)
		next, renewed, err := rel.RenewLeaderLease(ctx, l.name, l.owner, l.held.Epoch, l.ttl, l.now().UTC())
		if err != nil {
			l.held = Leadership{}
			return Leadership{}, err
		}
		if !renewed {
			l.held = Leadership{}
			return Leadership{}, ErrLeadershipLost
		}
		return l.hold(next, localDeadline), nil
	}
	var next Leadership
	localDeadline := time.Now().Add(l.ttl)
	err := l.backend.UpdateKV(ctx, leaderNamespace, l.name, func(raw []byte, exists bool) ([]byte, error) {
		var current Leadership
		if !exists || json.Unmarshal(raw, &current) != nil {
			return nil, ErrLeadershipLost
		}
		now, err := l.clock(ctx)
		if err != nil {
			return nil, err
		}
		if current.Owner != l.owner || current.Epoch != l.held.Epoch || !current.ExpiresAt.After(now) {
			return nil, ErrLeadershipLost
		}
		next = current
		next.ExpiresAt = now.Add(l.ttl)
		return json.Marshal(next)
	})
	if err != nil {
		l.held = Leadership{}
		l.dropConnection()
		return Leadership{}, err
	}
	return l.hold(next, localDeadline), nil
}

// Release uses owner+epoch CAS; a stale leader cannot release its successor.
func (l *Leader) Release(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	defer l.dropConnection()
	if l.held.Owner == "" {
		return nil
	}
	held := l.held
	l.held = Leadership{}
	if rel, ok := l.backend.(RelationalStore); ok {
		return rel.ReleaseLeaderLease(ctx, l.name, l.owner, held.Epoch, l.now().UTC())
	}
	return l.backend.UpdateKV(ctx, leaderNamespace, l.name, func(raw []byte, exists bool) ([]byte, error) {
		var current Leadership
		if !exists || json.Unmarshal(raw, &current) != nil {
			return nil, ErrLeadershipLost
		}
		if current.Owner != l.owner || current.Epoch != held.Epoch {
			return nil, ErrLeadershipLost
		}
		current.Owner = ""
		current.ExpiresAt = time.Time{}
		return json.Marshal(current) // retain the fencing epoch permanently
	})
}

func (l *Leader) dropConnection() {
	if l.conn == nil {
		return
	}
	// Always close the physical session, even after an ambiguous unlock. Releasing
	// a still-locked or reconnected session into the pool would leak leadership.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var unlocked bool
	_ = l.conn.QueryRow(ctx, `SELECT pg_advisory_unlock($1)`, l.advisoryKey).Scan(&unlocked)
	_ = l.conn.Close(ctx)
	l.conn = nil
}

// LeaderLoop runs non-overlapping cooperative sweeps and renews independently
// of callback duration. On renewal/storage failure it cancels work, waits for
// it to stop, and returns the error so the supervisor can apply retry policy.
// Work must honor ctx and fence durable mutations with the supplied Epoch.
func LeaderLoop(ctx context.Context, leader *Leader, interval time.Duration, work func(context.Context, Leadership) error) error {
	if leader == nil || interval <= 0 || work == nil {
		return errors.New("leader, positive interval, and work required")
	}
	retry := time.NewTicker(interval)
	defer retry.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		token, acquired, err := leader.TryAcquire(ctx)
		if err != nil {
			return err
		}
		if acquired {
			return runLeader(ctx, leader, interval, token, work)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-retry.C:
		}
	}
}

// renewDeadline is local and monotonic. Database wall time remains authoritative
// for the durable lease, but cannot be compared to the process clock.
func (l *Leader) renewDeadline() time.Time {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held.Deadline
}

func runLeader(ctx context.Context, leader *Leader, interval time.Duration, token Leadership, work func(context.Context, Leadership) error) error {
	workCtx, cancel := context.WithCancel(ctx)
	deadline := leader.renewDeadline()
	expiry := time.AfterFunc(time.Until(deadline), cancel)
	defer expiry.Stop()
	done := make(chan error, 1)
	var current atomic.Value
	current.Store(token)
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if err := workCtx.Err(); err != nil {
				done <- err
				return
			}
			if err := work(workCtx, current.Load().(Leadership)); err != nil {
				done <- err
				return
			}
			select {
			case <-workCtx.Done():
				done <- workCtx.Err()
				return
			case <-ticker.C:
			}
		}
	}()
	defer func() {
		cancel()
		releaseCtx, releaseCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer releaseCancel()
		_ = leader.Release(releaseCtx)
	}()
	renew := time.NewTicker(leader.ttl / 3)
	defer renew.Stop()
	for {
		select {
		case <-ctx.Done():
			cancel()
			<-done
			return ctx.Err()
		case <-workCtx.Done():
			cancel()
			<-done
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrLeadershipLost
		case err := <-done:
			return err
		case <-renew.C:
			// Bound storage waits so a blocked renewal cancels work by the lease deadline.
			renewCtx, renewCancel := context.WithDeadline(ctx, deadline)
			next, err := leader.Renew(renewCtx)
			renewCancel()
			if err != nil {
				cancel()
				<-done
				return err
			}
			if !expiry.Stop() {
				cancel()
				<-done
				return ErrLeadershipLost
			}
			deadline = leader.renewDeadline()
			expiry.Reset(time.Until(deadline))
			current.Store(next)
		}
	}
}
