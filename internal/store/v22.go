package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Migration v22: awakeables.
//
// An awakeable says that somebody waits for a run. A caller registers one with a
// URL for callbacks or by waiting at the server. A trigger on runs looks at it in
// the transaction that changes the state, so whatever approves, denies, reconciles
// or expires a run cannot forget the callback: both commit or neither does.
//
// It belongs to the authority incarnation in which it was registered. A row of an
// older one never announces what the run did. The next sweep marks it stale and
// tells the caller once, who can look at the run and register again.

// CallbackFormat marks the rows of webhook_outbox that go to callers. All others go
// to the webhook of the operator.
const CallbackFormat = "callback"

// The kinds of callback.
const (
	CallbackRunChanged = "run.changed"
	CallbackStale      = "awakeable.stale"
)

const (
	// callbackAttempts, with the pauses of package notify, lasts for more than an hour.
	callbackAttempts = 20
	// awakeableKeep is how long a finished awakeable stays, and how long a callback
	// is tried.
	awakeableKeep  = 24 * time.Hour
	awakeableBatch = 200

	// currentLife is the authority incarnation in force, 0 before the first.
	currentLife = `COALESCE((SELECT authority_incarnation FROM leader_leases WHERE name = '` + AuthorityLease + `'), 0)`

	dueAtOnce = `'0001-01-01T00:00:00.000000000Z'`
	noEnd     = `'9999-12-31T00:00:00.000000000Z'`

	settledStates = `('REPORTED_SUCCESS', 'VERIFIED', 'FAILED', 'RECONCILED')`

	// worthTelling is a change that the caller has not seen in an answer: it was told
	// to wait, or the run left a state in which only somebody else can move it.
	worthTelling = `callback_url <> '' AND NEW.state <> 'PENDING' AND (waited = 1 OR OLD.state IN ('AWAITING_APPROVAL', 'UNCERTAIN'))`
	// ofThisLife finds the awakeable that may still announce something.
	ofThisLife = `run_id = NEW.id AND state = 'armed' AND authority_incarnation = ` + currentLife

	callbackID = `'cb:' || run_id || ':' || authority_incarnation || ':' || (fired + 1)`

	callbackInsert = `INSERT INTO webhook_outbox (id, event_id, kind, url, format, event_json, status, attempts, max_attempts,
		next_attempt_at, expires_at, last_error, created_at, updated_at) `
)

func v22Tables() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS run_awakeables (
			run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
			authority_incarnation BIGINT NOT NULL,
			tenant_id TEXT NOT NULL,
			principal_id TEXT NOT NULL DEFAULT '',
			callback_url TEXT NOT NULL DEFAULT '',
			state TEXT NOT NULL DEFAULT 'armed' CHECK (state IN ('armed', 'done', 'stale')),
			waited INTEGER NOT NULL DEFAULT 0,
			fired INTEGER NOT NULL DEFAULT 0,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			PRIMARY KEY (run_id, authority_incarnation)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_run_awakeables_state ON run_awakeables(state, updated_at)`,
	}
}

// v22SQLiteMigrations returns the statements of migration v22 for SQLite.
func v22SQLiteMigrations() []string {
	return append(v22Tables(), `CREATE TRIGGER IF NOT EXISTS seigo_awaken AFTER UPDATE OF state ON runs WHEN OLD.state <> NEW.state BEGIN
		`+callbackInsert+`
		SELECT `+callbackID+`, `+callbackID+`,
			'`+CallbackRunChanged+`', callback_url, '`+CallbackFormat+`',
			json_object('id', `+callbackID+`, 'kind', '`+CallbackRunChanged+`',
				'run_id', NEW.id, 'tenant_id', NEW.tenant_id, 'state', NEW.state, 'previous_state', OLD.state,
				'settled', json(CASE WHEN NEW.state IN `+settledStates+` THEN 'true' ELSE 'false' END),
				'authority_incarnation', authority_incarnation, 'at', NEW.updated_at),
			'pending', 0, `+fmt.Sprint(callbackAttempts)+`, `+dueAtOnce+`,
			COALESCE(strftime('%Y-%m-%dT%H:%M:%S', NEW.updated_at, '+1 day') || '.000000000Z', `+noEnd+`), '', NEW.updated_at, NEW.updated_at
		FROM run_awakeables WHERE `+ofThisLife+` AND `+worthTelling+`
		ON CONFLICT (id) DO NOTHING;
		UPDATE run_awakeables SET fired = fired + (`+worthTelling+`), waited = max(waited, `+worthTelling+`),
			state = CASE WHEN NEW.state IN `+settledStates+` THEN 'done' ELSE state END, updated_at = NEW.updated_at
		WHERE `+ofThisLife+`;
	END`)
}

// v22PostgresMigrations returns the statements of migration v22 for PostgreSQL. A
// notification is sent only for a run that somebody waits for, because commits with
// one wait for each other.
func v22PostgresMigrations() []string {
	return append(v22Tables(), `CREATE OR REPLACE FUNCTION seigo_awaken() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
	a run_awakeables;
	event_id TEXT;
	until TEXT;
	tell BOOLEAN;
BEGIN
	IF NOT EXISTS (SELECT 1 FROM run_awakeables w WHERE w.run_id = NEW.id) THEN
		RETURN NULL;
	END IF;
	PERFORM pg_notify('`+runChannel+`', left(NEW.id, 1000));
	SELECT * INTO a FROM run_awakeables WHERE `+ofThisLife+` FOR UPDATE;
	IF NOT FOUND THEN
		RETURN NULL;
	END IF;
	SELECT `+worthTelling+` INTO tell FROM (SELECT a.callback_url, a.waited) w;
	IF tell THEN
		a.fired := a.fired + 1;
		a.waited := 1;
		event_id := 'cb:' || a.run_id || ':' || a.authority_incarnation || ':' || a.fired;
		BEGIN
			until := to_char(NEW.updated_at::timestamptz AT TIME ZONE 'UTC' + interval '1 day', 'YYYY-MM-DD"T"HH24:MI:SS') || '.000000000Z';
		EXCEPTION WHEN data_exception THEN
			until := `+noEnd+`;
		END;
		`+callbackInsert+`
		VALUES (event_id, event_id, '`+CallbackRunChanged+`', a.callback_url, '`+CallbackFormat+`',
			json_build_object('id', event_id, 'kind', '`+CallbackRunChanged+`', 'run_id', NEW.id, 'tenant_id', NEW.tenant_id,
				'state', NEW.state, 'previous_state', OLD.state, 'settled', NEW.state IN `+settledStates+`,
				'authority_incarnation', a.authority_incarnation, 'at', NEW.updated_at)::text,
			'pending', 0, `+fmt.Sprint(callbackAttempts)+`, `+dueAtOnce+`, until, '', NEW.updated_at, NEW.updated_at)
		ON CONFLICT (id) DO NOTHING;
	END IF;
	UPDATE run_awakeables w SET fired = a.fired, waited = a.waited, updated_at = NEW.updated_at,
		state = CASE WHEN NEW.state IN `+settledStates+` THEN 'done' ELSE w.state END
	WHERE w.run_id = a.run_id AND w.authority_incarnation = a.authority_incarnation;
	RETURN NULL;
END $$`,
		`CREATE TRIGGER seigo_awaken AFTER UPDATE OF state ON runs FOR EACH ROW WHEN (OLD.state <> NEW.state) EXECUTE FUNCTION seigo_awaken()`)
}

// Awakeable asks for word of a run. Without a URL it only wakes those who wait at a
// server.
type Awakeable struct {
	RunID       string
	CallbackURL string `json:"-"` // can have a secret in its path
	Now         string // like RunRecord.UpdatedAt
}

const registerAwakeable = `
	INSERT INTO run_awakeables AS a (run_id, authority_incarnation, tenant_id, principal_id, callback_url, waited, created_at, updated_at)
	SELECT r.id, ` + currentLife + `, r.tenant_id, r.principal_id, $2, $3, $4, $4 FROM runs r
	WHERE r.id = $1 AND r.state NOT IN ` + settledStates + `
	ON CONFLICT (run_id, authority_incarnation) DO UPDATE SET waited = 1, updated_at = excluded.updated_at,
		callback_url = CASE WHEN excluded.callback_url <> '' THEN excluded.callback_url ELSE a.callback_url END
	WHERE a.state = 'armed'`

// insertAwakeable registers the callback of a new run in its transaction. The caller
// is told by the answer to the call itself, until that says to wait.
func insertAwakeable(ctx context.Context, tx shadowTx, r RunRecord) error {
	if r.CallbackURL == "" {
		return nil
	}
	if _, err := tx.exec(ctx, registerAwakeable, r.ID, r.CallbackURL, 0, r.CreatedAt); err != nil {
		return fmt.Errorf("register the callback of run %s: %w", r.ID, err)
	}
	return nil
}

// armAwakeable registers a and returns the state of the run. lock keeps the run as it
// is until the transaction ends. A change is therefore in the state that is returned,
// or it comes later and finds the row: none is lost in between.
func armAwakeable(ctx context.Context, tx shadowTx, a Awakeable, lock string) (state string, err error) {
	if err := tx.query(ctx, `SELECT state FROM runs WHERE id = $1`+lock, func(scan func(...any) error) error { return scan(&state) }, a.RunID); err != nil {
		return "", err
	}
	if state == "" {
		return "", ErrNotFound
	}
	_, err = tx.exec(ctx, registerAwakeable, a.RunID, a.CallbackURL, 1, a.Now)
	return state, err
}

// RegisterAwakeable implements Backend.
func (s *Store) RegisterAwakeable(ctx context.Context, a Awakeable) (state string, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) (err error) {
		state, err = armAwakeable(ctx, tx, a, "")
		return err
	})
	return state, err
}

// RegisterAwakeable implements Backend on PostgreSQL.
func (p *PostgresStore) RegisterAwakeable(ctx context.Context, a Awakeable) (state string, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) (err error) {
		state, err = armAwakeable(ctx, tx, a, " FOR SHARE")
		return err
	})
	return state, err
}

func runStates(ctx context.Context, tx shadowTx, ids []string) (map[string]string, error) {
	states := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return states, nil
	}
	var args sqlArgs
	places := make([]string, len(ids))
	for i, id := range ids {
		places[i] = args.add(id)
	}
	err := tx.query(ctx, `SELECT id, state FROM runs WHERE id IN (`+strings.Join(places, `, `)+`)`, func(scan func(...any) error) error {
		var id, state string
		err := scan(&id, &state)
		states[id] = state
		return err
	}, args...)
	return states, err
}

// RunStates implements Backend.
func (s *Store) RunStates(ctx context.Context, ids []string) (states map[string]string, err error) {
	err = retryBusy(ctx, func() error {
		states, err = runStates(ctx, sqliteShadowTx{s.rdb}, ids)
		return err
	})
	return states, err
}

// RunStates implements Backend on PostgreSQL.
func (p *PostgresStore) RunStates(ctx context.Context, ids []string) (map[string]string, error) {
	return runStates(ctx, pgShadowTx{p.pool}, ids)
}

// retireAwakeables marks the awakeables of older incarnations stale, with one last
// callback for those that have a URL, and drops the finished ones after a while.
func retireAwakeables(ctx context.Context, tx shadowTx, now time.Time, lock string) (stale int, err error) {
	type old struct {
		runID, tenant, url, state string
		life, fired               int64
		again                     bool // the caller has registered in this incarnation already
	}
	var rows []old
	if err := tx.query(ctx, `SELECT a.run_id, a.authority_incarnation, a.tenant_id, a.callback_url, a.fired, r.state,
			(SELECT COUNT(*) FROM run_awakeables n WHERE n.run_id = a.run_id AND n.callback_url <> '' AND n.authority_incarnation = `+currentLife+`)
		FROM run_awakeables a JOIN runs r ON r.id = a.run_id
		WHERE a.state = 'armed' AND a.authority_incarnation <> `+currentLife+`
		ORDER BY a.run_id, a.authority_incarnation LIMIT $1`+lock, func(scan func(...any) error) error {
		var o old
		var again int
		err := scan(&o.runID, &o.life, &o.tenant, &o.url, &o.fired, &o.state, &again)
		o.again = again > 0
		rows = append(rows, o)
		return err
	}, awakeableBatch); err != nil {
		return 0, err
	}
	at := now.UTC().Format(createdAtFormat)
	for _, o := range rows {
		if _, err := tx.exec(ctx, `UPDATE run_awakeables SET state = 'stale', updated_at = $1 WHERE run_id = $2 AND authority_incarnation = $3`, at, o.runID, o.life); err != nil {
			return 0, err
		}
		if o.url == "" || o.again {
			continue
		}
		id := fmt.Sprintf("cb:%s:%d:%d", o.runID, o.life, o.fired+1)
		body, err := json.Marshal(Callback{ID: id, Kind: CallbackStale, RunID: o.runID, TenantID: o.tenant, State: o.state, Settled: IsTerminal(o.state), AuthorityIncarnation: o.life, At: at})
		if err != nil {
			return 0, err
		}
		if _, err := tx.exec(ctx, callbackInsert+`VALUES ($1, $1, $2, $3, $4, $5, 'pending', 0, $6, `+dueAtOnce+`, $7, '', $8, $8) ON CONFLICT (id) DO NOTHING`,
			id, CallbackStale, o.url, CallbackFormat, string(body), callbackAttempts, now.UTC().Add(awakeableKeep).Format(fixedTimeLayout), at); err != nil {
			return 0, err
		}
	}
	_, err = tx.exec(ctx, `DELETE FROM run_awakeables WHERE state <> 'armed' AND updated_at < $1`, now.UTC().Add(-awakeableKeep).Format(createdAtFormat))
	return len(rows), err
}

// Callback is the body of a callback.
type Callback struct {
	// ID stays the same when the callback is sent again.
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	RunID    string `json:"run_id"`
	TenantID string `json:"tenant_id"`
	State    string `json:"state"`
	// PreviousState is only there for CallbackRunChanged.
	PreviousState        string `json:"previous_state,omitempty"`
	Settled              bool   `json:"settled"` // the state is final
	AuthorityIncarnation int64  `json:"authority_incarnation"`
	At                   string `json:"at"`
}

func awakeableWork(ctx context.Context, tx shadowTx, now time.Time) (retire, callbacks bool, err error) {
	err = tx.query(ctx, `SELECT EXISTS (SELECT 1 FROM run_awakeables WHERE state = 'armed' AND authority_incarnation <> `+currentLife+`)
			OR EXISTS (SELECT 1 FROM run_awakeables WHERE state <> 'armed' AND updated_at < $1),
		EXISTS (SELECT 1 FROM webhook_outbox WHERE status = 'pending' AND format = '`+CallbackFormat+`' AND next_attempt_at <= $2)`,
		func(scan func(...any) error) error { return scan(&retire, &callbacks) },
		now.UTC().Add(-awakeableKeep).Format(createdAtFormat), now.UTC().Format(fixedTimeLayout))
	return retire, callbacks, err
}

// AwakeableWork implements RelationalStore.
func (s *Store) AwakeableWork(ctx context.Context, now time.Time) (retire, callbacks bool, err error) {
	err = retryBusy(ctx, func() error {
		retire, callbacks, err = awakeableWork(ctx, sqliteShadowTx{s.rdb}, now)
		return err
	})
	return retire, callbacks, err
}

// AwakeableWork implements RelationalStore on PostgreSQL.
func (p *PostgresStore) AwakeableWork(ctx context.Context, now time.Time) (retire, callbacks bool, err error) {
	return awakeableWork(ctx, pgShadowTx{p.pool}, now)
}

// RetireAwakeables implements RelationalStore.
func (s *Store) RetireAwakeables(ctx context.Context, now time.Time) (stale int, err error) {
	err = s.shadowWrite(ctx, func(tx shadowTx) (err error) {
		stale, err = retireAwakeables(ctx, tx, now, "")
		return err
	})
	return stale, err
}

// RetireAwakeables implements RelationalStore on PostgreSQL.
func (p *PostgresStore) RetireAwakeables(ctx context.Context, now time.Time) (stale int, err error) {
	err = p.shadowWrite(ctx, func(tx shadowTx) (err error) {
		stale, err = retireAwakeables(ctx, tx, now, " FOR UPDATE OF a SKIP LOCKED")
		return err
	})
	return stale, err
}

// runChannel is where PostgreSQL tells servers that a run changed for which somebody
// waits. Whoever can connect to the database can read the ID of the run.
const runChannel = "seigo_runs"

// ListenRuns calls ready once it hears everything, and then changed for each run that
// changes, until ctx ends or the connection breaks. What changed before ready must be
// read. The connection is not one of the pool.
func (p *PostgresStore) ListenRuns(ctx context.Context, ready func(), changed func(runID string)) error {
	return p.listen(ctx, runChannel, ready, changed)
}

func (p *PostgresStore) listen(ctx context.Context, channel string, ready func(), heard func(payload string)) error {
	conn, err := pgx.ConnectConfig(ctx, p.pool.Config().ConnConfig)
	if err != nil {
		return err
	}
	defer func() {
		closing, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = conn.Close(closing)
	}()
	if _, err := conn.Exec(ctx, `LISTEN `+channel); err != nil {
		return err
	}
	ready()
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		heard(n.Payload)
	}
}
