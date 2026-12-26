package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/sheringfords/seigo/internal/proof"
)

// Edges and origin indexes deliberately outlive evicted entries. Missing
// sources must never turn a derived summary back into live context.
func v13Migrations(postgres bool) []string {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS memory_derivations (child TEXT NOT NULL, parent TEXT NOT NULL, PRIMARY KEY(child,parent))`,
		`CREATE INDEX IF NOT EXISTS idx_memory_derivations_parent ON memory_derivations(parent,child)`,
		`CREATE TABLE IF NOT EXISTS memory_origins (entry_id TEXT NOT NULL, tenant_id TEXT NOT NULL, origin TEXT NOT NULL, PRIMARY KEY(entry_id,origin))`,
		`CREATE INDEX IF NOT EXISTS idx_memory_origins_source ON memory_origins(tenant_id,origin,entry_id)`,
		`CREATE TABLE IF NOT EXISTS memory_revocations (tenant_id TEXT NOT NULL, origin TEXT NOT NULL, event_json TEXT NOT NULL, PRIMARY KEY(tenant_id,origin))`,
		`CREATE TABLE IF NOT EXISTS memory_reads (tenant_id TEXT NOT NULL, principal TEXT NOT NULL, session_id TEXT NOT NULL, memory_id TEXT NOT NULL, first_read_at TEXT NOT NULL, PRIMARY KEY(tenant_id,principal,session_id,memory_id))`,
		`CREATE INDEX IF NOT EXISTS idx_memory_reads_entry ON memory_reads(tenant_id,memory_id,session_id)`,
	}
	if postgres {
		stmts = append(stmts, `INSERT INTO memory_derivations(child,parent) SELECT id, jsonb_array_elements_text(COALESCE(NULLIF(meta_json,'')::jsonb->'derived_from','[]'::jsonb)) FROM memory_entries ON CONFLICT DO NOTHING`,
			`INSERT INTO memory_origins(entry_id,tenant_id,origin) SELECT id,tenant_id,jsonb_array_elements_text(COALESCE(NULLIF(meta_json,'')::jsonb->'origins','[]'::jsonb)) FROM memory_entries ON CONFLICT DO NOTHING`)
	} else {
		stmts = append(stmts, `INSERT OR IGNORE INTO memory_derivations(child,parent) SELECT m.id,j.value FROM memory_entries m,json_each(COALESCE(NULLIF(m.meta_json,''),'{}'),'$.derived_from') j`,
			`INSERT OR IGNORE INTO memory_origins(entry_id,tenant_id,origin) SELECT m.id,m.tenant_id,j.value FROM memory_entries m,json_each(COALESCE(NULLIF(m.meta_json,''),'{}'),'$.origins') j`)
	}
	if postgres {
		stmts = append(stmts, `INSERT INTO memory_origins(entry_id,tenant_id,origin) SELECT id,tenant_id,COALESCE(NULLIF(NULLIF(meta_json,'')::jsonb->>'origin',''),provenance) FROM memory_entries ON CONFLICT DO NOTHING`)
	} else {
		stmts = append(stmts, `INSERT OR IGNORE INTO memory_origins(entry_id,tenant_id,origin) SELECT id,tenant_id,COALESCE(NULLIF(json_extract(COALESCE(NULLIF(meta_json,''),'{}'),'$.origin'),''),provenance) FROM memory_entries`)
	}
	// Materialize legacy lineage once, across all tenants and principals.
	// Later mutations keep it current within the scope they change.
	q, _ := propagateMemorySQL(allMemory)
	return append(stmts, q)
}

type memoryMeta struct {
	Tenant      string   `json:"tenant"`
	Origin      string   `json:"origin"`
	Origins     []string `json:"origins"`
	DerivedFrom []string `json:"derived_from"`
}
type memorySQL struct {
	pg      bool
	exec    func(string, ...any) error
	count   func(string, ...any) (int, error)
	strings func(string, ...any) ([][]string, error)
}

func sqliteMemorySQL(ctx context.Context, c *sql.Conn) memorySQL {
	return memorySQL{
		exec:  func(q string, a ...any) error { _, err := c.ExecContext(ctx, q, a...); return err },
		count: func(q string, a ...any) (n int, err error) { err = c.QueryRowContext(ctx, q, a...).Scan(&n); return },
		strings: func(q string, a ...any) ([][]string, error) {
			rows, err := c.QueryContext(ctx, q, a...)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			cols, err := rows.Columns()
			if err != nil {
				return nil, err
			}
			var out [][]string
			for rows.Next() {
				v := make([]string, len(cols))
				ptr := make([]any, len(v))
				for i := range v {
					ptr[i] = &v[i]
				}
				if err := rows.Scan(ptr...); err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			return out, rows.Err()
		},
	}
}
func pgPlaceholders(q string) string {
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
func pgMemorySQL(ctx context.Context, tx pgx.Tx) memorySQL {
	return memorySQL{
		pg:   true,
		exec: func(q string, a ...any) error { _, err := tx.Exec(ctx, pgPlaceholders(q), a...); return err },
		count: func(q string, a ...any) (n int, err error) {
			err = tx.QueryRow(ctx, pgPlaceholders(q), a...).Scan(&n)
			return
		},
		strings: func(q string, a ...any) ([][]string, error) {
			rows, err := tx.Query(ctx, pgPlaceholders(q), a...)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			var out [][]string
			for rows.Next() {
				v := make([]string, len(rows.FieldDescriptions()))
				ptr := make([]any, len(v))
				for i := range v {
					ptr[i] = &v[i]
				}
				if err := rows.Scan(ptr...); err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			return out, rows.Err()
		},
	}
}

// PostgreSQL memory locks form a hierarchy taken in a fixed order (global,
// tenant, principal), so they cannot deadlock. Derivation edges never cross a
// tenant or principal, and per-principal eviction stays inside one principal,
// so writers for different principals run in parallel. Source revocation and
// rollback fences lock one tenant. Pruning, import and unscoped quarantine
// lock everything. Read-set recording holds only shared locks: it waits for a
// revocation or fence in its tenant but never for another reader or writer.
const (
	memoryLockGlobal      = 7365696713
	memoryLockTenantClass = 736569671
)

type memoryLock struct {
	global          bool // exclusive over all memory
	tenant          *string
	tenantExclusive bool
	principal       *string
}

func lockAllMemory() memoryLock { return memoryLock{global: true} }
func lockMemoryTenant(t string) memoryLock {
	t = normalizeMemoryTenant(t)
	return memoryLock{tenant: &t, tenantExclusive: true}
}
func lockMemoryPrincipal(t, p string) memoryLock {
	t = normalizeMemoryTenant(t)
	return memoryLock{tenant: &t, principal: &p}
}
func lockMemoryReads(t string) memoryLock {
	t = normalizeMemoryTenant(t)
	return memoryLock{tenant: &t}
}

func (l memoryLock) acquire(ctx context.Context, tx pgx.Tx) error {
	if l.global {
		_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(memoryLockGlobal))
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, int64(memoryLockGlobal)); err != nil {
		return err
	}
	if l.tenant != nil {
		fn := "pg_advisory_xact_lock_shared"
		if l.tenantExclusive {
			fn = "pg_advisory_xact_lock"
		}
		if _, err := tx.Exec(ctx, `SELECT `+fn+`($1::int4, hashtext($2))`, int32(memoryLockTenantClass), *l.tenant); err != nil {
			return err
		}
	}
	if l.principal != nil {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('memory:' || $1))`, *l.principal); err != nil {
			return err
		}
	}
	return nil
}

func indexMemory(db memorySQL, r MemoryEntryRow) error {
	n, err := db.count(`SELECT COUNT(*) FROM memory_origins WHERE entry_id=?`, r.ID)
	if err != nil {
		return err
	}
	if n > 0 {
		return ErrMemoryEntryExists
	}
	var meta memoryMeta
	if r.MetaJSON != "" {
		if err := json.Unmarshal([]byte(r.MetaJSON), &meta); err != nil {
			return err
		}
	}
	if len(meta.Origins) == 0 {
		origin := meta.Origin
		if origin == "" {
			origin = r.Provenance
		}
		meta.Origins = []string{origin}
	}
	for _, origin := range meta.Origins {
		if !r.Grounded {
			n, err := db.count(`SELECT COUNT(*) FROM memory_revocations WHERE tenant_id=? AND origin=?`, meta.Tenant, origin)
			if err != nil {
				return err
			}
			if n > 0 {
				return ErrMemoryRolledBack
			}
		}
		if err := db.exec(`INSERT INTO memory_origins(entry_id,tenant_id,origin) VALUES(?,?,?) ON CONFLICT DO NOTHING`, r.ID, meta.Tenant, origin); err != nil {
			return err
		}
	}
	for _, parent := range meta.DerivedFrom {
		if parent == r.ID {
			return ErrMemoryRolledBack
		}
		n, err := db.count(`SELECT COUNT(*) FROM memory_entries WHERE id=? AND principal=? AND tenant_id=? AND quarantined=0`, parent, r.Principal, meta.Tenant)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrMemoryRolledBack
		}
		if err := db.exec(`INSERT INTO memory_derivations(child,parent) VALUES(?,?) ON CONFLICT DO NOTHING`, r.ID, parent); err != nil {
			return err
		}
	}
	return nil
}

// memoryScope limits lineage propagation to the rows a mutation can change.
type memoryScope struct{ column, value string }

var allMemory = memoryScope{}

func principalMemory(p string) memoryScope { return memoryScope{"principal", p} }
func tenantMemory(t string) memoryScope    { return memoryScope{"tenant_id", t} }

// invalidMemoryCTE lists live entries whose lineage reaches a quarantined or
// missing ancestor. It starts from live children of such ancestors and walks
// only live descendants, so its cost follows the live frontier and not the
// quarantined history. A live descendant of a quarantined entry deeper in the
// chain is itself a live child of a quarantined or missing parent, so nothing
// is lost. filter is an SQL fragment over the seed child c. UNION, rather than
// UNION ALL, terminates even on corrupt cyclic legacy data.
func invalidMemoryCTE(filter string) string {
	return `WITH RECURSIVE invalid(id) AS (
 SELECT d.child FROM memory_derivations d JOIN memory_entries c ON c.id=d.child AND c.quarantined=0` + filter + `
  LEFT JOIN memory_entries p ON p.id=d.parent WHERE p.id IS NULL OR p.quarantined=1
 UNION SELECT d.child FROM memory_derivations d JOIN invalid i ON i.id=d.parent JOIN memory_entries c ON c.id=d.child AND c.quarantined=0
 ) `
}

// propagateMemorySQL quarantines invalid entries in scope. It never rewrites a
// row that is already quarantined.
func propagateMemorySQL(sc memoryScope) (string, []any) {
	if sc.column == "" {
		return invalidMemoryCTE("") + `UPDATE memory_entries SET quarantined=1 WHERE grounded=0 AND quarantined=0 AND id IN (SELECT id FROM invalid)`, nil
	}
	return invalidMemoryCTE(" AND c."+sc.column+"=?") + `UPDATE memory_entries SET quarantined=1 WHERE grounded=0 AND quarantined=0 AND ` + sc.column + `=? AND id IN (SELECT id FROM invalid)`, []any{sc.value, sc.value}
}

func propagateMemory(db memorySQL, sc memoryScope) error {
	q, args := propagateMemorySQL(sc)
	return db.exec(q, args...)
}

// MemoryInfluence is evidence of a read, not proof that a later effect used it.
type MemoryInfluence struct {
	Principal   string   `json:"principal"`
	SessionID   string   `json:"session_id"`
	MemoryID    string   `json:"memory_id"`
	FirstReadAt string   `json:"first_read_at"`
	RunIDs      []string `json:"run_ids"`
}
type MemoryAuditStore interface {
	RevokeMemoryOrigin(context.Context, string, string, *proof.Identity, string, string) (proof.Event, error)
	RecordMemoryRead(context.Context, string, string, string, []string, string) error
	MemoryInfluence(context.Context, string, string) ([]MemoryInfluence, error)
}

func revokeMemory(db memorySQL, tenant, origin string, id *proof.Identity, actor, now string) (proof.Event, error) {
	rows, err := db.strings(`SELECT event_json FROM memory_revocations WHERE tenant_id=? AND origin=?`, tenant, origin)
	if err != nil {
		return proof.Event{}, err
	}
	if len(rows) > 0 {
		var ev proof.Event
		err := json.Unmarshal([]byte(rows[0][0]), &ev)
		return ev, err
	}
	if id == nil {
		return proof.Event{}, errors.New("source revocation requires signing identity")
	}
	if err := db.exec(sourceDescendants+`UPDATE memory_entries SET quarantined=1 WHERE grounded=0 AND tenant_id=? AND id IN(SELECT id FROM affected)`, tenant, origin, tenant); err != nil {
		return proof.Event{}, err
	}
	if err := propagateMemory(db, tenantMemory(tenant)); err != nil {
		return proof.Event{}, err
	}
	ids, err := db.strings(sourceDescendants+`SELECT id FROM memory_entries WHERE tenant_id=? AND quarantined=1 AND id IN(SELECT id FROM affected) ORDER BY id`, tenant, origin, tenant)
	if err != nil {
		return proof.Event{}, err
	}
	flatIDs := []string{}
	for _, row := range ids {
		flatIDs = append(flatIDs, row[0])
	}
	ev, err := id.SignEvent(proof.Event{Seq: 1, RunID: "memory-origin:" + tenant + ":" + origin, EventType: "memory_revoked", Actor: actor, TimestampUTC: now, Summary: "Memory source revoked", Details: map[string]any{"tenant": tenant, "origin": origin, "memory_ids": flatIDs}})
	if err != nil {
		return ev, err
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return ev, err
	}
	err = db.exec(`INSERT INTO memory_revocations(tenant_id,origin,event_json) VALUES(?,?,?)`, tenant, origin, string(raw))
	return ev, err
}

// recordMemoryRead does not propagate: every mutation materializes lineage in
// its own transaction, so quarantined=0 is current for each id read.
func recordMemoryRead(db memorySQL, tenant, principal, session string, ids []string, now string) error {
	var err error
	now, err = fixedTime(now)
	if err != nil {
		return err
	}
	for _, id := range ids {
		n, err := db.count(`SELECT COUNT(*) FROM memory_entries WHERE id=? AND tenant_id=? AND quarantined=0`, id, tenant)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrMemoryRolledBack
		}
		if err := db.exec(`INSERT INTO memory_reads(tenant_id,principal,session_id,memory_id,first_read_at) VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING`, tenant, principal, session, id, now); err != nil {
			return err
		}
	}
	return nil
}

const sourceDescendants = `WITH RECURSIVE affected(id) AS (
 SELECT entry_id FROM memory_origins WHERE tenant_id=? AND origin=?
 UNION SELECT d.child FROM memory_derivations d JOIN affected a ON a.id=d.parent
 ) `

// influenceSessionBatch bounds the bind parameters of one runs query.
const influenceSessionBatch = 200

// memoryInfluence loads only the runs of sessions that read an affected entry,
// and decodes each of them once.
func memoryInfluence(db memorySQL, tenant, origin string) ([]MemoryInfluence, error) {
	rows, err := db.strings(sourceDescendants+`SELECT r.principal,r.session_id,r.memory_id,r.first_read_at FROM memory_reads r WHERE r.tenant_id=? AND r.memory_id IN(SELECT id FROM affected) ORDER BY r.session_id,r.memory_id`, tenant, origin, tenant)
	if err != nil {
		return nil, err
	}
	runTenant := tenant
	if runTenant == "" {
		runTenant = "default"
	}
	sessionExpr := `json_extract(input_json,'$._guard_session_id')`
	if db.pg {
		sessionExpr = `(input_json::jsonb->>'_guard_session_id')`
	}
	type runInfo struct {
		id, principal string
		at            time.Time
	}
	bySession := map[string][]runInfo{}
	var sessions []string
	for _, r := range rows {
		if _, ok := bySession[r[1]]; !ok {
			bySession[r[1]] = nil
			sessions = append(sessions, r[1])
		}
	}
	for len(sessions) > 0 {
		batch := sessions[:min(len(sessions), influenceSessionBatch)]
		sessions = sessions[len(batch):]
		args := []any{runTenant}
		for _, sess := range batch {
			args = append(args, sess)
		}
		runs, err := db.strings(`SELECT id,principal_id,input_json,created_at FROM runs WHERE tenant_id=? AND `+sessionExpr+` IN (?`+strings.Repeat(",?", len(batch)-1)+`) ORDER BY created_at,id`, args...)
		if err != nil {
			return nil, err
		}
		for _, run := range runs {
			var inputs map[string]string
			if err := json.Unmarshal([]byte(run[2]), &inputs); err != nil {
				return nil, err
			}
			principal := run[1]
			if principal == "" {
				principal = inputs["_seigo_submitter"]
			}
			at, err := time.Parse(time.RFC3339Nano, run[3])
			if err != nil {
				return nil, err
			}
			sess := inputs["_guard_session_id"]
			bySession[sess] = append(bySession[sess], runInfo{run[0], principal, at})
		}
	}
	out := []MemoryInfluence{}
	for _, r := range rows {
		read := MemoryInfluence{Principal: r[0], SessionID: r[1], MemoryID: r[2], FirstReadAt: r[3], RunIDs: []string{}}
		readTime, err := time.Parse(time.RFC3339Nano, r[3])
		if err != nil {
			return nil, err
		}
		for _, run := range bySession[read.SessionID] {
			if run.principal == read.Principal && !run.at.Before(readTime) {
				read.RunIDs = append(read.RunIDs, run.id)
			}
		}
		out = append(out, read)
	}
	return out, nil
}

func (s *Store) RevokeMemoryOrigin(ctx context.Context, tenant, origin string, id *proof.Identity, actor, now string) (ev proof.Event, err error) {
	err = s.withImmediateTx(ctx, func(c *sql.Conn) error {
		var e error
		ev, e = revokeMemory(sqliteMemorySQL(ctx, c), tenant, origin, id, actor, now)
		return e
	})
	return
}
func (p *PostgresStore) RevokeMemoryOrigin(ctx context.Context, tenant, origin string, id *proof.Identity, actor, now string) (ev proof.Event, err error) {
	err = p.memoryTransaction(ctx, lockMemoryTenant(tenant), func(db memorySQL) error {
		var e error
		ev, e = revokeMemory(db, tenant, origin, id, actor, now)
		return e
	})
	return
}
func (s *Store) RecordMemoryRead(ctx context.Context, tenant, principal, session string, ids []string, now string) error {
	return s.withImmediateTx(ctx, func(c *sql.Conn) error {
		return recordMemoryRead(sqliteMemorySQL(ctx, c), tenant, principal, session, ids, now)
	})
}
func (p *PostgresStore) RecordMemoryRead(ctx context.Context, tenant, principal, session string, ids []string, now string) error {
	return p.memoryTransaction(ctx, lockMemoryReads(tenant), func(db memorySQL) error {
		return recordMemoryRead(db, tenant, principal, session, ids, now)
	})
}

// MemoryInfluence is a read-only report. It takes no write lock and uses one
// read snapshot, so it never stalls memory traffic.
func (s *Store) MemoryInfluence(ctx context.Context, tenant, origin string) ([]MemoryInfluence, error) {
	c, err := s.rdb.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	if _, err := c.ExecContext(ctx, "BEGIN"); err != nil {
		return nil, err
	}
	defer func() { _, _ = c.ExecContext(context.Background(), "ROLLBACK") }()
	return memoryInfluence(sqliteMemorySQL(ctx, c), tenant, origin)
}
func (p *PostgresStore) MemoryInfluence(ctx context.Context, tenant, origin string) ([]MemoryInfluence, error) {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return memoryInfluence(pgMemorySQL(ctx, tx), tenant, origin)
}
func (p *PostgresStore) memoryTransaction(ctx context.Context, lock memoryLock, fn func(memorySQL) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := lock.acquire(ctx, tx); err != nil {
		return err
	}
	if err := fn(pgMemorySQL(ctx, tx)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func indexImportedMemory(db memorySQL) error {
	rows, err := db.strings(`SELECT id,meta_json,tenant_id,provenance FROM memory_entries`)
	if err != nil {
		return err
	}
	for _, row := range rows {
		var meta memoryMeta
		if row[1] != "" {
			if err := json.Unmarshal([]byte(row[1]), &meta); err != nil {
				return err
			}
		}
		origins := meta.Origins
		if len(origins) == 0 {
			origin := meta.Origin
			if origin == "" {
				origin = row[3]
			}
			origins = []string{origin}
		}
		for _, origin := range origins {
			if err := db.exec(`INSERT INTO memory_origins(entry_id,tenant_id,origin) VALUES(?,?,?) ON CONFLICT DO NOTHING`, row[0], row[2], origin); err != nil {
				return err
			}
		}
		for _, parent := range meta.DerivedFrom {
			if err := db.exec(`INSERT INTO memory_derivations(child,parent) VALUES(?,?) ON CONFLICT DO NOTHING`, row[0], parent); err != nil {
				return err
			}
		}
	}
	if err := db.exec(`UPDATE memory_entries SET quarantined=1 WHERE grounded=0 AND id IN(SELECT o.entry_id FROM memory_origins o JOIN memory_revocations r ON r.tenant_id=o.tenant_id AND r.origin=o.origin)`); err != nil {
		return err
	}
	return propagateMemory(db, allMemory)
}
