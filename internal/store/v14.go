package store

import (
	"context"
	"errors"
)

// Migration v14: the mode of a rule (observe or enforce), and how well each rule
// does: what it caught, and which catches a steward called wrong.

// V14MigrationsSQL returns the statements of migration v14, the same for both
// databases. Rules that exist keep refusing what they match.
func V14MigrationsSQL() []string {
	return []string{
		`ALTER TABLE shadow_rules ADD COLUMN mode TEXT NOT NULL DEFAULT 'enforce'`,
		`ALTER TABLE shadow_rules ADD COLUMN mode_by TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE shadow_rules ADD COLUMN mode_at TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS shadow_rule_catches (
			tenant_id TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			id TEXT NOT NULL,
			app TEXT NOT NULL,
			mode TEXT NOT NULL,
			surface TEXT NOT NULL,
			principal TEXT NOT NULL,
			caught_at TEXT NOT NULL,
			false_by TEXT NOT NULL DEFAULT '',
			false_at TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (tenant_id, rule_id, id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_shadow_rule_catches_age ON shadow_rule_catches(tenant_id, rule_id, caught_at)`,
		`CREATE TABLE IF NOT EXISTS shadow_rule_stats (
			tenant_id TEXT NOT NULL,
			rule_id TEXT NOT NULL,
			app TEXT NOT NULL,
			blocked BIGINT NOT NULL DEFAULT 0,
			observed BIGINT NOT NULL DEFAULT 0,
			false_rejects BIGINT NOT NULL DEFAULT 0,
			last_caught_at TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (tenant_id, rule_id)
		)`,
	}
}

// RuleCatch is one thing that a rule matched. ID names it: a run, a session or
// a read. While the row is kept, a rule catches it once, whatever the number of
// attempts.
type RuleCatch struct {
	Tenant    string `json:"-"`
	App       string `json:"app"`
	RuleID    string `json:"rule_id"`
	ID        string `json:"id"`
	Mode      string `json:"mode"` // enforce: it was refused; observe: it was not
	Surface   string `json:"surface"`
	Principal string `json:"principal,omitempty"`
	CaughtAt  string `json:"caught_at"`
	// FalseBy is the steward who said that the rule should not have matched.
	FalseBy string `json:"false_reject_by,omitempty"`
	FalseAt string `json:"false_reject_at,omitempty"`
}

// RuleStats are the counters of one rule.
type RuleStats struct {
	RuleID       string `json:"-"`
	Blocked      int64  `json:"blocked"`
	Observed     int64  `json:"observed"`
	CatchCount   int64  `json:"catch_count"` // blocked and observed
	FalseRejects int64  `json:"false_reject_count"`
	LastCaughtAt string `json:"last_caught_at,omitempty"`
}

// RuleStore keeps the modes and the counters of rules. Both backends have it.
type RuleStore interface {
	// ListActiveShadowRules returns the rules of all apps of a tenant that are
	// not retired, in ID order.
	ListActiveShadowRules(ctx context.Context, tenant string) ([]ShadowRecord, error)
	// SetShadowRuleMode changes the mode of a rule that is not retired.
	SetShadowRuleMode(ctx context.Context, tenant, id, mode, by, at string) (bool, error)
	// RecordRuleCatch stores a catch and counts it in one transaction. One that
	// is known is not counted again, except that a refusal replaces an
	// observation. At most keep catches of the rule stay; the oldest go first.
	// One that is gone is not known any more: it counts again if it comes back.
	RecordRuleCatch(ctx context.Context, c RuleCatch, keep int) error
	// ListRuleCatches returns the newest catches of a rule first.
	ListRuleCatches(ctx context.Context, tenant, rule string, limit int) ([]RuleCatch, error)
	// MarkRuleFalseReject records that a catch was wrong and counts it once. It
	// returns ErrNotFound for a catch that is not stored, or not any more.
	MarkRuleFalseReject(ctx context.Context, tenant, rule, id, by, at string) (bool, error)
	ListRuleStats(ctx context.Context, tenant, app string) ([]RuleStats, error)
}

const (
	// lockStats comes first in every write, so that two writers of one rule wait
	// for each other here and nowhere else.
	lockStats = `INSERT INTO shadow_rule_stats (tenant_id, rule_id, app) VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id, rule_id) DO UPDATE SET app = shadow_rule_stats.app`
	setRuleMode = `UPDATE shadow_rules SET mode = $3, mode_by = $4, mode_at = $5 WHERE tenant_id = $1 AND id = $2 AND retired_at = ''`
	insertCatch = `INSERT INTO shadow_rule_catches (tenant_id, rule_id, id, app, mode, surface, principal, caught_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING`
	// catchRefused turns an observation into a refusal.
	catchRefused = `UPDATE shadow_rule_catches SET mode = 'enforce', caught_at = $4 WHERE tenant_id = $1 AND rule_id = $2 AND id = $3 AND mode <> 'enforce'`
	countCatch   = `UPDATE shadow_rule_stats SET blocked = blocked + $3, observed = observed + $4, last_caught_at = $5 WHERE tenant_id = $1 AND rule_id = $2`
	dropCatches  = `DELETE FROM shadow_rule_catches WHERE tenant_id = $1 AND rule_id = $2 AND id IN (
		SELECT id FROM (SELECT id, ROW_NUMBER() OVER (ORDER BY caught_at DESC, id) AS place
			FROM shadow_rule_catches WHERE tenant_id = $1 AND rule_id = $2) AS a WHERE place > $3)`
	selectCatches = `SELECT id, app, mode, surface, principal, caught_at, false_by, false_at FROM shadow_rule_catches
		WHERE tenant_id = $1 AND rule_id = $2 ORDER BY caught_at DESC, id LIMIT $3`
	markFalse  = `UPDATE shadow_rule_catches SET false_by = $4, false_at = $5 WHERE tenant_id = $1 AND rule_id = $2 AND id = $3 AND false_at = ''`
	countFalse = `UPDATE shadow_rule_stats SET false_rejects = false_rejects + 1 WHERE tenant_id = $1 AND rule_id = $2`
	ruleStats  = `SELECT rule_id, blocked, observed, false_rejects, last_caught_at FROM shadow_rule_stats WHERE tenant_id = $1 AND app = $2 ORDER BY rule_id`
)

func recordRuleCatch(ctx context.Context, write shadowRunner, c RuleCatch, keep int) error {
	if c.Tenant == "" || c.RuleID == "" || c.ID == "" {
		return errors.New("store: a catch needs a tenant, a rule and an ID")
	}
	return write(ctx, func(tx shadowTx) error {
		blocked, observed := 0, 1
		if c.Mode == "enforce" {
			blocked, observed = 1, 0
		}
		if _, err := tx.exec(ctx, lockStats, c.Tenant, c.RuleID, c.App); err != nil {
			return err
		}
		added, err := tx.exec(ctx, insertCatch, c.Tenant, c.RuleID, c.ID, c.App, c.Mode, c.Surface, c.Principal, c.CaughtAt)
		if err != nil {
			return err
		}
		if added == 0 {
			if blocked == 0 {
				return nil
			}
			changed, err := tx.exec(ctx, catchRefused, c.Tenant, c.RuleID, c.ID, c.CaughtAt)
			if err != nil || changed == 0 {
				return err
			}
			observed = -1
		}
		if _, err := tx.exec(ctx, countCatch, c.Tenant, c.RuleID, blocked, observed, c.CaughtAt); err != nil || added == 0 {
			return err
		}
		_, err = tx.exec(ctx, dropCatches, c.Tenant, c.RuleID, keep)
		return err
	})
}

func listRuleCatches(ctx context.Context, read shadowRunner, tenant, rule string, limit int) ([]RuleCatch, error) {
	var out []RuleCatch
	err := read(ctx, func(tx shadowTx) error {
		out = nil
		return tx.query(ctx, selectCatches, func(scan func(...any) error) error {
			c := RuleCatch{Tenant: tenant, RuleID: rule}
			if err := scan(&c.ID, &c.App, &c.Mode, &c.Surface, &c.Principal, &c.CaughtAt, &c.FalseBy, &c.FalseAt); err != nil {
				return err
			}
			out = append(out, c)
			return nil
		}, tenant, rule, limit)
	})
	return out, err
}

func markRuleFalseReject(ctx context.Context, write shadowRunner, tenant, rule, id, by, at string) (bool, error) {
	marked := false
	err := write(ctx, func(tx shadowTx) error {
		marked = false
		if _, err := tx.exec(ctx, `UPDATE shadow_rule_stats SET false_rejects = false_rejects WHERE tenant_id = $1 AND rule_id = $2`, tenant, rule); err != nil {
			return err
		}
		n, err := tx.exec(ctx, markFalse, tenant, rule, id, by, at)
		if err != nil {
			return err
		}
		if n == 0 {
			known := 0
			if err := tx.query(ctx, `SELECT COUNT(*) FROM shadow_rule_catches WHERE tenant_id = $1 AND rule_id = $2 AND id = $3`,
				func(scan func(...any) error) error { return scan(&known) }, tenant, rule, id); err != nil {
				return err
			}
			if known == 0 {
				return ErrNotFound
			}
			return nil
		}
		marked = true
		_, err = tx.exec(ctx, countFalse, tenant, rule)
		return err
	})
	return marked && err == nil, err
}

func listRuleStats(ctx context.Context, read shadowRunner, tenant, app string) ([]RuleStats, error) {
	var out []RuleStats
	err := read(ctx, func(tx shadowTx) error {
		out = nil
		return tx.query(ctx, ruleStats, func(scan func(...any) error) error {
			var s RuleStats
			if err := scan(&s.RuleID, &s.Blocked, &s.Observed, &s.FalseRejects, &s.LastCaughtAt); err != nil {
				return err
			}
			s.CatchCount = s.Blocked + s.Observed
			out = append(out, s)
			return nil
		}, tenant, app)
	})
	return out, err
}

const activeRules = selectShadowRules + `AND retired_at = '' AND $2 = '' ORDER BY id`

func (s *Store) ListActiveShadowRules(ctx context.Context, tenant string) ([]ShadowRecord, error) {
	return shadowRecords(ctx, s.shadowRead, activeRules, tenant, "")
}
func (s *Store) SetShadowRuleMode(ctx context.Context, tenant, id, mode, by, at string) (bool, error) {
	return shadowExec(ctx, s.shadowWrite, setRuleMode, tenant, id, mode, by, at)
}
func (s *Store) RecordRuleCatch(ctx context.Context, c RuleCatch, keep int) error {
	return recordRuleCatch(ctx, s.shadowWrite, c, keep)
}
func (s *Store) ListRuleCatches(ctx context.Context, tenant, rule string, limit int) ([]RuleCatch, error) {
	return listRuleCatches(ctx, s.shadowRead, tenant, rule, limit)
}
func (s *Store) MarkRuleFalseReject(ctx context.Context, tenant, rule, id, by, at string) (bool, error) {
	return markRuleFalseReject(ctx, s.shadowWrite, tenant, rule, id, by, at)
}
func (s *Store) ListRuleStats(ctx context.Context, tenant, app string) ([]RuleStats, error) {
	return listRuleStats(ctx, s.shadowRead, tenant, app)
}

func (p *PostgresStore) ListActiveShadowRules(ctx context.Context, tenant string) ([]ShadowRecord, error) {
	return shadowRecords(ctx, p.shadowRead, activeRules, tenant, "")
}
func (p *PostgresStore) SetShadowRuleMode(ctx context.Context, tenant, id, mode, by, at string) (bool, error) {
	return shadowExec(ctx, p.shadowWrite, setRuleMode, tenant, id, mode, by, at)
}
func (p *PostgresStore) RecordRuleCatch(ctx context.Context, c RuleCatch, keep int) error {
	return recordRuleCatch(ctx, p.shadowWrite, c, keep)
}
func (p *PostgresStore) ListRuleCatches(ctx context.Context, tenant, rule string, limit int) ([]RuleCatch, error) {
	return listRuleCatches(ctx, p.shadowRead, tenant, rule, limit)
}
func (p *PostgresStore) MarkRuleFalseReject(ctx context.Context, tenant, rule, id, by, at string) (bool, error) {
	return markRuleFalseReject(ctx, p.shadowWrite, tenant, rule, id, by, at)
}
func (p *PostgresStore) ListRuleStats(ctx context.Context, tenant, app string) ([]RuleStats, error) {
	return listRuleStats(ctx, p.shadowRead, tenant, app)
}
