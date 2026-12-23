package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// ShadowConfig configures Shadow Production: isolated rehearsals of code,
// database and external API changes that an operator can promote.
type ShadowConfig struct {
	Apps map[string]ShadowApp `yaml:"apps"`
}

// ShadowApp is one application (or one non-coding agent's workspace). Each
// surface (Repository, Database, API) is optional; at least one is required.
type ShadowApp struct {
	// Tenant owns the app. Callers of other tenants cannot see it. Default "default".
	Tenant string `yaml:"tenant,omitempty"`
	// Stewards are the operator principals allowed to promote. Required:
	// being an operator is not enough.
	Stewards []string `yaml:"stewards"`

	// Repository is the absolute path of the production Git repository and
	// TargetRef the branch that promotion advances (refs/heads/...).
	Repository string `yaml:"repository,omitempty"`
	TargetRef  string `yaml:"target_ref,omitempty"`
	// WriteScopes are the gitfence scopes a session may change
	// (default: repo:<app>, the whole repository).
	WriteScopes []string `yaml:"write_scopes,omitempty"`
	// MigrationsDir holds the *.sql files of the repository. New files are the
	// session's database changes.
	MigrationsDir string `yaml:"migrations_dir,omitempty"`

	Database *ShadowDatabase `yaml:"database,omitempty"`
	API      []ShadowAPI     `yaml:"api,omitempty"`

	// VerifyCommand is an operator-chosen argv, run in the combined code tree
	// (or an empty directory) with SEIGO_SHADOW_DATABASE set. It is required
	// with a repository. It is NOT sandboxed: it runs candidate code as the
	// server's OS user. It runs only when the server was started with
	// --allow-local-shadow-verify and an authenticated operator asks for it.
	VerifyCommand []string `yaml:"verify_command,omitempty"`
	VerifyTimeout string   `yaml:"verify_timeout,omitempty"` // default 5m
}

// ShadowDatabase names the production database that sessions clone.
type ShadowDatabase struct {
	Driver string `yaml:"driver"`            // sqlite or postgres
	Path   string `yaml:"path,omitempty"`    // sqlite: absolute file path
	DSNEnv string `yaml:"dsn_env,omitempty"` // postgres: environment variable holding the DSN
	// PromotionDSNEnv optionally names a second DSN of the same database whose
	// role runs the agent's SQL at promotion. It needs only the rights that
	// migrations need, while DSNEnv must create databases and roles.
	PromotionDSNEnv string `yaml:"promotion_dsn_env,omitempty"`
	// PGBinDir holds pg_dump and pg_restore (default: PATH).
	PGBinDir string `yaml:"pg_bin_dir,omitempty"`
	// AllowDestructive lists tables whose rows or columns a change may remove.
	AllowDestructive []string          `yaml:"allow_destructive,omitempty"`
	Invariants       []ShadowInvariant `yaml:"invariants,omitempty"`
}

// ShadowInvariant is a query with one result value that must equal Equals. It
// is checked in the shadow and again in production before the commit.
type ShadowInvariant struct {
	Name   string `yaml:"name"`
	Query  string `yaml:"query"`
	Equals string `yaml:"equals"`
}

// ShadowAPI lets sessions rehearse calls to a configured target.
type ShadowAPI struct {
	Target string `yaml:"target"`
	// Allow lists "METHOD /path"; a trailing "/*" allows everything below.
	Allow []string `yaml:"allow"`
	// MaxCalls is the most distinct calls one session may promote. Required.
	MaxCalls int `yaml:"max_calls"`
	// SimulateStatus and SimulateBody are the rehearsal's answer (default 200
	// and a generated JSON object). Nothing is sent to the target.
	SimulateStatus int    `yaml:"simulate_status,omitempty"`
	SimulateBody   string `yaml:"simulate_body,omitempty"`
	// Exclusive refuses writes sent straight to /proxy/<target> or
	// /mcp/<target>, so that only a promotion can cause an effect there.
	Exclusive bool `yaml:"exclusive,omitempty"`
}

// TenantID returns the owning tenant.
func (a ShadowApp) TenantID() string {
	if t := strings.TrimSpace(a.Tenant); t != "" {
		return t
	}
	return "default"
}

// VerifyTimeoutDuration parses verify_timeout, defaulting to 5 minutes.
func (a ShadowApp) VerifyTimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(a.VerifyTimeout) == "" {
		return 5 * time.Minute, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.VerifyTimeout))
	if err != nil || d <= 0 || d > time.Hour {
		return 0, fmt.Errorf("invalid verify_timeout %q (want a duration up to 1h)", a.VerifyTimeout)
	}
	return d, nil
}

// ExclusiveTarget reports whether some app reserves the target for promotions.
func (c *ShadowConfig) ExclusiveTarget(target string) bool {
	if c == nil {
		return false
	}
	for _, app := range c.Apps {
		for _, r := range app.API {
			if r.Target == target && r.Exclusive {
				return true
			}
		}
	}
	return false
}

// Allows reports whether the app may send method and path to the target.
func (r ShadowAPI) Allows(method, path string) bool {
	return slices.ContainsFunc(r.Allow, func(rule string) bool {
		m, p, _ := strings.Cut(rule, " ")
		if m != method {
			return false
		}
		if prefix, wild := strings.CutSuffix(p, "/*"); wild {
			return strings.HasPrefix(path, prefix+"/")
		}
		return p == path
	})
}

var shadowTargetRef = regexp.MustCompile(`^refs/heads/[A-Za-z0-9_][A-Za-z0-9_./-]*$`)
var shadowAPIRule = regexp.MustCompile(`^(POST|PUT|PATCH|DELETE) /\S*$`)

func (c *Config) validateShadow() error {
	if c.Shadow == nil {
		return nil
	}
	for name, app := range c.Shadow.Apps {
		if !validActionName.MatchString(name) {
			return fmt.Errorf("invalid shadow app name %q", name)
		}
		if err := c.validateShadowApp(app); err != nil {
			return fmt.Errorf("shadow app %q: %w", name, err)
		}
	}
	return nil
}

func (c *Config) validateShadowApp(a ShadowApp) error {
	if a.Repository == "" && a.Database == nil && len(a.API) == 0 {
		return errors.New("configure at least one of repository, database and api")
	}
	if len(a.Stewards) == 0 {
		return errors.New("stewards is required")
	}
	if _, err := a.VerifyTimeoutDuration(); err != nil {
		return err
	}
	if len(a.VerifyCommand) > 0 && a.VerifyCommand[0] == "" {
		return errors.New("verify_command has an empty executable")
	}
	if a.Repository != "" {
		if !filepath.IsAbs(a.Repository) {
			return errors.New("repository must be an absolute path")
		}
		if !shadowTargetRef.MatchString(a.TargetRef) || strings.Contains(a.TargetRef, "..") {
			return fmt.Errorf("target_ref %q must be a full branch name (refs/heads/...)", a.TargetRef)
		}
		if len(a.VerifyCommand) == 0 {
			return errors.New("verify_command is required with a repository")
		}
		if a.MigrationsDir != "" && (!filepath.IsLocal(a.MigrationsDir) || filepath.Clean(a.MigrationsDir) != a.MigrationsDir) {
			return fmt.Errorf("migrations_dir %q must be a clean relative path", a.MigrationsDir)
		}
	} else if a.TargetRef != "" || a.MigrationsDir != "" || len(a.WriteScopes) > 0 {
		return errors.New("target_ref, migrations_dir and write_scopes need a repository")
	}
	if db := a.Database; db != nil {
		switch db.Driver {
		case "sqlite":
			if !filepath.IsAbs(db.Path) || db.DSNEnv != "" || db.PromotionDSNEnv != "" {
				return errors.New("a sqlite database needs an absolute path (and no dsn_env or promotion_dsn_env)")
			}
		case "postgres":
			if !reconcileEnvName.MatchString(db.DSNEnv) || db.Path != "" ||
				db.PromotionDSNEnv != "" && !reconcileEnvName.MatchString(db.PromotionDSNEnv) {
				return errors.New("a postgres database needs dsn_env, the name of an environment variable (and no path); promotion_dsn_env is one too")
			}
		default:
			return fmt.Errorf("database driver %q must be sqlite or postgres", db.Driver)
		}
		for _, inv := range db.Invariants {
			if inv.Name == "" || strings.TrimSpace(inv.Query) == "" {
				return errors.New("an invariant needs a name and a query")
			}
		}
		if a.Repository == "" && len(db.Invariants) == 0 && len(a.VerifyCommand) == 0 {
			return errors.New("a database without a repository needs invariants or a verify_command")
		}
	}
	seen := map[string]bool{}
	for _, r := range a.API {
		t, ok := c.Targets[r.Target]
		if !ok {
			return fmt.Errorf("api target %q is not configured under targets", r.Target)
		}
		if seen[r.Target] {
			return fmt.Errorf("api target %q is listed twice", r.Target)
		}
		seen[r.Target] = true
		if t.IFC != nil && t.IFC.RequireEnvelope {
			return fmt.Errorf("api target %q requires IFC envelopes, which a promotion cannot supply", r.Target)
		}
		for _, g := range []*GuardPolicy{c.Guards, t.Guards} {
			if g != nil && (g.RequireLease || g.RequireEpoch || g.RequireFencing) {
				return fmt.Errorf("api target %q requires leases, epochs or fencing, which a promotion cannot supply", r.Target)
			}
		}
		if len(r.Allow) == 0 || r.MaxCalls <= 0 {
			return fmt.Errorf("api target %q needs allow rules and a positive max_calls", r.Target)
		}
		for _, rule := range r.Allow {
			if !shadowAPIRule.MatchString(rule) {
				return fmt.Errorf("api target %q: rule %q must be \"METHOD /path\" with POST, PUT, PATCH or DELETE", r.Target, rule)
			}
		}
		if r.SimulateStatus != 0 && (r.SimulateStatus < 200 || r.SimulateStatus > 299) {
			return fmt.Errorf("api target %q: simulate_status %d must be 2xx", r.Target, r.SimulateStatus)
		}
	}
	return nil
}
