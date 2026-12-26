package config

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/evidence"
)

// ShadowConfig configures Shadow Production: isolated rehearsals of code,
// database and external API changes that an operator can promote.
type ShadowConfig struct {
	Apps   map[string]ShadowApp `yaml:"apps"`
	Limits ShadowLimits         `yaml:"limits,omitempty"`
}

// ShadowLimits bounds the live sessions: those whose copies still exist. Each
// holds a full copy of the repository and the database.
type ShadowLimits struct {
	// MaxLiveSessions is for the whole server (default 128).
	MaxLiveSessions int `yaml:"max_live_sessions,omitempty"`
	// MaxLiveSessionsPerPrincipal keeps one agent from taking every place
	// (default 32).
	MaxLiveSessionsPerPrincipal int `yaml:"max_live_sessions_per_principal,omitempty"`
	// MaxLiveSessionsPerTenant does the same for a tenant with many agents
	// (default: only the other limits).
	MaxLiveSessionsPerTenant int `yaml:"max_live_sessions_per_tenant,omitempty"`
}

// Total returns max_live_sessions or its default.
func (l ShadowLimits) Total() int {
	if l.MaxLiveSessions == 0 {
		return 128
	}
	return l.MaxLiveSessions
}

// PerPrincipal returns max_live_sessions_per_principal or its default.
func (l ShadowLimits) PerPrincipal() int {
	if l.MaxLiveSessionsPerPrincipal == 0 {
		return 32
	}
	return l.MaxLiveSessionsPerPrincipal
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
	// GitRemote serves the app at /git/<app>.git: agents of the tenant clone
	// the target branch from there and push candidates to it, which become
	// shadow sessions. Off by default, because it sends the target branch with
	// its history to every agent of the tenant.
	GitRemote bool `yaml:"git_remote,omitempty" json:",omitempty"`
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

	Replay *ShadowReplay `yaml:"replay,omitempty"`

	// VerifierURL names an external verifier (seigo verifier serve) that runs
	// the verify and serve commands instead of this server. It receives the
	// code tree, the database copy and the recorded traffic, so it must be
	// https, or http on a loopback IP address. The server never falls back to
	// running them itself.
	VerifierURL string `yaml:"verifier_url,omitempty"`
	// VerifierWorkerID is the enrolled worker whose attestations count.
	VerifierWorkerID string `yaml:"verifier_worker_id,omitempty"`
	// VerifierCAFile is a PEM file to trust instead of the system's roots.
	VerifierCAFile string `yaml:"verifier_ca_file,omitempty"`

	// Evidence lists external test engines. Promotion requires a signed bundle
	// of each, about exactly the candidate that was verified.
	Evidence []ShadowEvidence `yaml:"evidence,omitempty" json:",omitempty"`
}

// ShadowEvidence is one external test engine whose word counts.
type ShadowEvidence struct {
	Name string `yaml:"name"`
	// PublicKey is the engine's key, as seigo evidence keygen prints it. The
	// authors of candidates must not hold the private key.
	PublicKey string `yaml:"public_key"`
	MinCases  int64  `yaml:"min_cases,omitempty"`
	MaxAge    string `yaml:"max_age,omitempty"` // default: no limit
}

// Requirement returns the parsed form.
func (e ShadowEvidence) Requirement() (evidence.Requirement, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(e.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return evidence.Requirement{}, errors.New("public_key must be what seigo evidence keygen printed")
	}
	r := evidence.Requirement{Name: e.Name, Key: key, MinCases: e.MinCases}
	if !evidence.ValidName(e.Name) || e.MinCases < 0 {
		return r, errors.New("name must be lower case, and min_cases not negative")
	}
	if e.MaxAge != "" {
		if r.MaxAge, err = time.ParseDuration(e.MaxAge); err != nil || r.MaxAge <= 0 {
			return r, fmt.Errorf("invalid max_age %q", e.MaxAge)
		}
	}
	return r, nil
}

// Executes reports whether verifying the app can run its author's code.
func (a ShadowApp) Executes() bool { return len(a.VerifyCommand) > 0 || a.Replay != nil }

// LoopbackHost reports whether host is a loopback IP address. A name such as
// localhost does not count: what it resolves to can change.
func LoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a ShadowApp) validateVerifier() error {
	if a.VerifierURL == "" {
		if a.VerifierWorkerID != "" || a.VerifierCAFile != "" {
			return errors.New("verifier_worker_id and verifier_ca_file need a verifier_url")
		}
		return nil
	}
	u, err := url.Parse(a.VerifierURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		u.Scheme != "https" && !(u.Scheme == "http" && LoopbackHost(u.Hostname())) {
		return errors.New("verifier_url must be https, or http on a loopback IP address, without user, query or fragment")
	}
	if id := a.VerifierWorkerID; id == "" || id != strings.TrimSpace(id) || id == "*" {
		return errors.New("verifier_url needs verifier_worker_id, the enrolled worker's ID")
	}
	if !a.Executes() {
		return errors.New("verifier_url needs a verify_command or replay: there is nothing else to run")
	}
	return nil
}

// ShadowReplay makes verification send recorded read-only traffic to the
// candidate and compare its answers with the recorded ones.
type ShadowReplay struct {
	// ServeCommand is an operator-chosen argv that serves the app over HTTP on
	// the address in SEIGO_SHADOW_ADDR, with the changed database copy in
	// SEIGO_SHADOW_DATABASE. That address is 127.0.0.1:0: the command binds any
	// free port and writes the address it got, and a newline, to the file named
	// by SEIGO_SHADOW_ADDR_FILE. The port of a command that does not is looked
	// up with lsof, where that is installed. With a repository the command runs
	// in the combined code tree, otherwise in an empty directory. Like
	// verify_command, it is NOT sandboxed and needs --allow-local-shadow-verify and an operator.
	ServeCommand []string `yaml:"serve_command"`
	// Capture lists the targets that lead to this app's production. Seigo
	// records read-only calls that callers of the app's tenant send to them.
	Capture []string `yaml:"capture,omitempty"`
	// IgnoreJSONPaths are answer values that may differ, such as timestamps:
	// $.a.b, $.items[*].id, $.items[0] or $..request_id. They must still exist.
	IgnoreJSONPaths []string `yaml:"ignore_json_paths,omitempty"`
	// SensitiveFields are JSON field names whose values are never stored.
	// Fields that look like secrets are always treated this way.
	SensitiveFields []string `yaml:"sensitive_fields,omitempty"`
	// AllowNewFields accepts JSON fields that the recorded answer did not have.
	AllowNewFields bool `yaml:"allow_new_fields,omitempty"`
	// MaxSamples bounds the captured samples of the app (default 200).
	MaxSamples int `yaml:"max_samples,omitempty"`
}

const maxShadowSamples = 1000

// Samples returns max_samples or its default.
func (r ShadowReplay) Samples() int {
	if r.MaxSamples == 0 {
		return 200
	}
	return r.MaxSamples
}

var jsonPathSegment = regexp.MustCompile(`^(?:\.\.?([A-Za-z0-9_-]+)|\.(\*)|\[(\*|[0-9]+)\])`)

// ParseJSONPath splits a path such as $.items[*].id or $..id into segments:
// a name, an index, "*" for every member, and ".." for any depth.
func ParseJSONPath(path string) ([]string, error) {
	rest, ok := strings.CutPrefix(path, "$")
	var out []string
	for ok && rest != "" {
		m := jsonPathSegment.FindStringSubmatch(rest)
		if m == nil {
			ok = false
			break
		}
		if strings.HasPrefix(rest, "..") {
			out = append(out, "..")
		}
		out = append(out, m[1]+m[2]+m[3])
		rest = rest[len(m[0]):]
	}
	if !ok || len(out) == 0 {
		return nil, fmt.Errorf("invalid JSON path %q (want for example $.a.b, $.items[*].id or $..id)", path)
	}
	return out, nil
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
	// and a generated JSON object). Nothing is sent to the target. In the body,
	// {{shadow_id}} becomes a made-up ID; a later call that uses it is refused.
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
	if l := c.Shadow.Limits; min(l.MaxLiveSessions, l.MaxLiveSessionsPerPrincipal, l.MaxLiveSessionsPerTenant) < 0 {
		return errors.New("shadow limits must not be negative")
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
	if err := a.validateVerifier(); err != nil {
		return err
	}
	engines := map[string]bool{}
	for _, e := range a.Evidence {
		if _, err := e.Requirement(); err != nil {
			return fmt.Errorf("evidence %q: %w", e.Name, err)
		}
		if engines[e.Name] {
			return fmt.Errorf("evidence %q is listed twice", e.Name)
		}
		engines[e.Name] = true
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
	} else if a.TargetRef != "" || a.MigrationsDir != "" || len(a.WriteScopes) > 0 || a.GitRemote {
		return errors.New("target_ref, migrations_dir, write_scopes and git_remote need a repository")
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
	if r := a.Replay; r != nil {
		if a.Repository == "" && a.Database == nil {
			return errors.New("replay needs a repository or a database: API calls alone cannot change what the app answers")
		}
		if len(r.ServeCommand) == 0 || r.ServeCommand[0] == "" {
			return errors.New("replay needs a serve_command")
		}
		if r.MaxSamples < 0 || r.MaxSamples > maxShadowSamples {
			return fmt.Errorf("replay max_samples must be at most %d", maxShadowSamples)
		}
		for _, p := range r.IgnoreJSONPaths {
			if _, err := ParseJSONPath(p); err != nil {
				return err
			}
		}
		for _, f := range r.SensitiveFields {
			if strings.TrimSpace(f) == "" {
				return errors.New("replay sensitive_fields has an empty name")
			}
		}
		for _, name := range r.Capture {
			t, ok := c.Targets[name]
			if !ok || t.BaseURL == "" {
				return fmt.Errorf("replay capture target %q needs a base_url under targets", name)
			}
			if t.IFC != nil {
				return fmt.Errorf("replay cannot capture target %q: it has IFC labels, which recorded traffic would lose", name)
			}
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
