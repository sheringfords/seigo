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
	"github.com/sheringfords/seigo/internal/testpaths"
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
	// VerifierTestPaths are the files that decide whether a candidate passes,
	// such as tests/ and conftest.py. A candidate that adds, changes, removes
	// or replaces one is rejected, and they are read-only while verify_command
	// runs. A name without a slash inside is protected in every directory.
	// Each entry must name something in target_ref, or verification fails.
	VerifierTestPaths []string `yaml:"verifier_test_paths,omitempty" json:",omitempty"`
	// VerifierAbsentTestPaths are protected in the same way, but the repository
	// need not have them. unittest.py is one: it would replace Python's own.
	VerifierAbsentTestPaths []string `yaml:"verifier_absent_test_paths,omitempty" json:",omitempty"`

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
	Driver string `yaml:"driver"`            // sqlite, postgres or surface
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
	// Branch says how the isolated copies of a PostgreSQL database are made
	// (default: with pg_dump and pg_restore on the server of DSNEnv).
	Branch *ShadowBranch `yaml:"branch,omitempty" json:",omitempty"`
	// SkipUnchanged lets a verification make no copy when the candidate has no
	// database change. Off by default: only the operator knows that
	// verify_command does not read the copy.
	SkipUnchanged bool `yaml:"skip_unchanged,omitempty" json:",omitempty"`

	// Sensitive labels every table, and SensitiveTables single ones. No copy is
	// made unless masking decides about each column of a labeled table.
	Sensitive       bool     `yaml:"sensitive,omitempty" json:",omitempty"`
	SensitiveTables []string `yaml:"sensitive_tables,omitempty" json:",omitempty"`
	// AllowUnmasked explicitly opts out of masking on an unlabelled database in
	// production/strict mode. Cannot be combined with Sensitive or SensitiveTables.
	AllowUnmasked bool `yaml:"allow_unmasked,omitempty" json:",omitempty"`
	// Masking changes columns of each copy before anybody gets it.
	Masking *ShadowMasking `yaml:"masking,omitempty" json:",omitempty"`
	// IsolationMode is empty, or managed_postgres for a cluster whose other
	// databases the operator cannot close to PUBLIC.
	IsolationMode string `yaml:"isolation_mode,omitempty" json:",omitempty"`

	// Surface names what a program registered with shadow.RegisterSurface, for
	// driver surface. Options are its own settings and hold no secret.
	Surface string            `yaml:"surface,omitempty" json:",omitempty"`
	Options map[string]string `yaml:"options,omitempty" json:",omitempty"`
	// SurfaceSecretEnv names the environment variables that hold the
	// credentials of the surface, so that no child process gets them.
	SurfaceSecretEnv []string `yaml:"secret_env,omitempty" json:",omitempty"`
}

// IsolationManaged is the isolation_mode for Amazon RDS, Azure Database for
// PostgreSQL and other managed servers. It is weaker than the default, so it is
// never chosen without the operator's word.
const IsolationManaged = "managed_postgres"

func (d *ShadowDatabase) validateIsolation() error {
	switch d.IsolationMode {
	case "":
		return nil
	case IsolationManaged:
		if d.Driver != "postgres" || d.BranchProvider() != BranchDump {
			return errors.New("isolation_mode managed_postgres needs a postgres database whose copies are made by the branch provider dump")
		}
		return nil
	}
	return errors.New("isolation_mode must be managed_postgres, or left out")
}

// DriverSurface is the driver of a database that is neither PostgreSQL nor SQLite.
const DriverSurface = "surface"

func (d *ShadowDatabase) validateSurface() error {
	if !shadowSurface.MatchString(d.Surface) {
		return errors.New("driver surface needs surface, the lower-case name that the program registered")
	}
	if d.Path != "" || d.DSNEnv != "" || d.PromotionDSNEnv != "" || d.PGBinDir != "" || d.Branch != nil ||
		d.SkipUnchanged || len(d.AllowDestructive) > 0 || len(d.Invariants) > 0 {
		return errors.New("driver surface takes surface, options and secret_env only")
	}
	for _, name := range d.SurfaceSecretEnv {
		if !reconcileEnvName.MatchString(name) {
			return errors.New("secret_env must hold names of environment variables") // do not repeat the value
		}
	}
	return nil
}

// Providers of database branches.
const (
	BranchDump     = "dump"
	BranchTemplate = "pg_template"
	BranchNeon     = "neon"
)

// ShadowBranch selects the provider of database copies. It holds names of
// environment variables and never a secret.
type ShadowBranch struct {
	Provider string `yaml:"provider"` // dump, pg_template or neon

	// DSNEnv (pg_template) names the variable with the DSN of the cluster that
	// holds the template and the copies. Its role creates databases and roles.
	// Best is a cluster of its own, not production's.
	DSNEnv string `yaml:"dsn_env,omitempty" json:",omitempty"`
	// Template (pg_template) is the golden database that every copy is made of.
	Template string `yaml:"template,omitempty" json:",omitempty"`
	// FileCopyMethod (pg_template) is PostgreSQL 18's file_copy_method: clone
	// (default) or copy. copy makes full copies, also with PostgreSQL 15 to 17.
	FileCopyMethod string `yaml:"file_copy_method,omitempty" json:",omitempty"`

	// APIKeyEnv (neon) names the variable with the API key.
	APIKeyEnv string `yaml:"api_key_env,omitempty" json:",omitempty"`
	// APIURL (neon) is the base URL of the API (default NeonAPIURL).
	APIURL string `yaml:"api_url,omitempty" json:",omitempty"`
	// ProjectID and ParentBranchID (neon) name what every copy branches from.
	ProjectID      string `yaml:"project_id,omitempty" json:",omitempty"`
	ParentBranchID string `yaml:"parent_branch_id,omitempty" json:",omitempty"`
	// ReadyTimeout (neon) bounds the wait for a branch (default 2m).
	ReadyTimeout string `yaml:"ready_timeout,omitempty" json:",omitempty"`
}

// NeonAPIURL is the default of ShadowBranch.APIURL.
const NeonAPIURL = "https://console.neon.tech/api/v2"

// BranchProvider returns the provider's name.
func (d *ShadowDatabase) BranchProvider() string {
	if d.Branch == nil {
		return BranchDump
	}
	return d.Branch.Provider
}

// ReadyTimeoutDuration parses ready_timeout.
func (b *ShadowBranch) ReadyTimeoutDuration() (time.Duration, error) {
	if b.ReadyTimeout == "" {
		return 2 * time.Minute, nil
	}
	d, err := time.ParseDuration(b.ReadyTimeout)
	if err != nil || d <= 0 || d > 10*time.Minute {
		return 0, fmt.Errorf("invalid ready_timeout %q (want a duration up to 10m)", b.ReadyTimeout)
	}
	return d, nil
}

// SecretEnv lists the variables that hold the database's credentials.
func (d *ShadowDatabase) SecretEnv() []string {
	names := append([]string{d.DSNEnv, d.PromotionDSNEnv}, d.SurfaceSecretEnv...)
	if d.Branch != nil {
		names = append(names, d.Branch.DSNEnv, d.Branch.APIKeyEnv)
	}
	if d.Masking != nil {
		names = append(names, d.Masking.KeyEnv)
	}
	return slices.DeleteFunc(names, func(n string) bool { return n == "" })
}

var (
	shadowSurface = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)
	// 40 characters leave room for what Seigo appends (PostgreSQL allows 63).
	branchTemplate = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,39}$`)
	neonID         = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
)

func (d *ShadowDatabase) validateBranch() error {
	b := d.Branch
	if b == nil {
		return nil
	}
	if d.Driver != "postgres" {
		return errors.New("branch needs a postgres database")
	}
	template := b.DSNEnv != "" || b.Template != "" || b.FileCopyMethod != ""
	neon := b.APIKeyEnv != "" || b.APIURL != "" || b.ProjectID != "" || b.ParentBranchID != "" || b.ReadyTimeout != ""
	switch b.Provider {
	case BranchDump:
		if template || neon {
			return errors.New("branch provider dump takes no other field")
		}
	case BranchTemplate:
		switch {
		case neon:
			return errors.New("branch provider pg_template takes dsn_env, template and file_copy_method only")
		case !reconcileEnvName.MatchString(b.DSNEnv):
			return errors.New("branch provider pg_template needs dsn_env, the name of an environment variable")
		case !branchTemplate.MatchString(b.Template) || strings.HasPrefix(b.Template, "seigo_") || strings.HasPrefix(b.Template, "template") || b.Template == "postgres":
			// A copy of a copy would hold what another agent wrote.
			return errors.New("branch provider pg_template needs template, a lower-case database name of up to 40 characters that does not start with seigo_ or template")
		case b.FileCopyMethod != "" && b.FileCopyMethod != "copy" && b.FileCopyMethod != "clone":
			return errors.New("branch file_copy_method must be copy or clone")
		}
	case BranchNeon:
		switch {
		case template:
			return errors.New("branch provider neon takes api_key_env, api_url, project_id, parent_branch_id and ready_timeout only")
		case !reconcileEnvName.MatchString(b.APIKeyEnv) || strings.HasPrefix(b.APIKeyEnv, "napi_"):
			// Do not repeat the value: it may be the key itself.
			return errors.New("branch provider neon needs api_key_env, the name of an environment variable and not the key")
		case !neonID.MatchString(b.ProjectID) || !strings.HasPrefix(b.ParentBranchID, "br-") || !neonID.MatchString(b.ParentBranchID):
			return errors.New("branch provider neon needs project_id and parent_branch_id (br-...)")
		}
		if b.APIURL != "" {
			u, err := url.Parse(b.APIURL)
			if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
				u.Scheme != "https" && !(u.Scheme == "http" && LoopbackHost(u.Hostname())) {
				return errors.New("branch api_url must be https, or http on a loopback IP address, without user, query or fragment")
			}
		}
		if _, err := b.ReadyTimeoutDuration(); err != nil {
			return err
		}
	default:
		return errors.New("branch provider must be dump, pg_template or neon")
	}
	return nil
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

// ProtectedPaths are the test paths that no candidate may change or add.
func (a ShadowApp) ProtectedPaths() []string {
	return slices.Concat(a.VerifierTestPaths, a.VerifierAbsentTestPaths)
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
		for key, list := range map[string][]string{"verifier_test_paths": a.VerifierTestPaths, "verifier_absent_test_paths": a.VerifierAbsentTestPaths} {
			if _, err := testpaths.Parse(list); err != nil {
				return fmt.Errorf("%s: %w", key, err)
			}
		}
		protected, err := testpaths.Parse(a.ProtectedPaths())
		if err != nil {
			return err
		}
		if a.MigrationsDir != "" && protected.Match(filepath.ToSlash(a.MigrationsDir)) {
			return fmt.Errorf("migrations_dir %q is a protected test path, so no candidate could add a migration", a.MigrationsDir)
		}
	} else if len(a.ProtectedPaths()) > 0 {
		return errors.New("verifier_test_paths and verifier_absent_test_paths need a repository")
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
		case DriverSurface:
			if err := db.validateSurface(); err != nil {
				return err
			}
			if a.VerifierURL != "" {
				return errors.New("a database with driver surface cannot be sent to a verifier_url")
			}
		default:
			return fmt.Errorf("database driver %q must be sqlite, postgres or surface", db.Driver)
		}
		if db.Driver != DriverSurface && (db.Surface != "" || len(db.Options) > 0 || len(db.SurfaceSecretEnv) > 0) {
			return errors.New("surface, options and secret_env need driver surface")
		}
		if err := db.validateBranch(); err != nil {
			return err
		}
		if err := db.validateIsolation(); err != nil {
			return err
		}
		if err := db.CheckMasking(); err != nil {
			return err
		}
		for _, inv := range db.Invariants {
			if inv.Name == "" || strings.TrimSpace(inv.Query) == "" {
				return errors.New("an invariant needs a name and a query")
			}
		}
		if a.Repository == "" && db.Driver != DriverSurface && len(db.Invariants) == 0 && len(a.VerifyCommand) == 0 {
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
		if t.Worker {
			return fmt.Errorf("api target %q is a worker target: a promotion sends HTTP calls", r.Target)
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
