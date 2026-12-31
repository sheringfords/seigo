package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"text/template"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/sheringfords/seigo/internal/model"
)

const (
	DefaultConfigFile = "seigo.yaml"
	DefaultStateDir   = ".seigo"
	DefaultTimeout    = 60 * time.Second
	// MaxTargetTimeout bounds one call to a target. A caller that hangs up does
	// not end a write, so this is what does.
	MaxTargetTimeout = 10 * time.Minute
)

var validActionName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

var validProbeInput = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)

// stripeMetadataKey is what Stripe accepts as a metadata key and a form can name.
var stripeMetadataKey = regexp.MustCompile(`^[A-Za-z0-9_-]{1,40}$`)
var reconcileGitOID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)
var reconcileEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
var reconcileStateField = regexp.MustCompile(`\{\{\s*\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`)
var reconcileMetadataKey = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

// GuardPolicy configures mandatory v0.6 swarm execution guards (fail-closed when enabled).
type GuardPolicy struct {
	RequireLease   bool   `yaml:"require_lease,omitempty"`
	RequireEpoch   bool   `yaml:"require_epoch,omitempty"`
	RequireFencing bool   `yaml:"require_fencing,omitempty"`
	AmountField    string `yaml:"amount_field,omitempty"`
	// CurrencyField names the parameter with the ISO 4217 code of the amount, for
	// leases with a currency (default "currency"). TokenField names the one with the
	// most tokens that the call may use, for leases with max_total_tokens (default
	// "max_tokens").
	CurrencyField string `yaml:"currency_field,omitempty"`
	TokenField    string `yaml:"token_field,omitempty"`
	// LeaseResource says how to name what a call touches, from the call's own
	// parameters: "customer:{customer}/". A lease with a resource prefix is
	// checked against that name. Without it, the name is the path of a REST
	// call, the tool of an MCP call or the action. X-Seigo-Resource-Key never
	// counts: the caller chooses it.
	LeaseResource string `yaml:"lease_resource,omitempty"`
	// DefaultResourceFence (derived from the RFC-002 pivot effect class, never
	// configured directly) fences on the operation itself when no explicit
	// resource key is supplied.
	DefaultResourceFence bool `yaml:"-"`
}

// Config is the root seigo.yaml configuration.
type Config struct {
	Version        int                     `yaml:"version"`
	Actions        map[string]Action       `yaml:"actions,omitempty"`
	Targets        map[string]TargetConfig `yaml:"targets,omitempty"`
	CircuitBreaker *PolicyConfig           `yaml:"circuit_breaker,omitempty"`
	Guards         *GuardPolicy            `yaml:"guards,omitempty"`
	AgentTokens    map[string]string       `yaml:"agent_tokens,omitempty"`    // principal -> bearer token
	OperatorTokens map[string]string       `yaml:"operator_tokens,omitempty"` // principal -> bearer token
	// PrincipalTenants binds authenticated principals (token labels or
	// namespaced workload IDs) to tenants. Tenancy is never caller-selected.
	PrincipalTenants map[string]string `yaml:"principal_tenants,omitempty"`
	// GlobalOperators lists operator principals that may list, inspect and
	// approve runs of every tenant. Other operators see only their bound
	// tenant's runs.
	GlobalOperators []string `yaml:"global_operators,omitempty"`
	// Shadow configures Shadow Production apps (/v1/shadow/*).
	Shadow *ShadowConfig `yaml:"shadow,omitempty"`
	// RiskClassifierURL is an optional HTTP classifier on a loopback IP address
	// that is asked about every call the policy did not deny. It can only make
	// a decision stricter (see guard.TightenRisk).
	RiskClassifierURL     string `yaml:"risk_classifier_url,omitempty"`
	RiskClassifierTimeout string `yaml:"risk_classifier_timeout,omitempty"` // default 300ms, at most 5s
	// RiskClassifierFailMode is what counts when it gives no usable answer:
	// require_approval (default) or deny.
	RiskClassifierFailMode string `yaml:"risk_classifier_fail_mode,omitempty"`
	// APPABudgetBits is what one principal's child scopes may let through in
	// total, for good, without an operator's grant (default 64, 0 = nothing).
	// seigo serve --appa-default-budget-bits overrides it.
	APPABudgetBits *int64 `yaml:"appa_budget_bits,omitempty"`
	// APPALabelBudgetBits is what child scopes may let through about one secret
	// label (default: the same as appa_budget_bits). Grants that add to the
	// allowance do not raise it unless they name the label.
	APPALabelBudgetBits *int64 `yaml:"appa_label_budget_bits,omitempty"`
	// APPAExitQuantum, such as 5s, lets a child scope end only at multiples of
	// this time after its fork, and charges the fork for the number of these
	// moments. Without it the time of an exit is not counted. At most 1m.
	APPAExitQuantum string `yaml:"appa_exit_quantum,omitempty"`
	// Overload bounds the work that seigo serve takes at once.
	Overload *OverloadConfig `yaml:"overload,omitempty"`
	// ConcurrencyMode says what a call does whose resource is locked: fail_fast
	// (default) refuses it with a 409, and fifo lets it wait in line.
	ConcurrencyMode string `yaml:"concurrency_mode,omitempty"`
	// ConcurrencyQueue bounds the lines of concurrency_mode: fifo.
	ConcurrencyQueue *QueueConfig `yaml:"concurrency_queue,omitempty"`
	// SearchAttributes declares what else a run can be found by: the name of each
	// attribute and its type (string, int, bool or timestamp). A call sets them with
	// X-Seigo-Attr-* headers.
	SearchAttributes map[string]string `yaml:"search_attributes,omitempty"`
	// CallbackAllowlist has the https URLs that a call may name in
	// X-Seigo-Callback-URL. One that ends with a slash allows everything below it.
	// Without a list the header is refused.
	CallbackAllowlist []string `yaml:"callback_allowlist,omitempty"`
	// IFCLabels registers taint labels, such as domain:hr, besides the built-in
	// ones and those that a target's ifc block names. Callers may use only
	// registered labels.
	IFCLabels []string `yaml:"ifc_labels,omitempty"`
	// AgentTokenEnv and OperatorTokenEnv name the environment variables that
	// hold bearer tokens (principal -> variable). seigo serve does not start
	// when one of them is not set.
	AgentTokenEnv    map[string]string `yaml:"agent_token_env,omitempty"`
	OperatorTokenEnv map[string]string `yaml:"operator_token_env,omitempty"`
	// AgentTargets and AgentApps are what each agent may reach: targets, reads
	// included, and shadow apps. Without them every agent reaches all of them.
	AgentTargets Grants `yaml:"agent_targets,omitempty"`
	AgentApps    Grants `yaml:"agent_apps,omitempty"`
}

// RiskFailDeny is the stricter risk_classifier_fail_mode.
const RiskFailDeny = "deny"

// RiskTimeout parses risk_classifier_timeout.
func (c *Config) RiskTimeout() (time.Duration, error) {
	if c.RiskClassifierTimeout == "" {
		return 300 * time.Millisecond, nil
	}
	d, err := time.ParseDuration(c.RiskClassifierTimeout)
	if err != nil || d <= 0 || d > 5*time.Second {
		return 0, fmt.Errorf("invalid risk_classifier_timeout %q (want a duration up to 5s)", c.RiskClassifierTimeout)
	}
	return d, nil
}

// ExitQuantum parses appa_exit_quantum.
func (c *Config) ExitQuantum() (time.Duration, error) {
	if c.APPAExitQuantum == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(c.APPAExitQuantum)
	if err != nil || d < 0 || d > time.Minute {
		return 0, fmt.Errorf("invalid appa_exit_quantum %q (want a duration up to 1m)", c.APPAExitQuantum)
	}
	return d, nil
}

func (c *Config) validateAPPA() error {
	for name, b := range map[string]*int64{"appa_budget_bits": c.APPABudgetBits, "appa_label_budget_bits": c.APPALabelBudgetBits} {
		if b != nil && (*b < 0 || *b > 1<<20) {
			return fmt.Errorf("%s %d must be 0..%d", name, *b, 1<<20)
		}
	}
	_, err := c.ExitQuantum()
	_, limits := c.Limits()
	_, queue := c.LockQueue()
	return errors.Join(err, limits, queue)
}

func (c *Config) validateRisk() error {
	if err := c.validateAPPA(); err != nil {
		return err
	}
	if c.RiskClassifierURL == "" {
		if c.RiskClassifierTimeout != "" || c.RiskClassifierFailMode != "" {
			return errors.New("risk_classifier_timeout and risk_classifier_fail_mode need a risk_classifier_url")
		}
		return nil
	}
	u, err := url.Parse(c.RiskClassifierURL)
	if err != nil || u.Scheme != "http" || u.User != nil || !LoopbackHost(u.Hostname()) {
		return errors.New("risk_classifier_url must be http on a loopback IP address such as 127.0.0.1")
	}
	if m := c.RiskClassifierFailMode; m != "" && m != "require_approval" && m != RiskFailDeny {
		return fmt.Errorf("risk_classifier_fail_mode %q must be require_approval or deny", m)
	}
	_, err = c.RiskTimeout()
	return err
}

// leaseResource wants each {parameter} to be a whole segment. Two that touch
// would let "1"+"23" and "12"+"3" make the same name.
var leaseResource = regexp.MustCompile(`^(?:[^{}\s:/]*[:/])*\{[A-Za-z_][A-Za-z0-9_.-]*\}(?:[:/](?:[^{}\s:/]*|\{[A-Za-z_][A-Za-z0-9_.-]*\}))*$`)

// CheckLeaseResource checks a lease_resource template.
func CheckLeaseResource(t string) error {
	if !leaseResource.MatchString(t) {
		return fmt.Errorf("lease_resource %q must name a parameter between separators, such as customer:{customer}/", t)
	}
	return nil
}

func (c *Config) validateLeaseResources() error {
	check := func(where string, g *GuardPolicy) error {
		if g == nil || g.LeaseResource == "" {
			return nil
		}
		if err := CheckLeaseResource(g.LeaseResource); err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		return nil
	}
	errs := []error{check("guards", c.Guards)}
	for name, t := range c.Targets {
		errs = append(errs, check("target "+name, t.Guards))
	}
	for name, a := range c.Actions {
		errs = append(errs, check("action "+name, a.Guards))
	}
	return errors.Join(errs...)
}

// LeaselessTargets names the targets that every agent token can write to
// without a capability lease. An exclusive target of a shadow app is not one of
// them: only a promotion writes there.
func (c *Config) LeaselessTargets() []string {
	var out []string
	for name, t := range c.Targets {
		required := c.Guards != nil && c.Guards.RequireLease || t.Guards != nil && t.Guards.RequireLease
		if !required && !c.Shadow.ExclusiveTarget(name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// UndecidedDefaults names the targets and actions whose policy does not say what
// happens to a call that no rule matches. Such a call is refused.
func (c *Config) UndecidedDefaults() []string {
	var out []string
	add := func(what string, p *PolicyConfig, requireApproval bool) {
		if !requireApproval && (p == nil || p.Default == "") {
			out = append(out, what)
		}
	}
	for name, t := range c.Targets {
		add("target "+name, t.Policy, t.RequireApproval)
	}
	for name, a := range c.Actions {
		add("action "+name, a.Policy, a.RequireApproval)
	}
	slices.Sort(out)
	return out
}

// The policy types are data that internal/policy evaluates. They live in
// internal/model, so that the decision code does not depend on this package.
type (
	StringList   = model.StringList
	PolicyConfig = model.PolicyConfig
)

// Values of PolicyConfig.Default.
const (
	DefaultDeny            = model.DefaultDeny
	DefaultRequireApproval = model.DefaultRequireApproval
	DefaultAllow           = model.DefaultAllow
)

// SecretRef declares a zero-secret credential resolved exclusively inside
// seigo serve and injected only after all RFC-001/002/003 gates pass.
type SecretRef struct {
	Name         string `yaml:"name" json:"name"`
	Provider     string `yaml:"provider" json:"provider"`                   // "env", "file", "vault"
	Ref          string `yaml:"ref" json:"ref"`                             // env var name, file path, or vault path#field
	Header       string `yaml:"header,omitempty" json:"header,omitempty"`   // outbound header name (e.g. Authorization)
	Format       string `yaml:"format,omitempty" json:"format,omitempty"`   // e.g. "Bearer {{secret}}" (defaults to "{{secret}}")
	URLVar       string `yaml:"url_var,omitempty" json:"url_var,omitempty"` // optional {{secret.<url_var>}} placeholder in URL (B1-M5)
	InjectOnRead bool   `yaml:"inject_on_read,omitempty" json:"inject_on_read,omitempty"`
}

// IFCConfig configures RFC-004 Information Flow Control sink policies and
// response taint labels for a target.
type IFCConfig struct {
	SinkClass      string   `yaml:"sink_class,omitempty" json:"sink_class,omitempty"`
	AllowedLabels  []string `yaml:"allowed_labels,omitempty" json:"allowed_labels,omitempty"`
	BlockedLabels  []string `yaml:"blocked_labels,omitempty" json:"blocked_labels,omitempty"`
	OutputLabels   []string `yaml:"output_labels,omitempty" json:"output_labels,omitempty"`
	AutoQuarantine bool     `yaml:"auto_quarantine,omitempty" json:"auto_quarantine,omitempty"`
	// RequireEnvelope refuses (403) a request to this target that carries no
	// verified labeled envelope (X-Seigo-IFC-Envelope).
	RequireEnvelope bool `yaml:"require_envelope,omitempty" json:"require_envelope,omitempty"`
	// SensitiveFields are JSON pointers into an envelope payload (recipient,
	// URL, account) whose labels must be trusted.
	SensitiveFields []string `yaml:"sensitive_fields,omitempty" json:"sensitive_fields,omitempty"`
}

// TargetConfig configures a downstream HTTP/REST or Streamable-HTTP MCP upstream
// served by `seigo serve` under `/proxy/<name>/*` or `/mcp/<name>`.
type TargetConfig struct {
	BaseURL string `yaml:"base_url"`
	// Worker says that Seigo sends nothing to this target. A program of your own
	// carries out each effect, under a claim that it gets from /v1/effects. Such a
	// target has no base_url, and allow_tools and tool_effects name its actions.
	Worker          bool              `yaml:"worker,omitempty"`
	Headers         map[string]string `yaml:"headers,omitempty"`
	SecretRefs      []SecretRef       `yaml:"secret_refs,omitempty"`
	IFC             *IFCConfig        `yaml:"ifc,omitempty"`
	Timeout         string            `yaml:"timeout,omitempty"`
	Timeouts        `yaml:",inline"`
	RequireApproval bool             `yaml:"require_approval,omitempty"`
	Policy          *PolicyConfig    `yaml:"policy,omitempty"`
	Reconcile       *ReconcileConfig `yaml:"reconcile,omitempty"`
	Guards          *GuardPolicy     `yaml:"guards,omitempty"`
	// Effect is the RFC-002 effect class of every operation on this target
	// (read_only, idempotent, compensatable, pivot); ToolEffects overrides it per MCP tool.
	Effect      string            `yaml:"effect,omitempty"`
	ToolEffects map[string]string `yaml:"tool_effects,omitempty"`
	// ReadOnlyRoutes is the strict allowlist ("METHOD /path-prefix") of mutating
	// requests a read_only target may pass through without a durable run.
	ReadOnlyRoutes []string `yaml:"read_only_routes,omitempty"`
	// KeepAliveReads lists the reads ("METHOD /path-prefix") that may share
	// connections. Without it every request has a connection of its own.
	KeepAliveReads []string `yaml:"keep_alive_reads,omitempty"`
	// DedupeRetention is how long the target remembers an Idempotency-Key
	// (required for effect idempotent); ToolDedupeRetention overrides it per tool.
	DedupeRetention     string            `yaml:"dedupe_retention,omitempty"`
	ToolDedupeRetention map[string]string `yaml:"tool_dedupe_retention,omitempty"`
	// AllowTimedAbsentRetry lets one automatic retry follow a CONFIRMED_ABSENT
	// probe of an effect that the target does not dedupe. It is safe only if
	// a request cannot arrive later than its timeout and a grace of 5 seconds,
	// or if the target refuses an older fence token.
	AllowTimedAbsentRetry bool `yaml:"allow_timed_absent_retry,omitempty"`
	// MCPPassthroughMethods adds exact, case-sensitive MCP method names that
	// /mcp/<target> forwards without admission, on top of the default set
	// (initialize, notifications/initialized, ping, tools/list,
	// resources/list, resources/templates/list, prompts/list,
	// logging/setLevel). Any other method other than tools/call is refused.
	// tools/call cannot be listed.
	MCPPassthroughMethods []string `yaml:"mcp_passthrough_methods,omitempty"`
	// AgentFeedback decides how much a refusal tells the agent.
	AgentFeedback *AgentFeedbackConfig `yaml:"agent_feedback,omitempty"`
	// FenceTokenHeader sends X-Seigo-Fence-Token with a write that holds a lock. It
	// is for a service of your own that compares the tokens. No other target gets a
	// header with Seigo's name, unless it has a heartbeat_timeout.
	FenceTokenHeader bool `yaml:"fence_token_header,omitempty"`
	// TraceContext passes the traceparent and tracestate of a caller on to the target,
	// unchanged. Without it they end here: they tell a provider on the internet which
	// of its requests belong together, and tracestate what the caller's vendors write.
	TraceContext bool `yaml:"trace_context,omitempty"`
	// AllowRoutes lists the writes that may be sent, as "METHOD /path". A *
	// stands for one path segment, and at the end for everything below.
	// AllowTools lists the MCP tools that may be called. Without them all may.
	AllowRoutes AllowList `yaml:"allow_routes,omitempty"`
	AllowTools  AllowList `yaml:"allow_tools,omitempty"`
	// EffectIdentity names the parameters that say which effect a call has, such as
	// customer_id and invoice_id. A call with a new key and the same values as another
	// one waits for an operator, if that one is not over or ended within
	// EffectIdentityWindow (default 24h).
	EffectIdentity       IdentityFields `yaml:"effect_identity,omitempty"`
	EffectIdentityWindow string         `yaml:"effect_identity_window,omitempty"`
	// ToolEffectIdentity and RouteEffectIdentity ("METHOD /path", like AllowRoutes)
	// replace it for one tool or route. An empty list there turns it off.
	ToolEffectIdentity  map[string]IdentityFields `yaml:"tool_effect_identity,omitempty"`
	RouteEffectIdentity map[string]IdentityFields `yaml:"route_effect_identity,omitempty"`
	// AtomicErrors says that an error of this target means that it changed nothing.
	// Without it, an MCP tool error, a JSON-RPC error and a 4xx leave the outcome
	// open: a call can fail halfway. ToolAtomicErrors says it for one tool.
	AtomicErrors     bool            `yaml:"atomic_errors,omitempty"`
	ToolAtomicErrors map[string]bool `yaml:"tool_atomic_errors,omitempty"`
	// MCPIdempotency says where in a tools/call the key goes. An MCP tool may only
	// count as idempotent with it.
	MCPIdempotency *MCPIdempotency `yaml:"mcp_idempotency,omitempty"`
}

// Disclosure levels of agent_feedback, from the least to the most.
const (
	DiscloseNone     = "none"      // only that the call was refused
	DiscloseClass    = "class"     // and which argument it was judged by (the default)
	DiscloseRuleID   = "rule_id"   // and a stable name of the rule
	DiscloseRuleText = "rule_text" // and the rule itself, with its threshold
)

// AgentFeedbackConfig is the agent_feedback block of a target.
type AgentFeedbackConfig struct {
	Disclosure string `yaml:"disclosure,omitempty"`
}

// Disclosure is the level in force for the target.
func (t TargetConfig) Disclosure() string {
	if t.AgentFeedback == nil || t.AgentFeedback.Disclosure == "" {
		return DiscloseClass
	}
	return t.AgentFeedback.Disclosure
}

// Action defines a named, operator-configured consequential operation.
type Action struct {
	Description     string `yaml:"description,omitempty"`
	Command         string `yaml:"command"`
	VerifyCmd       string `yaml:"verify_cmd,omitempty"`
	Timeout         string `yaml:"timeout,omitempty"`
	Timeouts        `yaml:",inline"`
	VerifyTimeout   string           `yaml:"verify_timeout,omitempty"`
	RequireApproval bool             `yaml:"require_approval,omitempty"`
	RequiredInputs  []string         `yaml:"required_inputs,omitempty"`
	Policy          *PolicyConfig    `yaml:"policy,omitempty"`
	Reconcile       *ReconcileConfig `yaml:"reconcile,omitempty"`
	Guards          *GuardPolicy     `yaml:"guards,omitempty"`
	// Effect is the RFC-002 effect class (read_only, idempotent, compensatable, pivot).
	Effect string `yaml:"effect,omitempty"`
	// CompensateAction names the configured inverse action (required for compensatable).
	CompensateAction string `yaml:"compensate_action,omitempty"`
	// DedupeRetention is how long the action's target remembers its
	// idempotency key (required for effect idempotent).
	DedupeRetention string `yaml:"dedupe_retention,omitempty"`
	// AllowTimedAbsentRetry lets one automatic retry follow a CONFIRMED_ABSENT
	// probe of an effect that the target does not dedupe. It is safe only if
	// a request cannot arrive later than its timeout and a grace of 5 seconds,
	// or if the target refuses an older fence token.
	AllowTimedAbsentRetry bool `yaml:"allow_timed_absent_retry,omitempty"`
	// EffectIdentity names the parameters that say which effect a call has, such as
	// customer_id and invoice_id. A call with a new key and the same values as another
	// one waits for an operator, if that one is not over or ended within
	// EffectIdentityWindow (default 24h).
	EffectIdentity       IdentityFields `yaml:"effect_identity,omitempty"`
	EffectIdentityWindow string         `yaml:"effect_identity_window,omitempty"`
}

// ReconcileConfig configures an authoritative read-only target reconciliation driver.
type ReconcileConfig struct {
	Driver  string `yaml:"driver"` // http, sql, cmd, postgres, stripe, github, git, deploy, object, pack
	Timeout string `yaml:"timeout,omitempty"`
	// ProbeInputs is the explicit allowlist of run inputs a probe template may
	// reference ({{.name}}). run_id, idempotency_key and action are always
	// available; every other input is invisible to the probe (Round 5 B1-C2).
	ProbeInputs      []string          `yaml:"probe_inputs,omitempty"`
	URL              string            `yaml:"url,omitempty"`
	Headers          map[string]string `yaml:"headers,omitempty"`
	SecretRefs       []SecretRef       `yaml:"secret_refs,omitempty"`
	CommittedStatus  []int             `yaml:"committed_status,omitempty"`
	AbsentStatus     []int             `yaml:"absent_status,omitempty"`
	JSONField        string            `yaml:"json_field,omitempty"`
	JSONEquals       string            `yaml:"json_equals,omitempty"`
	JSONAbsentEquals string            `yaml:"json_absent_equals,omitempty"`
	SQLDriver        string            `yaml:"sql_driver,omitempty"`
	DSN              string            `yaml:"dsn,omitempty"`
	DSNEnv           string            `yaml:"dsn_env,omitempty"` // names the variable that holds the DSN, instead of dsn
	Query            string            `yaml:"query,omitempty"`
	Args             []string          `yaml:"args,omitempty"`
	ProbeCmd         string            `yaml:"probe_cmd,omitempty"`
	AbsentExitCode   *int              `yaml:"absent_exit_code,omitempty"`
	// Stripe driver fields
	BaseURL     string `yaml:"base_url,omitempty"`
	APIKey      string `yaml:"api_key,omitempty"`
	APIKeyEnv   string `yaml:"api_key_env,omitempty"`
	Resource    string `yaml:"resource,omitempty"` // "refunds", "charges", "payment_intents"
	MetadataKey string `yaml:"metadata_key,omitempty"`
	// StampMetadata lets /proxy add metadata[<metadata_key>] and
	// metadata[seigo_run_id] to a call that creates a Resource. Only then can
	// the stripe driver prove that a call had no effect.
	StampMetadata bool `yaml:"stamp_metadata,omitempty"`
	// GitHub driver fields
	Repo     string `yaml:"repo,omitempty"` // "owner/repo"
	Token    string `yaml:"token,omitempty"`
	TokenEnv string `yaml:"token_env,omitempty"`
	Kind     string `yaml:"kind,omitempty"`  // "release", "tag", "pr", "comment"
	Match    string `yaml:"match,omitempty"` // tag name, PR head/title, or comment marker
	// Local Git preflight. Signing material is read from an operator-owned env var.
	Repository    string   `yaml:"repository,omitempty"`
	BaseRef       string   `yaml:"base_ref,omitempty"`
	BaseSHA       string   `yaml:"base_sha,omitempty"`
	Branch        string   `yaml:"branch,omitempty"`
	VerifyCommand []string `yaml:"verify_command,omitempty"`
	SigningKeyEnv string   `yaml:"signing_key_env,omitempty"`
	// Deployment and object authoritative read probes.
	Provider      string            `yaml:"provider,omitempty"`
	DeploymentID  string            `yaml:"deployment_id,omitempty"`
	RevisionID    string            `yaml:"revision_id,omitempty"`
	IDField       string            `yaml:"id_field,omitempty"`
	RevisionField string            `yaml:"revision_field,omitempty"`
	ReadyField    string            `yaml:"ready_field,omitempty"`
	ReadyValue    any               `yaml:"ready_value,omitempty"`
	ExpectedETag  string            `yaml:"expected_etag,omitempty"`
	ContentLength *int64            `yaml:"content_length,omitempty"`
	Metadata      map[string]string `yaml:"metadata,omitempty"`
	// A probe pack (seigo.probe-pack.v0), the attestation that seigo probe verify
	// signed for it, and the base64 of the 32-byte public key that must have
	// signed. Relative paths start at the working directory of the server.
	PackFile        string `yaml:"pack_file,omitempty"`
	PackAttestation string `yaml:"pack_attestation,omitempty"`
	PackKey         string `yaml:"pack_key,omitempty"`
	// Witnesses are independent probes consulted with this one. Conflicting
	// definitive verdicts end in CONFLICTING_EVIDENCE, which nothing overrides;
	// CONFIRMED_ABSENT requires every probe to confirm absence. A witness
	// cannot itself have witnesses.
	Witnesses []ReconcileConfig `yaml:"witnesses,omitempty"`
}

// TimeoutDuration parses the reconcile probe timeout, defaulting to 10s.
func (r *ReconcileConfig) TimeoutDuration() (time.Duration, error) {
	if r == nil || strings.TrimSpace(r.Timeout) == "" {
		return 10 * time.Second, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(r.Timeout))
	if err != nil {
		return 0, fmt.Errorf("invalid reconcile.timeout %q: %w", r.Timeout, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("reconcile.timeout must be positive, got %q", r.Timeout)
	}
	return d, nil
}

// RenderedCommand holds a shell command whose input placeholders reference
// environment variables rather than raw interpolated values, preventing shell
// injection regardless of input characters.
type RenderedCommand struct {
	Command string
	Env     []string
}

// TimeoutDuration parses the action's attempt timeout, defaulting to 60s.
func (a Action) TimeoutDuration() (time.Duration, error) {
	d, err := a.attempt(a.Timeout)
	if err != nil {
		return 0, err
	}
	if d == 0 {
		return DefaultTimeout, nil
	}
	return d, nil
}

// TimeoutDuration is the attempt timeout: the time limit of one call to the target.
func (t TargetConfig) TimeoutDuration() time.Duration {
	if d, err := t.attempt(t.Timeout); err == nil && d > 0 {
		return min(d, MaxTargetTimeout)
	}
	return 30 * time.Second
}

// VerifyTimeoutDuration parses the action's verify_cmd timeout, defaulting to 30s.
func (a Action) VerifyTimeoutDuration() (time.Duration, error) {
	if strings.TrimSpace(a.VerifyTimeout) == "" {
		return 30 * time.Second, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(a.VerifyTimeout))
	if err != nil {
		return 0, fmt.Errorf("invalid verify_timeout %q: %w", a.VerifyTimeout, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("verify_timeout must be positive, got %q", a.VerifyTimeout)
	}
	return d, nil
}

// StarterTargetAddr is where the starter's target is: seigo example-target.
const StarterTargetAddr = "127.0.0.1:7701"

// StarterYAML returns the default seigo.yaml written by `seigo init`. All that
// it reaches is on this machine and harmless.
func StarterYAML() string {
	return `version: 1

# What agents may reach through seigo serve: /proxy/default/... for HTTP and
# /mcp/default for MCP. This one is a stand-in that moves nothing; start it with
# "seigo example-target". Then put your own API or MCP server here.
targets:
  default:
    base_url: http://` + StarterTargetAddr + `
    policy:
      default: allow                          # without it, what no rule matches is refused
      require_approval_if: ["amount > 100"]   # an operator decides
      deny_if: ["amount > 1000"]              # never sent
    # A write needs a name for what it is for, so that a repeat is told from a second
    # one. An SDK sends a key. Most MCP clients cannot, so say here which arguments
    # name the write, such as [customer_id, invoice_id].
    effect_identity: [amount]
    # Seigo adds the credential from its own environment. Agents never see it.
    # secret_refs:
    #   - { name: api, provider: env, ref: MY_API_TOKEN, header: Authorization, format: "Bearer {{secret}}" }

# Who may reach what. An agent that is not listed, or a target that is not in its
# list, is refused. "agent" has the token in SEIGO_AGENT_TOKEN.
agent_targets:
  agent: [default]

# For "seigo run", without a server. Local example only. Replace with an
# operator-reviewed command and check.
actions:
  example.record:
    description: "Append a local receipt and check the recorded run ID"
    command: 'printf "%s\n" "$SEIGO_RUN_ID" >> .seigo/example.log'
    verify_cmd: 'grep -Fxq "$SEIGO_RUN_ID" .seigo/example.log'
    timeout: "5s"
    policy: { default: allow }
`
}

// Load reads and validates an seigo.yaml file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg, _, err := parse(path, data)
	if err != nil {
		return nil, err
	}
	cfg.RegisterBrokerEnv()
	return cfg, nil
}

// parse reads a file of either version. notes are the defaults that the
// version 2 compiler filled in.
func parse(path string, data []byte) (*Config, *compilation, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	var head struct {
		Version int `yaml:"version"`
	}
	if err := root.Decode(&head); err == nil && head.Version == 2 {
		cfg, comp, err := compileV2(data)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid config %s: %w", path, err)
		}
		return cfg, comp, nil
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := errors.Join(rejectNullGrants(&root), cfg.Validate()); err != nil {
		return nil, nil, fmt.Errorf("invalid config %s: %w", path, err)
	}
	cfg.closeGrants()
	return &cfg, nil, nil
}

// Validate checks structural and semantic invariants of seigo.yaml.
func (c *Config) Validate() error {
	if c.Version != 1 {
		return fmt.Errorf("unsupported config version %d (expected 1 or 2)", c.Version)
	}
	if len(c.Actions) == 0 && len(c.Targets) == 0 && (c.Shadow == nil || len(c.Shadow.Apps) == 0) {
		return errors.New("at least one action, target or shadow app must be configured")
	}
	if err := errors.Join(c.validateShadow(), c.validateRisk(), c.validateLeaseResources(), c.validateGrants(), c.validateSearchAttributes(), c.validateCallbacks()); err != nil {
		return err
	}
	for name, act := range c.Actions {
		if !validActionName.MatchString(name) {
			return fmt.Errorf("invalid action name %q (must match %s)", name, validActionName.String())
		}
		if strings.TrimSpace(act.Command) == "" {
			return fmt.Errorf("action %q: command is required", name)
		}
		if err := validateTemplateQuoting(act.Command); err != nil {
			return fmt.Errorf("action %q command: %w", name, err)
		}
		attempt, err := act.TimeoutDuration()
		if err == nil {
			err = act.Timeouts.validate(attempt)
		}
		if err != nil {
			return fmt.Errorf("action %q: %w", name, err)
		}
		if strings.TrimSpace(act.VerifyCmd) != "" {
			if err := validateTemplateQuoting(act.VerifyCmd); err != nil {
				return fmt.Errorf("action %q verify_cmd: %w", name, err)
			}
			if _, err := act.VerifyTimeoutDuration(); err != nil {
				return fmt.Errorf("action %q: %w", name, err)
			}
		}
		if act.Reconcile != nil {
			if err := validateReconcileConfig(name, act.Reconcile); err != nil {
				return err
			}
		}
		if act.Policy != nil {
			if err := validatePolicyConfig("action "+name, act.Policy); err != nil {
				return err
			}
		}
		if err := act.validateIdentity(); err != nil {
			return fmt.Errorf("action %q: %w", name, err)
		}
		if err := validateActionEffect(name, act, c.Actions); err != nil {
			return err
		}
	}
	if c.CircuitBreaker != nil {
		if err := validatePolicyConfig("circuit_breaker", c.CircuitBreaker); err != nil {
			return err
		}
		if c.CircuitBreaker.Default != "" {
			return errors.New("circuit_breaker only limits and has no default: set policy.default of each target or action")
		}
	}
	for name, tgt := range c.Targets {
		if !validActionName.MatchString(name) {
			return fmt.Errorf("invalid target name %q", name)
		}
		u, err := url.Parse(strings.TrimSpace(tgt.BaseURL))
		if tgt.Worker {
			if err := tgt.validateWorker(); err != nil {
				return fmt.Errorf("target %q: %w", name, err)
			}
		} else if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("target %q: invalid base_url %q (must be http:// or https:// with host)", name, redactURL(tgt.BaseURL))
		}
		attempt, err := tgt.attempt(tgt.Timeout)
		if err == nil && attempt > MaxTargetTimeout {
			err = fmt.Errorf("the attempt timeout of %s is over the limit of %s", attempt, MaxTargetTimeout)
		}
		if err == nil {
			err = tgt.Timeouts.validate(tgt.TimeoutDuration())
		}
		if err != nil {
			return fmt.Errorf("target %q: %w", name, err)
		}
		if tgt.Policy != nil {
			if err := validatePolicyConfig("target "+name, tgt.Policy); err != nil {
				return err
			}
		}
		switch tgt.Disclosure() {
		case DiscloseNone, DiscloseClass, DiscloseRuleID, DiscloseRuleText:
		default:
			return fmt.Errorf("target %q: agent_feedback.disclosure must be none, class, rule_id or rule_text", name)
		}
		if tgt.Reconcile != nil {
			if err := validateReconcileConfig("target "+name, tgt.Reconcile); err != nil {
				return err
			}
		}
		if err := tgt.validateIdentity(); err != nil {
			return fmt.Errorf("target %q: %w", name, err)
		}
		if err := validateTargetEffect(name, tgt); err != nil {
			return err
		}
		if err := tgt.validateMCPIdempotency(); err != nil {
			return fmt.Errorf("target %q: %w", name, err)
		}
		if err := validateSecretRefs("target "+name, tgt.SecretRefs); err != nil {
			return err
		}
		if len(tgt.SecretRefs) > 0 && strings.TrimSpace(tgt.BaseURL) != "" {
			if u, err := url.Parse(strings.TrimSpace(tgt.BaseURL)); err == nil && strings.EqualFold(u.Scheme, "http") && !LoopbackHost(u.Hostname()) {
				return fmt.Errorf("target %q: refusing to send brokered secrets over plaintext http:// to non-loopback host %q (use https:// or a loopback IP address)", name, u.Hostname())
			}
		}
		for _, m := range tgt.MCPPassthroughMethods {
			if m == "" || strings.TrimSpace(m) != m {
				return fmt.Errorf("target %q: mcp_passthrough_methods entry %q must be a non-empty exact method name", name, m)
			}
			if strings.EqualFold(m, "tools/call") {
				return fmt.Errorf("target %q: mcp_passthrough_methods cannot include tools/call (it is always admitted)", name)
			}
		}
	}
	return nil
}

func validateSecretRefs(scope string, refs []SecretRef) error {
	seen := make(map[string]bool, len(refs))
	for _, r := range refs {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return fmt.Errorf("%s: secret_ref name is required", scope)
		}
		if seen[name] {
			return fmt.Errorf("%s: duplicate secret_ref name %q", scope, name)
		}
		seen[name] = true
		switch strings.ToLower(strings.TrimSpace(r.Provider)) {
		case "env", "file", "vault":
		default:
			return fmt.Errorf("%s: secret_ref %q has unsupported provider %q (expected env, file, or vault)", scope, name, r.Provider)
		}
		if strings.TrimSpace(r.Ref) == "" {
			return fmt.Errorf("%s: secret_ref %q ref is required", scope, name)
		}
		if strings.TrimSpace(r.Header) == "" && strings.TrimSpace(r.URLVar) == "" {
			return fmt.Errorf("%s: secret_ref %q must specify header or url_var", scope, name)
		}
	}
	return nil
}

func validatePolicyConfig(scope string, p *PolicyConfig) error {
	switch p.Default {
	case "", DefaultDeny, DefaultRequireApproval, DefaultAllow:
	default:
		return fmt.Errorf("%s: policy default %q must be deny, require_approval or allow", scope, p.Default)
	}
	if strings.TrimSpace(p.Window) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(p.Window))
		if err != nil || d <= 0 {
			return fmt.Errorf("%s: invalid policy window %q", scope, p.Window)
		}
	}
	if p.Currency != "" {
		if _, err := model.ParseCurrency(p.Currency); err != nil {
			return fmt.Errorf("%s: policy currency: %w", scope, err)
		}
	} else if p.CurrencyField != "" {
		return fmt.Errorf("%s: policy currency_field has no use without currency", scope)
	}
	if p.MaxRunsPerWindow < 0 || p.MaxOpenUncertain < 0 {
		return fmt.Errorf("%s: policy limits must be non-negative", scope)
	}
	validateRule := func(kind, expr string) error {
		s := strings.TrimSpace(expr)
		ops := []string{">=", "<=", "==", "!=", ">", "<", " in "}
		for _, op := range ops {
			idx := strings.Index(s, op)
			if idx <= 0 {
				continue
			}
			field := strings.TrimSpace(s[:idx])
			val := strings.TrimSpace(s[idx+len(op):])
			if field == "" || val == "" {
				return fmt.Errorf("%s: malformed %s rule %q", scope, kind, expr)
			}
			opTrim := strings.TrimSpace(op)
			if opTrim == ">" || opTrim == ">=" || opTrim == "<" || opTrim == "<=" {
				if _, err := model.ParseDecimal(strings.Trim(val, `"'`)); err != nil {
					return fmt.Errorf("%s: %s rule %q requires numeric threshold", scope, kind, expr)
				}
			}
			return nil
		}
		return fmt.Errorf("%s: unsupported or missing operator in %s rule %q", scope, kind, expr)
	}
	for _, r := range p.DenyIf {
		if err := validateRule("deny_if", r); err != nil {
			return err
		}
	}
	for _, r := range p.RequireApprovalIf {
		if err := validateRule("require_approval_if", r); err != nil {
			return err
		}
	}
	for _, r := range p.AutoApproveIf {
		if err := validateRule("auto_approve_if", r); err != nil {
			return err
		}
	}
	return nil
}

func validateReconcileConfig(actionName string, rc *ReconcileConfig) error {
	if _, err := rc.TimeoutDuration(); err != nil {
		return fmt.Errorf("action %q: %w", actionName, err)
	}
	for i := range rc.Witnesses {
		wc := &rc.Witnesses[i]
		if len(wc.Witnesses) > 0 {
			return fmt.Errorf("action %q reconcile.witnesses[%d]: a witness cannot have witnesses", actionName, i)
		}
		if err := validateReconcileConfig(fmt.Sprintf("%s witness %d", actionName, i), wc); err != nil {
			return err
		}
	}
	for _, in := range rc.ProbeInputs {
		if !validProbeInput.MatchString(in) {
			return fmt.Errorf("action %q reconcile.probe_inputs entry %q must be a simple identifier", actionName, in)
		}
		if strings.HasPrefix(in, "_") {
			return fmt.Errorf("action %q reconcile.probe_inputs entry %q: server-owned (_-prefixed) inputs are never visible to probes", actionName, in)
		}
	}
	if err := validateSecretRefs("action "+actionName+" reconcile", rc.SecretRefs); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(rc.Driver)) {
	case "http":
		if strings.TrimSpace(rc.URL) == "" {
			return fmt.Errorf("action %q reconcile.url is required for http driver", actionName)
		}
		if strings.TrimSpace(rc.JSONField) == "" || strings.TrimSpace(rc.JSONEquals) == "" {
			return fmt.Errorf("action %q: the http driver needs reconcile.json_field and reconcile.json_equals: a status alone does not prove that the write was made. "+
				"Name a field of the answer and the value that it has then, for example json_field: status and json_equals: succeeded. "+
				"A status counts as absent only if absent_status names it, for example absent_status: [404]", actionName)
		}
		committed := rc.CommittedStatus
		if len(committed) == 0 {
			committed = []int{200}
		}
		for _, status := range rc.AbsentStatus {
			if slices.Contains(committed, status) {
				return fmt.Errorf("action %q: HTTP %d cannot be in reconcile.absent_status and count as committed (committed_status, by default 200)", actionName, status)
			}
		}
	case "sql", "postgres":
		if strings.TrimSpace(rc.DSN) == "" && rc.DSNEnv == "" {
			return fmt.Errorf("action %q reconcile.dsn is required for %s driver", actionName, rc.Driver)
		}
		if rc.DSNEnv != "" && (rc.DSN != "" || !reconcileEnvName.MatchString(rc.DSNEnv)) {
			return fmt.Errorf("action %q reconcile.dsn_env must be the name of an environment variable, and dsn is not set with it", actionName)
		}
		if strings.TrimSpace(rc.Query) == "" {
			return fmt.Errorf("action %q reconcile.query is required for %s driver", actionName, rc.Driver)
		}
	case "stripe":
		if strings.TrimSpace(rc.Resource) == "" {
			return fmt.Errorf("action %q reconcile.resource is required for stripe driver", actionName)
		}
		if rc.MetadataKey != "" && !stripeMetadataKey.MatchString(rc.MetadataKey) {
			return fmt.Errorf("action %q reconcile.metadata_key must be 1 to 40 letters, digits, _ or -", actionName)
		}
	case "github":
		if strings.TrimSpace(rc.Repo) == "" {
			return fmt.Errorf("action %q reconcile.repo is required for github driver", actionName)
		}
	case "git":
		if strings.TrimSpace(rc.Repository) == "" || strings.TrimSpace(rc.Branch) == "" || !reconcileGitOID.MatchString(rc.BaseSHA) || !reconcileEnvName.MatchString(rc.SigningKeyEnv) {
			return fmt.Errorf("action %q git reconciliation requires repository, branch, full base_sha and signing_key_env", actionName)
		}
		if len(rc.VerifyCommand) > 0 && strings.TrimSpace(rc.VerifyCommand[0]) == "" {
			return fmt.Errorf("action %q git verify_command executable is empty", actionName)
		}
	case "deploy", "object":
		u, err := url.Parse(rc.URL)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("action %q reconciliation requires an HTTP(S) URL without credentials or fragment", actionName)
		}
		if len(rc.SecretRefs) != 0 {
			return fmt.Errorf("action %q state probes do not support secret_refs", actionName)
		}
		if strings.EqualFold(strings.TrimSpace(rc.Driver), "deploy") {
			switch rc.Provider {
			case "", "http", "k8s", "vercel", "fly":
			default:
				return fmt.Errorf("action %q unsupported deployment provider", actionName)
			}
			runBound := false
			for _, field := range reconcileStateField.FindAllStringSubmatch(rc.DeploymentID+rc.RevisionID, -1) {
				if field[1] != "action" {
					runBound = true
				}
			}
			if !runBound {
				return fmt.Errorf("action %q deployment_id or revision_id must reference this run", actionName)
			}
		} else {
			if rc.ContentLength != nil && *rc.ContentLength < 0 {
				return fmt.Errorf("action %q content_length must be nonnegative", actionName)
			}
			runBound := false
			for _, field := range reconcileStateField.FindAllStringSubmatch(rc.ExpectedETag, -1) {
				if field[1] != "action" {
					runBound = true
				}
			}
			for k, v := range rc.Metadata {
				if !reconcileMetadataKey.MatchString(k) {
					return fmt.Errorf("action %q invalid object metadata key", actionName)
				}
				for _, field := range reconcileStateField.FindAllStringSubmatch(v, -1) {
					if field[1] != "action" {
						runBound = true
					}
				}
			}
			if !runBound {
				return fmt.Errorf("action %q object reconciliation requires a run-bound expected_etag or metadata constraint", actionName)
			}
		}
	case "pack":
		if rc.PackFile == "" || rc.PackAttestation == "" {
			return fmt.Errorf("action %q reconcile.pack_file and reconcile.pack_attestation are required for pack driver: seigo probe verify --attest writes the attestation", actionName)
		}
		if key, err := base64.StdEncoding.Strict().DecodeString(rc.PackKey); err != nil || len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("action %q reconcile.pack_key must be the base64 of the 32-byte Ed25519 public key that signed the attestation", actionName)
		}
		if len(rc.ProbeInputs) > 0 {
			return fmt.Errorf("action %q reconcile.probe_inputs: a probe pack sees only the run ID and the idempotency key", actionName)
		}
		for _, ref := range rc.SecretRefs {
			if strings.TrimSpace(ref.URLVar) != "" || strings.TrimSpace(ref.Header) == "" {
				return fmt.Errorf("action %q reconcile.secret_refs %q: a probe pack takes secrets only in a header", actionName, ref.Name)
			}
		}
	case "cmd":
		if strings.TrimSpace(rc.ProbeCmd) == "" {
			return fmt.Errorf("action %q reconcile.probe_cmd is required for cmd driver", actionName)
		}
		if err := validateTemplateQuoting(rc.ProbeCmd); err != nil {
			return fmt.Errorf("action %q reconcile.probe_cmd: %w", actionName, err)
		}
	default:
		return fmt.Errorf("action %q: unsupported reconcile.driver %q (expected http, sql, postgres, stripe, github, cmd, git, deploy, object, or pack)", actionName, rc.Driver)
	}
	return nil
}

// SortedActionNames returns configured action names in deterministic order.
func (c *Config) SortedActionNames() []string {
	names := make([]string, 0, len(c.Actions))
	for name := range c.Actions {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RenderCommand safely binds inputs to environment variables (`SEIGO_INPUT_<N>`)
// and substitutes template placeholders with shell-safe variable references
// (`"${SEIGO_INPUT_<N>}"` outside quotes, `${SEIGO_INPUT_<N>}` inside double quotes).
//
// Because untrusted input values never enter the shell parser, metacharacters
// such as `;`, `|`, `&`, `$(...)`, backticks, quotes, and globs cannot execute.
func RenderCommand(tmplStr string, inputs map[string]string) (RenderedCommand, error) {
	if err := validateTemplateQuoting(tmplStr); err != nil {
		return RenderedCommand{}, err
	}
	for k, v := range inputs {
		if strings.ContainsRune(v, '\x00') {
			return RenderedCommand{}, fmt.Errorf("input %q contains forbidden null byte", k)
		}
	}

	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	env := make([]string, 0, len(keys))
	unquotedRefs := make(map[string]string, len(keys))
	doubleQuotedRefs := make(map[string]string, len(keys))
	for i, k := range keys {
		envName := fmt.Sprintf("SEIGO_INPUT_%d", i)
		env = append(env, envName+"="+inputs[k])
		unquotedRefs[k] = fmt.Sprintf(`"${%s}"`, envName)
		doubleQuotedRefs[k] = fmt.Sprintf(`${%s}`, envName)
	}

	// Render token-by-token so placeholders inside double quotes expand without
	// nested quotes, while unquoted placeholders get wrapped in double quotes.
	rendered, err := renderWithQuoteAwareness(tmplStr, unquotedRefs, doubleQuotedRefs)
	if err != nil {
		return RenderedCommand{}, err
	}
	return RenderedCommand{
		Command: rendered,
		Env:     env,
	}, nil
}

// validateTemplateQuoting rejects `{{...}}` inside POSIX single quotes because
// environment variable expansion does not occur inside single quotes.
func validateTemplateQuoting(s string) error {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle && ch == '{' && i+1 < len(s) && s[i+1] == '{' {
			return errors.New("template placeholder {{...}} inside single quotes is not allowed; use double quotes or unquoted {{.key}}")
		}
	}
	return nil
}

func renderWithQuoteAwareness(tmplStr string, unquotedRefs, doubleQuotedRefs map[string]string) (string, error) {
	var out strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(tmplStr); {
		ch := tmplStr[i]
		if escaped {
			out.WriteByte(ch)
			escaped = false
			i++
			continue
		}
		if ch == '\\' && !inSingle {
			out.WriteByte(ch)
			escaped = true
			i++
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			out.WriteByte(ch)
			i++
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			out.WriteByte(ch)
			i++
			continue
		}
		if !inSingle && ch == '{' && i+1 < len(tmplStr) && tmplStr[i+1] == '{' {
			end := strings.Index(tmplStr[i+2:], "}}")
			if end < 0 {
				return "", errors.New("unclosed template expression '{{'")
			}
			expr := tmplStr[i : i+2+end+2]
			refs := unquotedRefs
			if inDouble {
				refs = doubleQuotedRefs
			}
			val, err := evalSingleExpr(expr, refs)
			if err != nil {
				return "", err
			}
			out.WriteString(val)
			i += 2 + end + 2
			continue
		}
		out.WriteByte(ch)
		i++
	}
	return out.String(), nil
}

func evalSingleExpr(expr string, refs map[string]string) (string, error) {
	t, err := template.New("expr").Option("missingkey=error").Parse(expr)
	if err != nil {
		return "", fmt.Errorf("parse command template %q: %w", expr, err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, refs); err != nil {
		return "", fmt.Errorf("render command template %q: %w", expr, err)
	}
	return buf.String(), nil
}

// WriteStarter writes the starter seigo.yaml if it does not already exist.
// Returns (true, nil) if created, (false, nil) if already present.
func WriteStarter(dir string) (bool, error) {
	path := filepath.Join(dir, DefaultConfigFile)
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !os.IsNotExist(err) {
		return false, err
	}
	if err := os.WriteFile(path, []byte(StarterYAML()), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

// Validate checks a standalone reconciliation configuration before construction.
func (r *ReconcileConfig) Validate() error {
	if r == nil {
		return nil
	}
	return validateReconcileConfig("reconcile", r)
}
