package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/backlog"
	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/diskspace"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/metrics"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/speculate"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tx"
)

// Options configures the headless Seigo HTTP/MCP proxy and Control Plane server.
type Options struct {
	PublicURL     string // trusted external HTTPS origin for DPoP; forwarded headers are ignored
	RequireDPoP   bool
	AllowCNOnly   bool
	NotifyWebhook *notify.Webhook
	WebhookURL    string
	WebhookFormat notify.Format
	WebhookChatID string
	Config        *config.Config
	Store         store.Backend
	Identity      *proof.Identity
	Engine        *engine.Engine
	Notifier      *alert.Notifier
	Auth          AuthConfig
	// InsecureLocalDev makes everybody an operator while Auth names nobody.
	// Without it such a server refuses every request. The caller must bind a
	// loopback address only.
	InsecureLocalDev bool
	MaxBodyBytes     int64
	WorkDir          string
	StateDir         string
	BackendKind      string
	Version          string
	Drivers          map[string]reconcile.Driver
	// PendingStaleAfter overrides store.DefaultPendingStaleAfter (tests).
	PendingStaleAfter time.Duration
	// HTTPClient overrides the outbound HTTP client (used by RFC-005 DST).
	HTTPClient *http.Client
	// OwnerID overrides the server's dispatch owner identifier (used by RFC-005 DST).
	OwnerID string
	// Now overrides the clock used for timestamps (used by RFC-005 DST).
	Now func() time.Time
	// Metrics counts what this server does. Nil: a registry of its own.
	Metrics *metrics.Registry
	// MinFreeDisk is how many bytes the disk of StateDir needs. With less the health
	// check says "degraded". 0: it is not looked at.
	MinFreeDisk uint64
	// NewRunID overrides run ID generation (used by RFC-005 DST for deterministic event hashes).
	NewRunID func() string
	// TrustedProxy allows X-Forwarded-Proto/X-Forwarded-Host when deriving canonical DPoP origin.
	TrustedProxy bool
	// AllowShellActions lets HTTP control-plane routes (approve, probe, saga
	// repair and compensation) execute configured CLI shell actions and their
	// command probes on the server host. Off by default. Shell actions are NOT sandboxed: the command runs
	// as the server's OS user and can read any file that user can read,
	// including file-provider secrets. It gives no credential isolation.
	AllowShellActions bool
	// Authority is the incarnation that leases and approval tokens are issued
	// under. Nil: that of the store, which this server then does not advance.
	Authority *authority.Authority
	// APPABudgetBits overrides appa_budget_bits of the configuration.
	APPABudgetBits *int64
	// AllowLocalShadowVerify lets authenticated operators run the verify
	// command of a shadow app on this host. Off by default. The command is NOT
	// sandboxed and usually runs code that an agent wrote.
	AllowLocalShadowVerify bool
	// StrictShadowMasking makes shadow database cloning fail closed on unlabelled
	// databases unless allow_unmasked: true is explicitly configured.
	StrictShadowMasking bool
	// Logger gets the log of the server. Nil: as text on Warnings.
	Logger *slog.Logger
	// Warnings is where the log goes without a Logger (default os.Stderr).
	Warnings io.Writer
	// IFCEnvelopeKeys are Ed25519 keys, besides the server identity, whose
	// signed labeled envelopes (X-Seigo-IFC-Envelope) the sink guard trusts.
	IFCEnvelopeKeys []ed25519.PublicKey
	// IFCExceptions verifies declassification/endorsement exceptions sent in
	// X-Seigo-IFC-Exceptions. Nil refuses every exception.
	IFCExceptions *ifc.ExceptionAuthority
	// Authenticator identifies callers that Auth does not know. Nil: there are none.
	Authenticator Authenticator
	// Keys are the keys that the server's own records may have, from its key
	// history (proof.ServerKeyring). Nil: only the key of Identity.
	Keys *proof.Keyring
}

// Server exposes the headless transparent REST effect proxy (/proxy/<target>/*),
// Streamable-HTTP MCP proxy (/mcp/<target>), and Control Plane REST + SSE API (/v1/*).
type Server struct {
	publicURL    string
	requireDPoP  bool
	allowCNOnly  bool
	trustedProxy bool
	allowShell   bool
	insecure     bool // no authentication, by --insecure-local-dev
	// allowShadowVerify permits the unsandboxed shadow verify command.
	allowShadowVerify   bool
	strictShadowMasking bool
	dpop                *lease.DPoPVerifier
	notifyWebhook       *notify.Webhook
	webhookURL          string
	webhookFormat       notify.Format
	webhookChatID       string
	speculation         *speculate.Cache
	gitFence            *gitfence.Controller
	gitSlots            *gitSlots
	cfg                 *config.Config
	store               store.Backend
	identity            *proof.Identity
	engine              *engine.Engine
	notifier            *alert.Notifier
	auth                AuthConfig
	authenticator       Authenticator
	keys                *proof.Keyring // what the server trusts for its own records
	maxBodyBytes        int64
	ownerID             string
	// after is time.After. Tests replace it to see how long an event stream waits.
	after func(time.Duration) <-chan time.Time
	// pendingStaleAfter bounds how long a crashed creator can hold a key in PENDING.
	pendingStaleAfter time.Duration
	// simulated keeps the time that a probe really took out of the evidence.
	simulated       bool
	workDir         string
	stateDir        string
	backendKind     string
	version         string
	drivers         map[string]reconcile.Driver
	txCoord         *tx.Coordinator
	guards          *guard.Kernel
	airlock         *airlock.Airlock
	concurrency     *concurrency.Controller
	leases          *lease.Manager
	epochs          *epoch.Tracker
	broker          *broker.Broker
	ifcTracker      *ifc.Tracker
	ifcScopes       *ifc.ScopeManager
	ifcLabels       ifc.Vocabulary
	authority       *authority.Authority
	ifcEnvelopeKeys []ed25519.PublicKey
	ifcExceptions   *ifc.ExceptionAuthority
	memory          *memory.Store
	httpClient      *http.Client // sends every request on a connection of its own
	readClient      *http.Client // reuses connections: see clientForRead
	limits          *overload
	waits           *waitBus          // who waits for a run
	callbacks       *notify.Callbacks // nil without an identity
	nowFn           func() time.Time
	abandon         *epoch.Coordinator
	newRunIDFn      func() string
	mux             *http.ServeMux

	shadow         *shadow.Manager
	shadowCaptures *backlog.Queue
	rules          *rules.Engine
	ruleCatches    *backlog.Queue // counts for rules, apart from captures so that neither can starve the other
	log            *slog.Logger
	metrics        *metrics.Registry
	minFreeDisk    uint64
	diskSpace      func(dir string) (diskspace.Space, error)
	diskSaid       atomic.Int32 // the diskLevel that the log has
	warnings       io.Writer    // log, for code that writes text
	skippedRows    sync.Map     // rows that recovery could not read and has logged

	active   inFlight // requests and sweeps
	sending  effectkernel.Active
	stopping chan struct{}      // closed when the server begins to stop
	tail     eventTail          // reads new events for every stream
	cut      context.Context    // ends when a stopping server runs out of time
	cutOff   context.CancelFunc // ends cut

	// testHookBeforeExecGuards is nil outside tests.
	testHookBeforeExecGuards func(store.RunRecord)
}

// New constructs a Server ready to mount on an http.Server or httptest.Server.
func New(opts Options) *Server {
	cfg := opts.Config
	if cfg == nil {
		cfg = &config.Config{Version: 1, Actions: map[string]config.Action{}, Targets: map[string]config.TargetConfig{}}
	}
	cfg.RegisterBrokerEnv() // T11: keep broker-held env out of child processes
	eng := opts.Engine
	if eng == nil {
		eng = engine.New(cfg, opts.Store, opts.Identity, opts.WorkDir)
		eng.Notifier = opts.Notifier
		eng.Now = opts.Now
	}
	txCoord := tx.NewCoordinatorWithBackend(opts.Identity, opts.Store)
	if opts.Config != nil {
		cfg := opts.Config
		txCoord.SetEffectResolver(func(action string) string { return cfg.Actions[action].Effect })
	}
	// One kernel for the process: with two, a limit kept in memory counts twice.
	gk := guard.New(opts.Store, opts.Identity)
	eng.Guards = gk
	effectkernel.QueueLocks(gk, cfg)
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	ownerID := strings.TrimSpace(opts.OwnerID)
	if ownerID == "" {
		ownerID = fmt.Sprintf("srv-%d-%s", os.Getpid(), newRunID())
	}
	httpClient, readClient := opts.HTTPClient, opts.HTTPClient
	if httpClient == nil {
		// Disable keep-alives (prevents silent net/http POST retry on TCP EOF),
		// disable automatic redirects (prevents SSRF/cross-origin redirect leaks),
		// and omit hardcoded client Timeout so per-target reqCtx timeouts govern.
		httpClient = &http.Client{
			Transport: &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		readClient = &http.Client{
			Transport:     &http.Transport{MaxIdleConns: 64, MaxIdleConnsPerHost: 16, IdleConnTimeout: 30 * time.Second},
			CheckRedirect: httpClient.CheckRedirect,
		}
	}
	limits, err := cfg.Limits()
	if err != nil { // Validate refuses such a file
		limits = config.DefaultOverload
	}
	queue, err := cfg.LockQueue()
	if err != nil {
		queue = config.LockQueue{}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	newRunIDFn := opts.NewRunID
	if newRunIDFn == nil {
		newRunIDFn = newRunID
	}
	registry := opts.Metrics
	if registry == nil {
		registry = metrics.New()
	}
	s := &Server{
		metrics:             registry,
		minFreeDisk:         opts.MinFreeDisk,
		diskSpace:           diskspace.Of,
		publicURL:           strings.TrimRight(opts.PublicURL, "/"),
		requireDPoP:         opts.RequireDPoP,
		allowCNOnly:         opts.AllowCNOnly,
		trustedProxy:        opts.TrustedProxy,
		strictShadowMasking: opts.StrictShadowMasking,
		dpop:                lease.NewDPoPVerifier(lease.NewDPoPReplayCache(opts.Store)),
		notifyWebhook:       opts.NotifyWebhook,
		webhookURL:          opts.WebhookURL,
		webhookFormat:       opts.WebhookFormat,
		webhookChatID:       opts.WebhookChatID,
		speculation:         speculate.NewCache(speculate.CacheOptions{}),
		cfg:                 cfg,
		store:               opts.Store,
		identity:            opts.Identity,
		engine:              eng,
		notifier:            opts.Notifier,
		auth:                opts.Auth,
		insecure:            opts.InsecureLocalDev && !opts.Auth.Enabled() && !opts.RequireDPoP,
		maxBodyBytes:        maxBody,
		ownerID:             ownerID,
		after:               time.After,
		simulated:           opts.Now != nil,
		pendingStaleAfter: func() time.Duration {
			if opts.PendingStaleAfter > 0 {
				return opts.PendingStaleAfter
			}
			return store.DefaultPendingStaleAfter
		}(),
		workDir:     opts.WorkDir,
		stateDir:    opts.StateDir,
		backendKind: opts.BackendKind,
		version:     opts.Version,
		drivers:     opts.Drivers,
		txCoord:     txCoord,
		guards:      gk,
		airlock:     gk.Airlock,
		concurrency: gk.Concurrency,
		leases:      gk.Leases,
		epochs:      gk.Epochs,
		broker:      broker.New(),
		ifcTracker:  ifc.NewTracker(opts.Store),
		memory:      memory.New(opts.Store, opts.Identity, memory.Options{}),
		httpClient:  httpClient,
		readClient:  readClient,
		limits:      newOverload(limits, queue, maxBody),
		waits:       newWaitBus(opts.Store, limits.Waiters),
		nowFn:       nowFn,
		abandon:     &epoch.Coordinator{KV: opts.Store, Now: nowFn},
		newRunIDFn:  newRunIDFn,
		mux:         http.NewServeMux(),
		stopping:    make(chan struct{}),
	}
	s.cut, s.cutOff = context.WithCancel(context.Background())
	s.authenticator, s.keys = opts.Authenticator, opts.Keys
	if v, err := opts.Identity.Verifier(); s.keys == nil && err == nil {
		s.keys = proof.Trust(v)
	}
	if opts.Identity != nil {
		s.callbacks = notify.NewCallbacks(opts.Identity, cfg.AllowsCallback, nowFn)
	}
	if s.authority = opts.Authority; s.authority == nil {
		s.authority = authority.New(opts.Store, "", nowFn)
	}
	s.leases.UseAuthority(s.authority)
	s.ifcScopes = ifc.NewScopeManager(opts.Store, s.ifcTracker, nowFn)
	allowance := int64(ifc.DefaultBudgetBits)
	if s.cfg != nil && s.cfg.APPABudgetBits != nil {
		allowance = *s.cfg.APPABudgetBits
	}
	if opts.APPABudgetBits != nil {
		allowance = *opts.APPABudgetBits
	}
	s.ifcScopes.UseLedger(opts.Identity, allowance)
	if b := s.cfg.APPALabelBudgetBits; b != nil {
		s.ifcScopes.UseLabelBudget(*b)
	}
	if q, err := s.cfg.ExitQuantum(); err == nil { // Validate refuses a bad one
		s.ifcScopes.UseExitQuantum(q)
	}
	if s.ifcLabels, err = labelVocabulary(s.cfg); err != nil {
		// seigo serve refuses such a file (CheckLabels). Without it only the built-in
		// labels are registered.
		s.ifcLabels, _ = ifc.NewVocabulary()
	}
	s.ifcEnvelopeKeys = append([]ed25519.PublicKey(nil), opts.IFCEnvelopeKeys...)
	if opts.Identity != nil {
		s.ifcEnvelopeKeys = append(s.ifcEnvelopeKeys, opts.Identity.PublicKey)
	}
	s.ifcExceptions = opts.IFCExceptions
	s.gitSlots = newGitSlots()
	s.gitFence = gitfence.New(s.concurrency)
	if opts.Store != nil {
		s.gitFence = gitfence.NewWithBackend(opts.Store)
	}
	if s.warnings = opts.Warnings; s.warnings == nil {
		s.warnings = os.Stderr
	}
	if s.log = opts.Logger; s.log == nil {
		s.log, _ = logging.New(s.warnings, "text") // the format is known
	}
	s.warnings = logging.Lines(s.log)
	gk.Log = s.log
	eng.Metrics = s.metrics
	s.shadowCaptures = &backlog.Queue{Warnings: s.warnings, What: "shadow traffic"}
	s.ruleCatches = &backlog.Queue{Warnings: s.warnings, What: "rule catch"}
	s.rules = newRuleEngine(opts.Store)
	s.allowShell = opts.AllowShellActions
	if s.allowShell {
		fmt.Fprint(s.warnings, ShellActionsWarning)
	}
	s.allowShadowVerify = opts.AllowLocalShadowVerify
	if s.allowShadowVerify {
		fmt.Fprint(s.warnings, LocalShadowVerifyWarning)
	}
	s.registerRoutes()
	return s
}

// ShellActionsWarning is printed at startup when shell actions are enabled.
const ShellActionsWarning = `
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
WARNING: --allow-shell-actions is ON. HTTP approve, probe, repair and
compensate routes will execute configured shell commands on this host. Shell
actions are NOT SANDBOXED: they run as the server's OS user, can read any file
that user can (including file-provider secrets), and provide
NO credential isolation.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
`

// LocalShadowVerifyWarning is printed at startup when shadow sessions may run
// their verify command on this host.
const LocalShadowVerifyWarning = `
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
WARNING: --allow-local-shadow-verify is ON. When an operator verifies a shadow
session, its verify command runs on this host, usually on CODE WRITTEN BY AN
AGENT. It is NOT SANDBOXED: it runs as the server's OS user and can read any
file that user can, including the signing key and production databases. Read
the change before you verify it, or run this server where that is acceptable.
!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!
`

// problemTypeShellActionsDisabled: an HTTP route would execute a configured
// shell action but the server was not started with AllowShellActions.
const problemTypeShellActionsDisabled = "https://seigo.dev/problems/shell-actions-disabled"

func (s *Server) refuseShellAction(w http.ResponseWriter, run *store.RunRecord) {
	writeProblem(w, http.StatusForbidden, problemTypeShellActionsDisabled, "Shell Actions Disabled",
		"this run is a configured shell action; executing shell actions over HTTP is disabled (start the server with --allow-shell-actions; shell actions are not sandboxed)",
		map[string]any{"error": "shell_actions_disabled", "run_id": run.ID})
}

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "run_" + hex.EncodeToString(b)
}

func (s *Server) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) nowUTC() string {
	return s.now().Format("2006-01-02T15:04:05.000000Z")
}

func (s *Server) newRunID() string {
	if s != nil && s.newRunIDFn != nil {
		return s.newRunIDFn()
	}
	return newRunID()
}

func nowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
}
