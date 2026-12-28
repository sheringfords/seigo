package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/authority"
	"github.com/sheringfords/seigo/internal/backlog"
	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/memory"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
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
	// Warnings receives startup warnings (default os.Stderr).
	Warnings io.Writer
	// IFCEnvelopeKeys are Ed25519 keys, besides the server identity, whose
	// signed labeled envelopes (X-Seigo-IFC-Envelope) the sink guard trusts.
	IFCEnvelopeKeys []ed25519.PublicKey
	// IFCExceptions verifies declassification/endorsement exceptions sent in
	// X-Seigo-IFC-Exceptions. Nil refuses every exception.
	IFCExceptions *ifc.ExceptionAuthority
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
	allowShadowVerify bool
	dpop              *lease.DPoPVerifier
	notifyWebhook     *notify.Webhook
	webhookURL        string
	webhookFormat     notify.Format
	webhookChatID     string
	speculation       *speculate.Cache
	gitFence          *gitfence.Controller
	gitSlots          *gitSlots
	cfg               *config.Config
	store             store.Backend
	identity          *proof.Identity
	engine            *engine.Engine
	notifier          *alert.Notifier
	auth              AuthConfig
	maxBodyBytes      int64
	ownerID           string
	// after is time.After. Tests replace it to see how long an event stream waits.
	after func(time.Duration) <-chan time.Time
	// pendingStaleAfter bounds how long a crashed creator can hold a key in PENDING.
	pendingStaleAfter time.Duration
	workDir           string
	stateDir          string
	backendKind       string
	version           string
	drivers           map[string]reconcile.Driver
	txCoord           *tx.Coordinator
	guards            *guard.Kernel
	airlock           *airlock.Airlock
	concurrency       *concurrency.Controller
	leases            *lease.Manager
	epochs            *epoch.Tracker
	broker            *broker.Broker
	ifcTracker        *ifc.Tracker
	ifcScopes         *ifc.ScopeManager
	ifcLabels         ifc.Vocabulary
	authority         *authority.Authority
	ifcEnvelopeKeys   []ed25519.PublicKey
	ifcExceptions     *ifc.ExceptionAuthority
	memory            *memory.Store
	httpClient        *http.Client
	nowFn             func() time.Time
	abandon           *epoch.Coordinator
	newRunIDFn        func() string
	mux               *http.ServeMux

	shadow         *shadow.Manager
	shadowCaptures *backlog.Queue
	rules          *rules.Engine
	ruleCatches    *backlog.Queue // counts for rules, apart from captures so that neither can starve the other
	warnings       io.Writer
	skippedRows    sync.Map // rows that recovery could not read and has logged

	active   inFlight           // requests and sweeps
	stopping chan struct{}      // closed when the server begins to stop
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
	var txCoord *tx.Coordinator
	if opts.Store != nil {
		txCoord = tx.NewCoordinatorWithBackend(opts.Identity, opts.Store)
	} else {
		txCoord, _ = tx.NewCoordinator(opts.Identity, opts.StateDir)
	}
	if txCoord != nil && opts.Config != nil {
		cfg := opts.Config
		txCoord.SetEffectResolver(func(action string) string { return cfg.Actions[action].Effect })
	}
	// One kernel for the process: with two, a limit kept in memory counts twice.
	gk := guard.New(opts.Store, opts.Identity)
	eng.Guards = gk
	maxBody := opts.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = DefaultMaxBodyBytes
	}
	ownerID := strings.TrimSpace(opts.OwnerID)
	if ownerID == "" {
		ownerID = fmt.Sprintf("srv-%d-%s", os.Getpid(), newRunID())
	}
	httpClient := opts.HTTPClient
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
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	newRunIDFn := opts.NewRunID
	if newRunIDFn == nil {
		newRunIDFn = newRunID
	}
	s := &Server{
		publicURL:     strings.TrimRight(opts.PublicURL, "/"),
		requireDPoP:   opts.RequireDPoP,
		allowCNOnly:   opts.AllowCNOnly,
		trustedProxy:  opts.TrustedProxy,
		dpop:          lease.NewDPoPVerifier(lease.NewDPoPReplayCache(opts.Store)),
		notifyWebhook: opts.NotifyWebhook,
		webhookURL:    opts.WebhookURL,
		webhookFormat: opts.WebhookFormat,
		webhookChatID: opts.WebhookChatID,
		speculation:   speculate.NewCache(speculate.CacheOptions{}),
		cfg:           cfg,
		store:         opts.Store,
		identity:      opts.Identity,
		engine:        eng,
		notifier:      opts.Notifier,
		auth:          opts.Auth,
		insecure:      opts.InsecureLocalDev && !opts.Auth.Enabled() && !opts.RequireDPoP,
		maxBodyBytes:  maxBody,
		ownerID:       ownerID,
		after:         time.After,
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
		nowFn:       nowFn,
		abandon:     &epoch.Coordinator{KV: opts.Store, Now: nowFn},
		newRunIDFn:  newRunIDFn,
		mux:         http.NewServeMux(),
		stopping:    make(chan struct{}),
	}
	s.cut, s.cutOff = context.WithCancel(context.Background())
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
	var err error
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
	s.warnings = &lockedWriter{w: s.warnings}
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

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w = newAgentReply(w, r)
	if !s.active.enter() {
		w.Header().Set("Connection", "close")
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": feedback.CodeUnreachable, "detail": "the server is stopping"})
		return
	}
	defer s.active.leave()
	ctx, done := s.untilCut(r.Context())
	defer done()
	r = r.WithContext(ctx)
	// Before anything reads the other headers: another version may give them
	// another meaning.
	if err := protocol.CheckProtocol(r.Header); err != nil {
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		writeProblem(w, http.StatusBadRequest, problemTypeUnsupportedProtocol, "Unsupported Protocol", err.Error(),
			map[string]any{"error": "unsupported_protocol", "supported": []string{protocol.ProtocolVersion}})
		return
	}
	// Every route: the header names the agent when authentication is off.
	for _, v := range r.Header.Values(protocol.HeaderAgentID) {
		if strings.TrimSpace(v) == reservedPrincipal {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_guard_input", "detail": protocol.HeaderAgentID + `: "*" is reserved`})
			return
		}
	}
	r, ok := s.authenticateRequest(w, gitCredentials(r))
	if !ok {
		return
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /v1/manifests/{target}", s.handleManifest)
	s.mux.HandleFunc("POST /v1/manifests/{target}/approve", s.handleManifest)
	s.mux.HandleFunc("GET /v1/remote-profile", s.handleRemoteProfile)
	s.mux.HandleFunc("GET /v1/changes", s.handleListChanges)
	s.mux.HandleFunc("GET /v1/changes/{id}", s.handleGetChange)
	s.mux.HandleFunc("GET /v1/runs", s.handleListRuns)
	s.mux.HandleFunc("GET /v1/runs/{id}", s.handleGetRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/approve", s.handleApproveRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/deny", s.handleDenyRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/approval-token", s.handleApprovalToken)
	s.mux.HandleFunc("POST /v1/runs/{id}/reconcile", s.handleReconcileRun)
	s.mux.HandleFunc("POST /v1/runs/{id}/probe", s.handleProbeRun)
	s.mux.HandleFunc("GET /v1/runs/{id}/proof", s.handleProofRun)
	s.mux.HandleFunc("GET /v1/runs/{id}/receipt", s.handleReceiptRun)
	s.mux.HandleFunc("GET /v1/events", s.handleEventsSSE)
	s.mux.HandleFunc("POST /v1/ifc/sessions", s.handleIFCIssueSession)
	s.mux.HandleFunc("POST /v1/ifc/taint", s.handleIFCRecordTaint)
	s.mux.HandleFunc("POST /v1/ifc/scopes", s.handleIFCForkScope)
	s.mux.HandleFunc("GET /v1/ifc/scopes/{id}", s.handleIFCGetScope)
	s.mux.HandleFunc("GET /v1/ifc/budget", s.handleIFCGetBudget)
	s.mux.HandleFunc("POST /v1/ifc/budget-grants", s.handleIFCBudgetGrant)
	s.mux.HandleFunc("POST /v1/ifc/scopes/{id}/taint", s.handleIFCScopeTaint)
	s.mux.HandleFunc("POST /v1/ifc/scopes/{id}/exit", s.handleIFCScopeExit)
	if s.memory != nil {
		memHandler := s.memory.Handler(s.memoryAccess)
		s.mux.Handle("/v1/memory", memHandler)
		s.mux.Handle("/v1/memory/", memHandler)
		s.mux.HandleFunc("POST /v1/memory/revoke", s.handleMemorySource)
		s.mux.HandleFunc("GET /v1/memory/influence", s.handleMemorySource)
	}

	// Multi-Step Sagas (DCC) & Surgical Quarantine Airlock APIs.
	s.mux.HandleFunc("POST /v1/devices/challenge", s.handleDeviceChallenge)
	s.mux.HandleFunc("POST /v1/devices/bind", s.handleDeviceBind)
	s.mux.HandleFunc("POST /v1/principals/revoke", s.handlePrincipalRevoke)
	s.mux.HandleFunc("POST /v1/webhooks/callback", s.handleWebhookCallback)
	s.mux.HandleFunc("POST /v1/gitfence/acquire", s.handleGitFenceAcquire)
	s.mux.HandleFunc("POST /v1/gitfence/release", s.handleGitFenceRelease)
	s.mux.HandleFunc("POST /v1/tx", s.handleTxBegin)
	s.mux.HandleFunc("GET /v1/tx", s.handleTxList)
	s.mux.HandleFunc("GET /v1/tx/{id}", s.handleTxGet)
	s.mux.HandleFunc("POST /v1/tx/{id}/step", s.handleTxAddStep)
	s.mux.HandleFunc("POST /v1/tx/{id}/commit-step", s.handleTxCommitStep)
	s.mux.HandleFunc("POST /v1/tx/{id}/commit", s.handleTxCommit)
	s.mux.HandleFunc("POST /v1/tx/{id}/compensate", s.handleTxCompensate)
	s.mux.HandleFunc("POST /v1/tx/{id}/repair", s.handleTxRepair)
	s.mux.HandleFunc("POST /v1/tx/{id}/steps/{step}/resolve", s.handleTxResolveStep)
	s.mux.HandleFunc("POST /v1/tx/{id}/steps/{step}/run", s.handleTxAttachRun)
	s.mux.HandleFunc("POST /v1/quarantine", s.handleQuarantine)
	s.mux.HandleFunc("GET /v1/quarantine", s.handleQuarantineStatus)
	s.mux.HandleFunc("POST /v1/leases", s.handleLeaseIssue)
	s.mux.HandleFunc("POST /v1/leases/{id}/revoke", s.handleLeaseRevoke)
	s.mux.HandleFunc("POST /v1/epochs/start", s.handleEpochStart)
	s.mux.HandleFunc("POST /v1/epochs/advance", s.handleEpochAdvance)
	s.mux.HandleFunc("POST /v1/epochs/approvals", s.handleEpochRecordApproval)
	s.mux.HandleFunc("POST /v1/epochs/rollback", s.handleEpochRollback)
	s.mux.HandleFunc("GET /v1/concurrency/{key}", s.handleConcurrencyStatus)

	// Transparent REST Effect Proxy & Streamable-HTTP MCP Proxy.
	s.registerShadowRoutes()
	s.mux.HandleFunc("/proxy/", s.handleRESTProxy)
	s.mux.HandleFunc("/mcp/", s.handleHTTPMCPProxy)
}

func (s *Server) circuitStatus(ctx context.Context) policy.CircuitStatus {
	openUnc, _ := s.store.CountOpenUncertain(ctx, "")
	cs := policy.CircuitStatus{OpenUncertain: openUnc}
	if s.cfg != nil && s.cfg.CircuitBreaker != nil && s.cfg.CircuitBreaker.MaxOpenUncertain > 0 {
		cs.MaxUncertain = s.cfg.CircuitBreaker.MaxOpenUncertain
		if openUnc >= cs.MaxUncertain {
			cs.Open = true
			cs.Reason = fmt.Sprintf("%d open UNCERTAIN runs >= limit %d", openUnc, cs.MaxUncertain)
		}
	}
	return cs
}

// healthPingTimeout bounds the one query of the plain health check.
const healthPingTimeout = 3 * time.Second

// handleHealth answers GET /v1/health. Anyone may ask, so the plain answer
// costs one trivial query, however much the store holds, and tells neither
// what is in it nor which version runs. ?deep=1 counts the runs and events, checks the integrity of the
// database and resolves the configured secret references; with authentication
// on, that is for operators.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	switch deep := r.URL.Query().Get("deep"); deep {
	case "", "0", "false":
	case "1", "true":
		s.handleDeepHealth(w, r)
		return
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "deep must be 1 or 0"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), healthPingTimeout)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		// The error of a driver can name hosts and paths.
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unhealthy", "error": "the store does not answer"})
		return
	}
	body := map[string]any{"status": "ok", "backend": s.backendKind}
	if s.insecure {
		body["insecure_local_dev"] = true
	}
	writeJSON(w, http.StatusOK, body)
}

func (s *Server) handleDeepHealth(w http.ResponseWriter, r *http.Request) {
	if !s.insecure {
		if _, ok := s.requireRole(w, r, RoleOperator); !ok {
			return
		}
	}
	health, err := s.store.CheckHealth(r.Context())
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "unhealthy", "error": err.Error()})
		return
	}
	cs := s.circuitStatus(r.Context())
	resp := map[string]any{
		"status":          "ok",
		"version":         s.version,
		"backend":         s.backendKind,
		"runs":            health.RunCount,
		"events":          health.EventCount,
		"open_uncertain":  cs.OpenUncertain,
		"circuit_breaker": cs,
		"state_dir":       s.stateDir,
	}
	if gaps, err := store.ReadAuditGaps(r.Context(), s.store); err != nil {
		resp["audit_gaps"] = "unknown: " + err.Error()
	} else {
		resp["audit_gaps"] = gaps
	}
	if health.QuickCheck != "" {
		resp["quick_check"] = health.QuickCheck
		if health.QuickCheck != "ok" {
			resp["status"] = "unhealthy"
			writeJSON(w, http.StatusServiceUnavailable, resp)
			return
		}
	}
	if s.broker != nil && s.cfg != nil {
		if summary := s.broker.HealthSummary(r.Context(), s.cfg.Targets); len(summary) > 0 {
			resp["secret_refs"] = summary
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// listRunsLimit is how many runs GET /v1/runs returns at most.
const listRunsLimit = 100

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	// Tenant-scoped: only runs of the operator's bound tenant, unless it is
	// a global operator. The database applies the tenant before the limit, so
	// another tenant's runs cannot take this one's places.
	var runs []store.RunRecord
	var err error
	if !principal.Enforced || s.isGlobalOperator(principal) {
		runs, err = s.store.ListRuns(r.Context(), listRunsLimit)
	} else {
		runs, err = s.store.ListTenantRuns(r.Context(), s.boundTenant(principal), listRunsLimit)
	}
	if err != nil {
		s.internalError(w, "list the runs", err, nil)
		return
	}
	redacted := make([]store.RunRecord, 0, len(runs))
	for _, run := range runs {
		if s.canAccessRun(principal, run) {
			redacted = append(redacted, redactRunRecord(run))
		}
	}
	cs := s.circuitStatus(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"runs":           redacted,
		"open_uncertain": cs.OpenUncertain,
		"circuit_open":   cs.Open,
	})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	id := r.PathValue("id")
	// Observational read-only lookup: never mutates or falsely crashes an active DISPATCHED run.
	run, err := s.engine.GetRunReadOnly(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		s.internalError(w, "read the run", err, nil)
		return
	}
	if !s.canAccessRun(principal, *run) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	if principal.Enforced && principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: agents may only inspect their own runs"})
		return
	}
	events, err := s.store.ListEvents(r.Context(), run.ID)
	if err != nil {
		s.internalError(w, "read the run", err, nil)
		return
	}
	if principal.Role == RoleAgent {
		if err := s.recordRunRead(r.Context(), principal, ifcSessionFrom(r, principal), *run); err != nil {
			s.withholdOutput(w, *run, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"run":    redactRunRecord(*run),
		"events": redactEvents(events),
	})
}

func (s *Server) handleApproveRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id := r.PathValue("id")
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Actor         string `json:"actor"`
		ApprovalToken string `json:"approval_token"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
	}
	// Derive approver identity strictly from authenticated principal when auth is enabled.
	actor := principal.Principal
	if !principal.Enforced {
		actor = strings.TrimSpace(req.Actor)
		if actor == "" {
			actor = "api-operator"
		}
	}

	s.approveRun(w, r, id, principal, actor, req.ApprovalToken)
}

// approveRun approves one AWAITING_APPROVAL run. token is an optional
// signed approval token (see approval_token.go); without one a token is
// minted for actor and consumed here, so every approval is bound to
// (run, input hash, approver) and used once.
func (s *Server) approveRun(w http.ResponseWriter, r *http.Request, id string, principal authPrincipal, actor, token string) {
	// Visibility first: engine.GetRun recovers a stale run (a state change),
	// which a caller of another tenant must not be able to trigger.
	if _, ok := s.loadVisibleRun(w, r, principal, id); !ok {
		return
	}
	run, err := s.engine.GetRun(r.Context(), id)
	if err != nil {
		s.internalError(w, "approve the run", err, nil)
		return
	}
	if run.State != engine.StateAwaitingApproval {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("run %s is in state %s (not AWAITING_APPROVAL)", run.ID, run.State)})
		return
	}
	// Reject self-approval when authenticated principal matches run submitter.
	if submitter := run.Inputs["_seigo_submitter"]; principal.Enforced && submitter != "" && submitter == actor {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self_approval_forbidden: submitter cannot approve own run"})
		return
	}

	// If this is a proxied HTTP/MCP run, dispatch the stored request directly.
	targetName, isProxy, tampered := s.proxyRunTarget(*run)
	if tampered {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "run_metadata_rejected: run carries proxy routing metadata but was not created by the proxy", "run_id": run.ID})
		return
	}
	if !isProxy && !s.allowShell {
		// Refuse before a token is consumed.
		s.refuseShellAction(w, run)
		return
	}
	// A quarantined run, or one whose agent, parent run or saga is
	// quarantined, is refused before a token is consumed.
	if err := s.guards.CheckQuarantine(guard.RestoreFromRun(*run, run.ActionName, s.ownerID)); err != nil {
		writeGuardError(w, err)
		return
	}
	if isProxy {
		if g := s.grantGate(*run); g != nil {
			g.write(w, run.ID)
			return
		}
		if g := s.ruleGate(r.Context(), *run); g != nil {
			g.write(w, run.ID) // the run keeps waiting: the rule may be retired
			return
		}
	}
	// v0.8 B1: refuse an approval whose pinned semantic snapshot drifted,
	// before the one-shot token is consumed. The run stays awaiting
	// approval; the drift is recorded as a signed event.
	if err := s.checkSnapshot(r.Context(), *run); err != nil {
		if d, ok := asDrift(err); ok {
			s.recordSnapshotDrift(r.Context(), *run, "approval-gate", d)
			writeSnapshotDrift(w, *run, d)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "semantic_snapshot_unavailable", "run_id": run.ID})
		return
	}
	// A stored request or IFC context that no longer matches the admitted
	// input hash is not judged at all: the clearance below would be computed
	// from altered data.
	if isProxy {
		if err := verifyStoredRequest(s.cfg.Targets[targetName], *run); err != nil {
			s.failCorruptRun(r.Context(), *run, actor, err)
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "run": redactRunRecord(*run)})
			return
		}
	}
	// Likewise a run whose IFC clearance is gone (its child scope was
	// retired, its submitter was tainted since admission).
	if isProxy {
		if g := s.ifcClearanceGate(r.Context(), *run, "approval-gate"); g != nil {
			g.write(w, run.ID)
			return
		}
	}
	approval := s.redeemApprovalToken(w, r, *run, actor, token)
	if approval == nil {
		return
	}
	if isProxy {
		res, status, dispatchErr := s.dispatchApprovedProxyRun(r.Context(), *run, approval, targetName, actor)
		var problem *capturedProblem
		if errors.As(dispatchErr, &problem) {
			problem.write(w)
			return
		}
		if dispatchErr != nil {
			payload := map[string]any{"error": dispatchErr.Error()}
			if res != nil {
				payload["run"] = redactRunRecord(*res)
			} else {
				payload["run"] = redactRunRecord(*run)
			}
			writeJSON(w, status, payload)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"approved": true, "approved_by": actor, "run": redactRunRecord(*res)})
		return
	}

	// Otherwise it's a configured CLI shell Action, which executes on this
	// host (refused above unless --allow-shell-actions).
	// Strip internal _guard_* / _seigo_* keys
	// before calling engine.Run so the recomputed InputHash matches the original submission (H-5).
	cleanInputs := make(map[string]string, len(run.Inputs))
	for k, v := range run.Inputs {
		if strings.HasPrefix(k, "_guard_") || strings.HasPrefix(k, "_seigo_") {
			continue
		}
		cleanInputs[k] = v
	}
	if err := approval.Use(*run, actor); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "run_id": run.ID})
		return
	}
	res, err := s.engine.Run(r.Context(), engine.RunRequest{
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		Inputs:         cleanInputs,
		Approve:        true,
		Actor:          actor,
	})
	if err != nil {
		s.internalError(w, "approve the run", err, nil)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approved": true, "approved_by": actor, "run": redactRunRecord(res.Run)})
}

func (s *Server) handleReconcileRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id := r.PathValue("id")
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Disposition string `json:"disposition"`
		Reason      string `json:"reason"`
		Actor       string `json:"actor"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	actor := principal.Principal
	if !principal.Enforced {
		actor = req.Actor
	}
	if _, ok := s.loadVisibleRun(w, r, principal, id); !ok {
		return
	}
	run, err := s.engine.Reconcile(r.Context(), engine.ReconcileRequest{
		RunID:       id,
		Disposition: req.Disposition,
		Reason:      req.Reason,
		Actor:       actor,
	})
	if err != nil {
		retryWhenQuiescent(w, err)
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	s.runEpochs().Settle(r.Context(), *run)
	writeJSON(w, http.StatusOK, map[string]any{"run": redactRunRecord(*run)})
}

// retryWhenQuiescent says when a run that may still act can be settled.
func retryWhenQuiescent(w http.ResponseWriter, err error) {
	var nq *engine.NotQuiescentError
	if errors.As(err, &nq) {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(nq.Wait.Seconds()))))
	}
}

func (s *Server) handleProbeRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, ok := s.loadVisibleRun(w, r, principal, id); !ok {
		return
	}
	run, err := s.engine.GetRun(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		s.internalError(w, "read the run", err, nil)
		return
	}
	var drv reconcile.Driver
	targetName, isProxy, tampered := s.proxyRunTarget(*run)
	if tampered {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "run_metadata_rejected: run carries proxy routing metadata but was not created by the proxy", "run_id": run.ID})
		return
	}
	if isProxy {
		drv, _ = s.driverForTarget(targetName)
	} else if !s.allowShell {
		// A CLI action's probe driver may run a shell command (cmd/git drivers).
		s.refuseShellAction(w, run)
		return
	}

	res, err := s.engine.AutoReconcileWithDriver(r.Context(), id, drv)
	if err != nil {
		retryWhenQuiescent(w, err)
		var status int
		switch {
		case errors.Is(err, engine.ErrProbeInconclusive):
			status = http.StatusBadGateway
		case errors.Is(err, engine.ErrNotReconcilable), errors.Is(err, engine.ErrNoReconcileDriver), errors.Is(err, engine.ErrNotQuiescent):
			status = http.StatusConflict
		default:
			s.internalError(w, "probe the run", err, map[string]any{"run_id": run.ID})
			return
		}
		payload := map[string]any{"error": err.Error()}
		if res != nil {
			payload["run"] = redactRunRecord(res.Run)
			payload["probe"] = redactProbeResult(res.Probe)
		}
		writeJSON(w, status, payload)
		return
	}
	s.runEpochs().Settle(r.Context(), res.Run)
	writeJSON(w, http.StatusOK, map[string]any{"run": redactRunRecord(res.Run), "probe": redactProbeResult(res.Probe)})
}

func (s *Server) handleProofRun(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if principal.Enforced {
		run, ok := s.loadVisibleRun(w, r, principal, id)
		if !ok {
			return
		}
		if principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: agents may only view proofs for their own runs"})
			return
		}
		if principal.Role == RoleAgent {
			if err := s.recordRunRead(r.Context(), principal, ifcSessionFrom(r, principal), *run); err != nil {
				s.withholdOutput(w, *run, err)
				return
			}
		}
	}
	bundle, err := s.engine.BuildProof(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
			return
		}
		s.internalError(w, "build the proof", err, nil)
		return
	}

	// v0.8 C2: ?merkle=<batch> adds signed Merkle epoch roots over the
	// event hashes; &inclusion_seq=<n> adds an O(log batch) proof for event n;
	// &verify=true verifies the bundle, the attestation against it and the
	// inclusion proof, and answers 409 {"valid": false} when any check fails.
	if q := r.URL.Query(); q.Has("merkle") {
		batch, berr := strconv.Atoi(q.Get("merkle"))
		if berr != nil || batch < 1 || batch > proof.MaxMerkleBatch || s.identity == nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "merkle must be a batch size in [1,4096]"})
			return
		}
		att, merr := proof.BuildMerkleAttestation(s.identity, *bundle, batch)
		if merr != nil {
			s.internalError(w, "build the proof", merr, nil)
			return
		}
		out := map[string]any{"bundle": bundle, "merkle": att}
		if q.Has("inclusion_seq") {
			seq, serr := strconv.Atoi(q.Get("inclusion_seq"))
			inc, ierr := proof.ProveEvent(*bundle, att, seq)
			if serr != nil || ierr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "inclusion_seq names no event"})
				return
			}
			out["inclusion"] = inc
		}
		if q.Get("verify") == "true" {
			vr, chain, verr := verifyMerkleExport(*bundle, att, out["inclusion"])
			if verr != nil {
				writeJSON(w, http.StatusConflict, map[string]any{"valid": false, "error": verr.Error()})
				return
			}
			out["valid"], out["verification"], out["merkle_verification"] = true, vr, chain
		}
		writeJSON(w, http.StatusOK, out)
		return
	}

	if r.URL.Query().Get("verify") == "true" {
		vr, verr := proof.VerifyBundle(*bundle)
		if verr != nil {
			writeJSON(w, http.StatusConflict, map[string]any{"valid": false, "error": verr.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"valid": true, "verification": vr, "bundle": bundle})
		return
	}

	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format"))) {
	case "markdown", "md":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		_, _ = w.Write([]byte(proof.FormatMarkdown(*bundle)))
	case "terminal":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(proof.FormatTerminal(*bundle)))
	default:
		writeJSON(w, http.StatusOK, bundle)
	}
}

// verifyMerkleExport verifies a bundle, its Merkle attestation and, when
// inclusion is a proof.EventInclusion, that inclusion proof against the
// attestation's signed epoch root.
func verifyMerkleExport(b proof.Bundle, att proof.MerkleAttestation, inclusion any) (*proof.VerifyResult, proof.EpochChain, error) {
	vr, err := proof.VerifyBundle(b)
	if err != nil {
		return nil, proof.EpochChain{}, err
	}
	chain, err := proof.VerifyMerkleAttestation(b, att)
	if err != nil {
		return nil, proof.EpochChain{}, err
	}
	inc, ok := inclusion.(proof.EventInclusion)
	if !ok {
		return vr, chain, nil
	}
	pub, err := proof.ParsePublicKeyPEM(b.PublicKeyPEM)
	if err != nil {
		return nil, proof.EpochChain{}, err
	}
	for _, er := range att.Roots {
		if er.Epoch == inc.Epoch {
			return vr, chain, proof.VerifyEventInclusion(b.Run.RunID, er, inc, pub)
		}
	}
	return nil, proof.EpochChain{}, fmt.Errorf("event #%d is in no attested epoch", inc.Seq)
}

func (s *Server) handleEventsSSE(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	// Tenant-scoped stream: events of runs the operator may not access are
	// skipped. Each event names its run's tenant, so a stream keeps no state
	// about the runs it has seen.
	canSee := func(se store.StoredEvent) bool {
		return s.canAccessRun(principal, store.RunRecord{TenantID: se.TenantID})
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	cursor, err := s.store.LatestEventID(r.Context())
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, ": connected\n\n")
	flusher.Flush()

	const sseBatch, ssePoll = 100, 300 * time.Millisecond
	wait := ssePoll
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopping:
			return
		case <-s.after(wait):
			events, err := s.store.ListEventsSince(r.Context(), cursor, sseBatch)
			if err != nil {
				errPayload, _ := json.Marshal(map[string]any{"error": s.hideError("read the events", err), "cursor": cursor})
				_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", errPayload)
				flusher.Flush()
				return
			}
			// A full batch may have more behind it: read on without waiting.
			wait = ssePoll
			if len(events) == sseBatch {
				wait = 0
			}
			for _, se := range events {
				cursor = se.ID
				if !canSee(se) {
					continue
				}
				se.Event.ActionName = proof.RedactTextSecrets(se.Event.ActionName)
				se.Event.Summary = proof.RedactTextSecrets(se.Event.Summary)
				if len(se.Event.Details) > 0 {
					if m, ok := proof.RedactAny(se.Event.Details).(map[string]any); ok {
						se.Event.Details = m
					}
				}
				b, _ := json.Marshal(se)
				_, _ = fmt.Fprintf(w, "id: %d\ndata: %s\n\n", se.ID, b)
			}
			if len(events) > 0 {
				flusher.Flush()
			}
		}
	}
}

// --- Transparent REST Effect Proxy (/proxy/<target>/*) ---

func (s *Server) handleRESTProxy(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	releaseIntent, ok := s.enforceGitIntent(w, r, principal)
	if !ok {
		return
	}
	defer releaseIntent()
	trimmed := strings.TrimPrefix(r.URL.Path, "/proxy/")
	targetName, rest, _ := strings.Cut(trimmed, "/")
	targetName = strings.TrimSpace(targetName)
	target, ok := s.cfg.Targets[targetName]
	if !ok || strings.TrimSpace(target.BaseURL) == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeUnknownTarget, "detail": fmt.Sprintf("unknown proxy target %q", targetName)})
		return
	}

	if s.refuseUngranted(w, principal, targetName) {
		return
	}

	upstreamURL, cleanPath, canonQuery, urlErr := resolveSafeUpstreamURL(target.BaseURL, rest, r.URL.RawQuery)
	if urlErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": urlErr.Error()})
		return
	}

	effect := target.EffectForRequest(r.Method, cleanPath)
	if effect != config.EffectUnspecified {
		w.Header().Set("X-Seigo-Effect", string(effect))
	}

	// Read-only HTTP methods pass through directly, after IFC sink check.
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, cleanPath, nil) {
			return
		}
		if _, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, "http:"+targetName+":read", cleanPath, config.EffectReadOnly); !ok {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceProxy, rules.Call{Target: targetName, Method: r.Method, Path: cleanPath, Query: canonQuery}) {
			return
		}
		rec, record := s.recordForShadow(w, r, principal, targetName, upstreamURL, nil, false)
		s.forwardCachedPassthrough(rec, r, upstreamURL, target, nil, config.EffectReadOnly)
		record()
		return
	}

	if s.refuseExclusive(w, r, targetName) {
		return
	}
	if !target.AllowsRoute(r.Method, cleanPath) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeRouteNotAllowed})
		return
	}

	// Mutating HTTP method (POST/PUT/PATCH/DELETE) with strict max body limit (413).
	bodyBytes, err := readBodyStrict(w, r, s.maxBodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("read body: %v", err)})
		return
	}

	// RFC-002 §3.2: a request matching the target's read_only_routes allowlist
	// (e.g. POST /search) performs no external write, so it is forwarded without a
	// durable run. It still crosses the airlock: quarantine and epoch continuity
	// are enforced exactly as for a write.
	if config.RulesFor(effect).Passthrough {
		roAction := "http:" + targetName + ":" + strings.ToLower(r.Method) + ":" + proof.RedactTextSecrets(cleanPath)
		if _, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, roAction, cleanPath, effect); !ok {
			return
		}
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, cleanPath, bodyBytes) {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceProxy, rules.Call{Target: targetName, Method: r.Method, Path: cleanPath, Query: canonQuery,
			ContentType: r.Header.Get("Content-Type"), Body: string(bodyBytes)}) {
			return
		}
		rec, record := s.recordForShadow(w, r, principal, targetName, upstreamURL, bodyBytes, false)
		s.forwardCachedPassthrough(rec, r, upstreamURL, target, bodyBytes, effect)
		record()
		return
	}

	stripeAccount, err := callerStripeAccount(r.Header, target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	// Fail-closed strict parsing of a JSON or form body. The query string counts
	// too: the target may read a parameter from either.
	request, err := readRESTParams(r.Header.Get("Content-Type"), canonQuery, stripeAccount, bodyBytes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	params := request.Params
	// T15 / seigo.profile.v1: the bytes forwarded must have exactly one
	// meaning for every client and target (no inexact integers, non-finite
	// numbers, lone surrogates, duplicate or case-ambiguous members).
	if request.Form == "" && len(bytes.TrimSpace(bodyBytes)) > 0 {
		if _, perr := protocol.JCS(bodyBytes); perr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "body violates seigo.profile.v1: " + perr.Error()})
			return
		}
	}

	// Canonical descriptor includes method, normalized path, canonical query string, and body.
	opPath := cleanPath
	if canonQuery != "" {
		opPath += "?" + canonQuery
	}
	actionName := "http:" + targetName + ":" + strings.ToLower(r.Method) + ":" + proof.RedactTextSecrets(opPath)

	// Enforce Airlock quarantine & Checkpoint Epoch continuity before creating/replaying any run.
	gc, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, actionName, opPath, effect)
	if !ok {
		return
	}

	// RFC-004: enforce IFC taint sink guard when target declares ifc: or caller sends taint labels.
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, opPath, bodyBytes) {
		return
	}

	// RFC-006: resolve explicit key (X-Seigo-Key / Idempotency-Key must agree) and
	// namespace by (principal, target) when auth is enforced so principals never collide.
	explicitKey := strings.TrimSpace(r.Header.Get("X-Seigo-Key"))
	idemHdr := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if explicitKey != "" && idemHdr != "" && explicitKey != idemHdr {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "conflicting X-Seigo-Key and Idempotency-Key headers"})
		return
	}
	if explicitKey == "" {
		explicitKey = idemHdr
	}
	var opKey, legacyKey string
	derived := explicitKey == ""
	if explicitKey != "" {
		if opKey, err = boundExplicitKey(principal, targetName, explicitKey); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("invalid explicit key: %v", err)})
			return
		}
	} else {
		// RFC-006 derived key: sk1_ CanonicalKey over (principal, target,
		// "METHOD /path?query", {"body": ...}); the pre-v0.8 fingerprint
		// is kept only to find runs admitted before the upgrade.
		in, kerr := restDerivedKeyInput(principal, targetName, r.Method, opPath, bodyBytes, request.Form, stripeAccount)
		if kerr == nil {
			opKey, kerr = protocol.CanonicalKey(in)
		}
		// Those versions refused forms and sent no account.
		if kerr == nil && request.Form == "" && stripeAccount == "" {
			legacyKey, kerr = identity.Fingerprint("http:"+targetName, r.Method+" "+opPath, bodyBytes)
		}
		if kerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("compute operation identity: %v", kerr)})
			return
		}
	}

	inputs := map[string]string{
		"_seigo_target":       targetName,
		"_seigo_submitter":    principal.Principal,
		"_seigo_git_intent":   strings.TrimSpace(r.Header.Get("X-Seigo-Git-Intent")),
		"_seigo_git_lease_id": strings.TrimSpace(r.Header.Get("X-Seigo-Git-Lease-Id")),
		"_http_method":        r.Method,
		"_http_url":           upstreamURL,
		"_http_path":          cleanPath,
		"_http_body":          string(bodyBytes),
		"_content_type":       r.Header.Get("Content-Type"),
	}
	if stripeAccount != "" {
		inputs[inputStripeAccount] = stripeAccount
	}
	if err := reconcile.CheckReservedMetadata(target.Reconcile, params); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := planStripeStamp(inputs, target, r.Header, request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	bindShadowOrigin(r.Context(), inputs)
	guard.PersistToInputs(inputs, gc.req)
	bindIFCContext(inputs, r, principal)
	// InputHash binds the key to the immutable canonical descriptor (target, method, path+query, body)
	// and to the IFC context the request was admitted under.
	descriptor := restDescriptor(targetName, r.Method, cleanPath, canonQuery, r.Header.Get("Content-Type"), stripeAccount, bodyBytes)
	descriptorHash, _ := admittedInputHash(descriptor, inputs)
	tenantID := s.tenantFromRequest(r)
	scopedKey := scopedIdempotencyKey(tenantID, opKey)
	if derived {
		if scopedKey, err = s.resolveDerivedKey(r.Context(), tenantID, principal, opKey, legacyKey); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "idempotency key lookup failed"})
			return
		}
	}
	now := s.nowUTC()

	// T12: a business intent identity binds once to the first operation key.
	// Re-planning the same business action under a fresh key is refused,
	// across retries, restarts and memory-epoch rollback.
	if intentID := strings.TrimSpace(r.Header.Get(HeaderBusinessIntent)); intentID != "" {
		claims := &epoch.BusinessIntents{KV: s.store}
		bound, cErr := claims.Claim(r.Context(), tenantID, "target:"+targetName, intentID, scopedKey)
		if errors.Is(cErr, epoch.ErrBusinessIntentReplanned) {
			writeProblem(w, http.StatusConflict, problemTypeBusinessIntentReplanned, "Business Intent Already Admitted",
				"this business intent was already admitted under a different operation key; retry with the original key or use a new intent", map[string]any{
					"error":           "business_intent_replanned",
					"business_intent": intentID,
					"claimed_at":      bound.ClaimedAt,
				})
			return
		}
		if cErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "business_intent_claim_failed"})
			return
		}
		inputs["_seigo_business_intent"] = intentID
	}

	// v0.8 B1/B2: pin the semantic snapshot and bind the validated epoch.
	snapshot, ok := s.admitSemantics(w, r.Context(), targetName, target, "", false, gc, inputs)
	if !ok {
		return
	}

	candidate := store.RunRecord{
		ID:              s.newRunID(),
		TenantID:        tenantID,
		PrincipalID:     principal.Principal,
		ActionName:      actionName,
		IdempotencyKey:  scopedKey,
		Inputs:          inputs,
		InputHash:       descriptorHash,
		State:           engine.StatePending,
		CommandRendered: r.Method + " " + proof.RedactTextSecrets(upstreamURL),
		CreatedAt:       now,
		UpdatedAt:       now,

		SemanticSnapshot: snapshot,
	}

	// Evidence before effect: the run row and its first signed event commit
	// together, so a crash after admission never leaves an unaudited run.
	run, created, err := s.store.CreateRunWithEventIfNotExists(r.Context(), s.identity, candidate, store.AdmittedEvent(candidate, "http-proxy"))
	if err != nil {
		s.internalError(w, "record the run", err, nil)
		return
	}

	if !created {
		// C4/H5: Scope idempotent replay to the authenticated principal (never leak another principal's response).
		if principal.Enforced && principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
			writeProblem(w, http.StatusForbidden, problemTypePrincipalRevoked, "Idempotency Key Forbidden", "idempotency key belongs to another principal", map[string]any{
				"error": "idempotency_key_forbidden",
			})
			return
		}
		// A shadow call is verified for one address and content type, and the
		// handler below may retry the run: compare before, with the admitted row.
		if run.ActionName != actionName || !sameAdmittedRequest(target, run, descriptor) ||
			r.Context().Value(shadowDispatchKey{}) != nil && !sameUpstream(run, upstreamURL, r.Header.Get("Content-Type")) {
			writeProblem(w, http.StatusUnprocessableEntity, problemTypeIdempotencyMismatch, "Idempotency Key Payload Mismatch", "idempotency key already used for a different target, path, query, or body", map[string]any{
				"error":  "idempotency_conflict",
				"run_id": run.ID,
			})
			return
		}
		s.handleExistingRESTRun(w, r, run, targetName, target, upstreamURL, bodyBytes, false, nil)
		return
	}
	if !s.persistIFCEvidence(w, r, run, gc) {
		return
	}
	if !s.registerAdmittedIntent(w, r.Context(), run, gc) {
		return
	}
	if !s.admitByRules(w, r, run, gc) {
		return
	}

	// H-1: Key rate limits and circuit breaker by target scope (never variable path/query).
	policyScope := "http:" + targetName + ":*"
	if s.cfg.CircuitBreaker != nil {
		if err := policy.EvaluateLimits(r.Context(), s.now(), s.store, policyScope, s.cfg.CircuitBreaker, params); err != nil {
			s.pauseRun(w, r.Context(), run, err)
			return
		}
	}
	polRes, err := s.evaluateTargetPolicy(r.Context(), run, policyScope, target, effect, restOperation(r.Method, cleanPath, canonQuery), params)
	if err != nil {
		if errors.Is(err, policy.ErrCircuitBreakerOpen) {
			s.pauseRun(w, r.Context(), run, err)
			return
		}
		if fErr := s.failPolicyRun(r.Context(), run, err.Error()); fErr != nil {
			s.internalError(w, "persist policy failure", fErr, nil)
			return
		}
		writePolicyDenied(w, targetName, target, run.ID, err.Error(), params)
		return
	}

	if _, err := s.store.AppendEvent(r.Context(), s.identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventAuthorized,
		TimestampUTC:   s.nowUTC(),
		Actor:          "http-proxy",
		Summary:        fmt.Sprintf("Authorized %s %s (key=%s)", r.Method, proof.RedactTextSecrets(upstreamURL), opKey),
	}); err != nil {
		s.internalError(w, "persist authorized event", err, nil)
		return
	}

	if polRes.Decision == policy.DecisionRequireApproval {
		ok, err := s.store.TransitionWithEvent(r.Context(), s.identity, run.ID, engine.StatePending, engine.StateAwaitingApproval, "", s.nowUTC(), proof.Event{
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			EventType:      proof.EventApprovalRequested,
			TimestampUTC:   s.nowUTC(),
			Actor:          "http-proxy",
			Summary:        fmt.Sprintf("Approval required (%s)", polRes.Reason),
		})
		if err != nil {
			s.internalError(w, "persist awaiting_approval", err, nil)
			return
		}
		if !ok {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "concurrent state transition", "run_id": run.ID})
			return
		}
		w.Header().Set("X-Seigo-Run-Id", run.ID)
		s.notifyEvent(r.Context(), w, run.ID, notify.ApprovalPending)
		w.Header().Set("X-Seigo-State", engine.StateAwaitingApproval)
		speculate.ApplyWaitHeaders(w.Header(), speculate.ClassifyWait(engine.StateAwaitingApproval, protocol.EffectClass(effect), 0))
		writeHeld(w, targetName, target, run, polRes)
		return
	}

	if h := s.testHookBeforeExecGuards; h != nil {
		h(run) // tests only: interleave a competing request deterministically
	}
	if gErr := s.enforceExecutionGuards(w, gc, target, params); gErr != nil {
		// N-1/M-a: On transient resource conflict (409), transition PENDING -> RETRYABLE_CONFLICT
		// via CAS so retrying the same idempotency key after the lock clears succeeds cleanly,
		// while raw PENDING runs can never be stolen mid-evaluation.
		if errors.Is(gErr, guard.ErrResourceConflict) {
			_, _ = s.store.TransitionRunState(r.Context(), run.ID, engine.StatePending, engine.StateRetryableConflict, gErr.Error(), s.nowUTC())
		} else {
			_ = s.failPolicyRun(r.Context(), run, gErr.Error())
		}
		return
	}

	leaseTTL := targetTimeout(target) + 30*time.Second
	leaseExp := s.now().Add(leaseTTL).Format(time.RFC3339Nano)
	claim, err := permit.Dispatch(r.Context(), s.store, &run, engine.StatePending, permit.Lease{Owner: s.ownerID, ExpiresAt: leaseExp, Now: s.nowUTC()}, policy.CircuitLimits(policyScope, s.cfg.CircuitBreaker, target.Policy)...)
	if err != nil {
		_ = s.finalizeFencing(gc, false, true)
		if s.refuseCircuitFull(w, r.Context(), run, gc, err) {
			return
		}
		s.internalError(w, "claim dispatch lease", err, nil)
		return
	}
	if claim == nil {
		_ = s.finalizeFencing(gc, false, true)
		writeJSON(w, http.StatusConflict, map[string]any{"error": "concurrent dispatch claim failed", "run_id": run.ID})
		return
	}
	s.recordGuardProvenance(gc, run.ID)
	s.dispatchRESTClaimed(w, r.Context(), run, claim, target, r.Method, upstreamURL, r.Header.Get("Content-Type"), bodyBytes, false, gc)
}

// refuseCircuitFull answers a claim that found the circuit breaker's limit
// taken by calls in flight. Nothing was sent and the calls ahead may settle, so
// the same key may try again, and the lease gets its call back.
func (s *Server) refuseCircuitFull(w http.ResponseWriter, ctx context.Context, run store.RunRecord, gc *guardContext, err error) bool {
	if !errors.Is(err, store.ErrCircuitFull) {
		return false
	}
	if gc != nil && gc.refundLease != nil {
		if rErr := gc.refundLease(); rErr != nil {
			err = fmt.Errorf("%w; the lease stays charged for this call: %v", err, rErr)
		}
	}
	if run.State == engine.StatePending {
		if _, tErr := s.store.TransitionRunState(context.WithoutCancel(ctx), run.ID, engine.StatePending, engine.StateRetryableConflict, err.Error(), s.nowUTC()); tErr != nil {
			s.internalError(w, "persist circuit refusal", tErr, nil)
			return true
		}
	}
	w.Header().Set("Retry-After", "1")
	writeCircuitOpen(w, run.ID)
	return true
}

// pauseRun refuses a new run because the circuit breaker is open or the rate
// limit is reached. Neither says anything about the call itself, so the run can
// be tried again under its key, with every check anew.
func (s *Server) pauseRun(w http.ResponseWriter, ctx context.Context, run store.RunRecord, cause error) {
	if _, err := s.store.TransitionRunState(ctx, run.ID, engine.StatePending, engine.StateRetryableConflict, cause.Error(), s.nowUTC()); err != nil {
		s.internalError(w, "persist circuit refusal", err, nil)
		return
	}
	writeCircuitOpen(w, run.ID)
}

func (s *Server) handleExistingRESTRun(
	w http.ResponseWriter,
	r *http.Request,
	existing store.RunRecord,
	targetName string,
	target config.TargetConfig,
	upstreamURL string,
	bodyBytes []byte,
	isMCP bool,
	incomingRPCID json.RawMessage,
) {
	if intent := existing.Inputs["_seigo_git_intent"]; intent != "" && strings.TrimSpace(r.Header.Get("X-Seigo-Git-Intent")) != intent {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "retry must preserve the original git intent"})
		return
	}
	// Round 5 B1-M1: a PENDING run whose creator crashed must not brick its key.
	if _, err := store.RecoverStalePending(r.Context(), s.store, &existing, s.pendingStaleAfter, s.now()); err != nil {
		s.internalError(w, "recover stale pending", err, nil)
		return
	}
	w.Header().Set("X-Seigo-Run-Id", existing.ID)
	w.Header().Set("X-Seigo-State", existing.State)
	// The answer is new to this caller, whoever it was for at first.
	reader, _ := s.authenticate(r)
	reader.Principal = ifcPrincipalName(reader, r)
	if err := s.recordRunRead(r.Context(), reader, ifcSessionFrom(r, reader), existing); err != nil {
		s.withholdOutput(w, existing, err)
		return
	}

	switch existing.State {
	case engine.StateReported, engine.StateVerified:
		w.Header().Set("X-Seigo-Deduplicated", "true")
		w.Header().Set("Content-Type", "application/json")
		status := http.StatusOK
		if existing.ExitCode != nil && *existing.ExitCode >= 200 && *existing.ExitCode < 600 {
			status = *existing.ExitCode
		}
		out := []byte(existing.TargetOutput)
		if isMCP && len(incomingRPCID) > 0 {
			out = storedMCPAnswer(existing.TargetOutput, incomingRPCID)
		}
		if len(out) > 0 {
			w.WriteHeader(status)
			_, _ = w.Write(out)
			return
		}
		writeJSON(w, status, map[string]any{"deduplicated": true, "run_id": existing.ID, "state": existing.State})

	case engine.StateFailed:
		w.Header().Set("X-Seigo-Deduplicated", "true")
		w.Header().Set("Content-Type", "application/json")
		if existing.TargetOutput != "" && existing.ExitCode != nil && *existing.ExitCode >= 200 && *existing.ExitCode < 600 {
			if isMCP && storedMCPAmbiguous([]byte(existing.TargetOutput)) {
				w.Header().Set(headerMCPWarning, warnAmbiguousResponse)
			}
			if !isMCP || len(incomingRPCID) == 0 {
				w.WriteHeader(*existing.ExitCode)
				_, _ = w.Write([]byte(existing.TargetOutput))
				return
			}
			if out := storedMCPAnswer(existing.TargetOutput, incomingRPCID); out != nil {
				w.WriteHeader(*existing.ExitCode)
				_, _ = w.Write(out)
				return
			}
			writeTargetAnswer(w, *existing.ExitCode, "application/json", []byte(existing.TargetOutput), true)
			return
		}
		if code := feedback.RefusedBefore(existing); code != "" {
			writeRefusedBefore(w, targetName, target, existing, code, bodyBytes)
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "operation_failed", "run_id": existing.ID, "state": existing.State, "detail": existing.ErrorSummary,
		})

	case engine.StateReconciled:
		w.Header().Set("X-Seigo-Reconciled", "true")
		if existing.ReconciliationDisposition == engine.DispositionSucceeded {
			writeJSON(w, http.StatusOK, map[string]any{
				"deduplicated": true, "reconciled": true, "run_id": existing.ID,
				"state": existing.State, "disposition": existing.ReconciliationDisposition,
				"actor": existing.ReconciliationActor, "reason": existing.ReconciliationReason,
			})
			return
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": "reconciled_non_succeeded", "run_id": existing.ID,
			"disposition": existing.ReconciliationDisposition, "reason": existing.ReconciliationReason,
		})

	case engine.StateAwaitingApproval:
		s.notifyEvent(r.Context(), w, existing.ID, notify.ApprovalPending)
		writeJSON(w, http.StatusAccepted, map[string]any{
			"approval_required": true, "state": engine.StateAwaitingApproval,
			"run_id": existing.ID, "operation_key": existing.IdempotencyKey,
		})

	case engine.StateUncertain:
		uncEffect := effectForRun(target, existing.Inputs)
		uncRules := config.RulesFor(uncEffect)
		blockedDetail := existing.ErrorSummary
		ambiguous := protocol.IsAmbiguousReply(existing.ErrorSummary)
		if !ambiguous && config.ProbeFreeRetryAllowed(uncEffect, uncRules, retentionForRun(target, existing.Inputs), existing.CreatedAt, s.now()) {
			// RFC-002: read_only / idempotent targets permit one bounded same-key
			// re-dispatch without a probe (the target dedupes on Idempotency-Key).
			ev := proof.Event{
				RunID: existing.ID, ActionName: existing.ActionName, IdempotencyKey: existing.IdempotencyKey,
				EventType: proof.EventEffectRetryAuthorized, TimestampUTC: s.nowUTC(), Actor: "seigo",
				Summary: fmt.Sprintf("Effect class %s permits a bounded same-key re-dispatch of an UNCERTAIN run without a probe (RFC-002)", uncEffect),
				Details: map[string]any{"effect": string(uncEffect)},
			}
			if s.controlledRESTRetry(w, r, existing, targetName, target, uncEffect, upstreamURL, bodyBytes, isMCP, ev) {
				return
			}
			blockedDetail = "controlled retry budget exhausted; escalate to human reconciliation"
		} else if drv, _ := s.driverForTarget(targetName); drv != nil {
			absentCounts := engine.QuietBeforeProbe(r.Context(), s.store, existing, uncEffect, targetTimeout(target), retentionForRun(target, existing.Inputs), s.now)
			// H-6: Redact probe reason and evidence URL secrets BEFORE persisting or returning!
			probeRes := redactProbeResult(drv.Probe(r.Context(), reconcile.ProbeRequest{
				RunID: existing.ID, ActionName: existing.ActionName,
				IdempotencyKey: existing.IdempotencyKey, Inputs: existing.Inputs, CreatedAt: existing.CreatedAt, WorkDir: s.workDir,
			}))
			autoActor := "seigo-auto:" + probeRes.Driver
			switch probeRes.Verdict {
			case reconcile.VerdictConfirmedCommitted:
				now := s.nowUTC()
				reconciled := existing
				reconciled.State = engine.StateReconciled
				reconciled.ReconciliationDisposition = engine.DispositionSucceeded
				reconciled.ReconciliationReason = probeRes.Reason
				reconciled.ReconciliationActor = autoActor
				reconciled.ReconciledAt = now
				reconciled.UpdatedAt = now
				probeEv := proof.Event{
					RunID: existing.ID, ActionName: existing.ActionName, IdempotencyKey: existing.IdempotencyKey,
					EventType: proof.EventProbeConfirmedCommitted, TimestampUTC: now, Actor: autoActor,
					Summary: probeRes.Reason, Details: map[string]any{"driver": probeRes.Driver, "evidence": probeRes.Evidence},
				}
				recEv := proof.Event{
					RunID: existing.ID, ActionName: existing.ActionName, IdempotencyKey: existing.IdempotencyKey,
					EventType: proof.EventReconciled, TimestampUTC: now, Actor: autoActor,
					Summary: "Auto-reconciled as succeeded by " + autoActor,
				}
				if _, err := s.store.AutoReconcile(r.Context(), s.identity, reconciled, probeEv, recEv); err != nil {
					s.internalError(w, "persist auto-reconcile", err, nil)
					return
				}
				s.runEpochs().Settle(r.Context(), reconciled)
				w.Header().Set("X-Seigo-State", engine.StateReconciled)
				writeJSON(w, http.StatusOK, map[string]any{
					"auto_reconciled": true, "deduplicated": true, "run_id": existing.ID,
					"state": engine.StateReconciled, "actor": autoActor, "probe": probeRes,
				})
				return

			case reconcile.VerdictConfirmedAbsent:
				probeEv := proof.Event{
					RunID: existing.ID, ActionName: existing.ActionName, IdempotencyKey: existing.IdempotencyKey,
					EventType: proof.EventProbeConfirmedAbsent, TimestampUTC: s.nowUTC(), Actor: autoActor,
					Summary: probeRes.Reason, Details: map[string]any{"driver": probeRes.Driver, "evidence": probeRes.Evidence},
				}
				if ambiguous {
					probeEv.Summary = "probe confirmed absent, but the target's reply was ambiguous; human reconciliation required: " + probeRes.Reason
					store.RecordAudit(r.Context(), s.store, s.identity, probeEv)
				} else if ok, why := config.AbsentRetryAllowed(uncEffect, target.AllowTimedAbsentRetry); !ok {
					probeEv.Summary = fmt.Sprintf("probe confirmed absent; human reconciliation required (%s): %s", why, probeRes.Reason)
					store.RecordAudit(r.Context(), s.store, s.identity, probeEv)
					blockedDetail = why
				} else if ok, qReason := absentCounts(); !ok {
					// RFC-001/SeigoKernel.tla quiescence gate: refuse absence-based retry before quiescence.
					probeEv.Summary = fmt.Sprintf("probe confirmed absent, but automatic retry refused (%s): %s", qReason, probeRes.Reason)
					store.RecordAudit(r.Context(), s.store, s.identity, probeEv)
					blockedDetail = fmt.Sprintf("quiescence_pending: %s", qReason)
				} else if s.controlledRESTRetry(w, r, existing, targetName, target, uncEffect, upstreamURL, bodyBytes, isMCP, probeEv) {
					return
				}
			}
		}

		if s.notifier != nil {
			s.notifier.Emit(alert.Payload{
				Event: "blocked_blind_replay", RunID: existing.ID, ActionName: existing.ActionName,
				IdempotencyKey: existing.IdempotencyKey, State: existing.State, Detail: existing.ErrorSummary,
			})
		}
		if ambiguous {
			w.Header().Set(headerMCPWarning, warnOutcomeNotTrusted)
		}
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":                "blocked_blind_replay",
			"blocked_blind_replay": true,
			"run_id":               existing.ID,
			"operation_key":        existing.IdempotencyKey,
			"state":                existing.State,
			"detail":               blockedDetail,
		})

	case engine.StateRetryableConflict:
		// N-1/M-a: Only explicitly RETRYABLE_CONFLICT runs (which already passed initial creation)
		// may be reclaimed on retry, AND we re-run FULL policy, circuit breaker, approval, and guards!
		retryEffect := effectForRun(target, existing.Inputs)
		restoredReq := guard.RestoreFromRun(existing, existing.ActionName, s.ownerID)
		restoredReq.MinLockTTL = targetTimeout(target) + 30*time.Second
		gp := s.guardPolicyForTarget(target, retryEffect)
		if err := s.guards.CheckIdentityAndEpoch(restoredReq, gp); err != nil {
			writeGuardError(w, err)
			return
		}
		if err := verifyStoredRequest(target, existing); err != nil {
			writeProblem(w, http.StatusConflict, problemTypeStoredRequestCorrupt, "Stored Request Corrupt", err.Error(), map[string]any{"error": "stored_request_corrupt", "run_id": existing.ID})
			return
		}
		storedBody := bodyBytes
		if b, ok := existing.Inputs["_http_body"]; ok {
			storedBody = []byte(b)
		}
		retryParams, err := storedPolicyDeny(target, existing.Inputs, storedBody)
		if err != nil {
			writePolicyDenied(w, targetName, target, existing.ID, err.Error(), nil)
			return
		}
		if g := s.ruleGate(r.Context(), existing); g != nil {
			s.writeRuleRefusal(w, g, existing.ID)
			return
		}
		policyScope := "http:" + targetName + ":*"
		if isMCP {
			policyScope = "mcp-http:" + targetName + ":*"
		}
		if s.cfg.CircuitBreaker != nil {
			if err := policy.EvaluateLimits(r.Context(), s.now(), s.store, policyScope, s.cfg.CircuitBreaker, retryParams); err != nil {
				writeCircuitOpen(w, existing.ID)
				return
			}
		}
		polRes, polErr := s.evaluateTargetPolicy(r.Context(), existing, policyScope, target, retryEffect, retryOperation(existing.Inputs), retryParams)
		if polErr != nil {
			if errors.Is(polErr, policy.ErrCircuitBreakerOpen) {
				writeCircuitOpen(w, existing.ID)
				return
			}
			writePolicyDenied(w, targetName, target, existing.ID, polErr.Error(), retryParams)
			return
		}
		if polRes.Decision == policy.DecisionRequireApproval {
			changed, err := s.store.TransitionRunState(r.Context(), existing.ID, engine.StateRetryableConflict, engine.StateAwaitingApproval, "", s.nowUTC())
			if err != nil || !changed {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "approval transition conflict"})
				return
			}
			s.notifyEvent(r.Context(), w, existing.ID, notify.ApprovalPending)
			w.Header().Set("X-Seigo-State", engine.StateAwaitingApproval)
			writeHeld(w, targetName, target, existing, polRes)
			return
		}
		tok, refund, gErr := s.guards.CheckExecutionWithRefund(restoredReq, gp, retryParams)
		if gErr != nil {
			writeGuardError(w, gErr)
			return
		}
		retryGC := &guardContext{req: restoredReq, fencingTok: tok, refundLease: refund}
		leaseTTL := targetTimeout(target) + 30*time.Second
		leaseExp := s.now().Add(leaseTTL).Format(time.RFC3339Nano)
		claim, err := permit.Dispatch(r.Context(), s.store, &existing, engine.StateRetryableConflict, permit.Lease{Owner: s.ownerID, ExpiresAt: leaseExp, Now: s.nowUTC()}, policy.CircuitLimits(policyScope, s.cfg.CircuitBreaker, target.Policy)...)
		if err != nil {
			_ = s.finalizeFencing(retryGC, false, true)
			if s.refuseCircuitFull(w, r.Context(), existing, retryGC, err) {
				return
			}
			s.internalError(w, "claim retryable lease", err, nil)
			return
		}
		if claim == nil {
			_ = s.finalizeFencing(retryGC, false, true)
			writeJSON(w, http.StatusConflict, map[string]any{"error": "operation_in_flight", "run_id": existing.ID, "state": existing.State})
			return
		}
		s.recordGuardProvenance(retryGC, existing.ID)
		storedMethod := existing.Inputs["_http_method"]
		if storedMethod == "" {
			storedMethod = r.Method
		}
		storedCT := existing.Inputs["_content_type"]
		if storedCT == "" {
			storedCT = r.Header.Get("Content-Type")
		}
		s.dispatchRESTClaimed(w, r.Context(), existing, claim, target, storedMethod, s.upstreamForRun(target, existing, upstreamURL), storedCT, storedBody, isMCP, retryGC)

	default:
		writeProblem(w, http.StatusConflict, problemTypeInFlight, "Operation In Flight", "an identical idempotent operation is already in flight", map[string]any{
			"error": "operation_in_flight", "run_id": existing.ID, "state": existing.State,
		})
	}
}

// controlledRESTRetry re-enforces every persisted guard and claims a single bounded
// retry (UNCERTAIN -> DISPATCHED with a fresh generation), recording authEv in the
// same transaction, then dispatches the stored immutable descriptor. It returns
// true when it has written the HTTP response, false when the retry budget is
// exhausted (the caller then reports blocked_blind_replay).
func (s *Server) controlledRESTRetry(
	w http.ResponseWriter,
	r *http.Request,
	existing store.RunRecord,
	targetName string,
	target config.TargetConfig,
	effect config.EffectClass,
	upstreamURL string,
	bodyBytes []byte,
	isMCP bool,
	authEv proof.Event,
) bool {
	restoredReq := guard.RestoreFromRun(existing, existing.ActionName, s.ownerID)
	restoredReq.MinLockTTL = targetTimeout(target) + 30*time.Second
	gp := s.guardPolicyForTarget(target, effect)
	if err := s.guards.CheckIdentityAndEpoch(restoredReq, gp); err != nil {
		writeGuardError(w, err)
		return true
	}
	if err := verifyStoredRequest(target, existing); err != nil {
		writeProblem(w, http.StatusConflict, problemTypeStoredRequestCorrupt, "Stored Request Corrupt", err.Error(), map[string]any{"error": "stored_request_corrupt", "run_id": existing.ID})
		return true
	}
	storedBody := bodyBytes
	if b, ok := existing.Inputs["_http_body"]; ok {
		storedBody = []byte(b)
	}
	// Round 5 B1-H3: a probe-authorised (or effect-authorised) retry is a new
	// dispatch, so the stored bytes must satisfy the policy in force NOW.
	retryParams, polErr := storedPolicyDeny(target, existing.Inputs, storedBody)
	if polErr != nil {
		// The run stays UNCERTAIN: the first attempt may have had its effect.
		writePolicyDenied(w, targetName, target, existing.ID, polErr.Error(), retryParams)
		return true
	}
	if g := s.ruleGate(r.Context(), existing); g != nil {
		s.writeRuleRefusal(w, g, existing.ID)
		return true
	}
	retryTok, gErr := s.guards.CheckExecutionAndAcquire(restoredReq, gp, retryParams)
	if gErr != nil {
		writeGuardError(w, gErr)
		return true
	}
	retryGC := &guardContext{req: restoredReq, fencingTok: retryTok, effect: effect}

	now := s.nowUTC()
	authEv.TimestampUTC = now
	leaseTTL := targetTimeout(target) + 30*time.Second
	leaseExp := s.now().Add(leaseTTL).Format(time.RFC3339Nano)
	claim, err := permit.Retry(r.Context(), s.store, s.identity, &existing, permit.Lease{Owner: s.ownerID, ExpiresAt: leaseExp, Now: now}, store.MaxAbsentRetries, authEv)
	if err != nil {
		_ = s.finalizeFencing(retryGC, false, true)
		s.internalError(w, "claim controlled retry", err, nil)
		return true
	}
	if claim == nil {
		_ = s.finalizeFencing(retryGC, false, true)
		return false
	}
	// Dispatch from stored immutable descriptor when present.
	storedMethod := existing.Inputs["_http_method"]
	if storedMethod == "" {
		storedMethod = r.Method
	}
	storedCT := existing.Inputs["_content_type"]
	if storedCT == "" {
		storedCT = r.Header.Get("Content-Type")
	}
	s.dispatchRESTClaimed(w, r.Context(), existing, claim, target, storedMethod, s.upstreamForRun(target, existing, upstreamURL), storedCT, storedBody, isMCP, retryGC)
	return true
}

// refuseClaim answers a call that was not sent because its claim is not good (any
// more). The run is settled only if nobody else can be sending the call.
func (s *Server) refuseClaim(w http.ResponseWriter, ctx context.Context, run store.RunRecord, gc *guardContext, err error) {
	if !permit.Unsent(err) {
		_ = s.finalizeFencing(gc, false, false)
		writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
		return
	}
	finCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	detail := s.hideError("use the dispatch claim", err)
	if run.DispatchGeneration > 1 {
		// An earlier attempt was sent.
		_ = s.markProxyUncertain(finCtx, &run, feedback.CodeClaimRefused+" (retry not dispatched): "+detail)
		_ = s.finalizeFencing(gc, false, false)
	} else {
		run.State, run.DispatchPID, run.UpdatedAt = engine.StateFailed, 0, s.nowUTC()
		run.ErrorSummary = feedback.CodeClaimRefused + " (not dispatched): " + detail
		_ = s.completeDispatched(finCtx, run, s.failedEvent(run, "http-proxy", run.ErrorSummary))
		_ = s.finalizeFencing(gc, false, true)
	}
	writeJSON(w, http.StatusConflict, map[string]any{"error": feedback.CodeClaimRefused, "detail": detail, "run_id": run.ID, "state": run.State})
}

func (s *Server) dispatchRESTClaimed(
	w http.ResponseWriter,
	ctx context.Context,
	run store.RunRecord,
	claim *permit.DispatchClaim,
	target config.TargetConfig,
	method, upstreamURL, contentType string,
	bodyBytes []byte,
	isMCP bool,
	gc *guardContext,
) {
	// A caller that disconnects must not cut off a write that may have reached
	// the target already. From here on only the target's timeout, or the loss of
	// the dispatch lease, ends the call.
	ctx = context.WithoutCancel(ctx)
	// The steps before and after the call are bounded as well.
	ctx, cancel := context.WithTimeout(ctx, targetTimeout(target)+30*time.Second)
	defer cancel()
	// Round 5 B1-C1: the outbound URL is pinned to the target's origin and base
	// path. A run whose stored descriptor points anywhere else is FAILED before a
	// single byte (or credential header) leaves the gateway.
	if pinErr := pinToTargetOrigin(target, upstreamURL, isMCP); pinErr != nil {
		run.State = engine.StateFailed
		run.DispatchPID = 0
		run.ErrorSummary = "origin_pin_violation: " + pinErr.Error()
		run.UpdatedAt = s.nowUTC()
		finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finCancel()
		_ = s.completeDispatched(finCtx, run, s.failedEvent(run, "http-proxy", run.ErrorSummary))
		_ = s.finalizeFencing(gc, false, true)
		writeJSON(w, http.StatusConflict, map[string]any{"error": "origin_pin_violation", "detail": pinErr.Error(), "run_id": run.ID})
		return
	}
	// v0.8 Phase B: semantic snapshot, epoch abandonment and resource
	// frontier are re-checked under the dispatch lease, immediately before
	// egress. A refusal fails the run closed; nothing is sent.
	if g := s.preDispatchGate(ctx, run); g != nil {
		finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finCancel()
		if run.DispatchGeneration > 1 {
			// A retry of an UNCERTAIN run: this attempt was not sent, but an
			// earlier one was, so FAILED would claim too much.
			_ = s.markProxyUncertain(finCtx, &run, g.code+" (retry not dispatched): "+g.detail)
			_ = s.finalizeFencing(gc, false, false)
			g.write(w, run.ID)
			return
		}
		run.State = engine.StateFailed
		run.DispatchPID = 0
		run.ErrorSummary = g.code + " (not dispatched): " + g.detail
		run.UpdatedAt = s.nowUTC()
		_ = s.completeDispatched(finCtx, run, s.failedEvent(run, "http-proxy", run.ErrorSummary))
		_ = s.finalizeFencing(gc, false, true)
		g.write(w, run.ID)
		return
	}
	// The session's cached reads are older than this write from here on. Again
	// after it: the session may have entered another epoch in between.
	s.forgetSessionReads(ctx, run)
	defer s.forgetSessionReads(ctx, run)
	bodyBytes, stampNote, err := applyStripeStamp(run, bodyBytes)
	if err != nil {
		finCtx, finCancel := context.WithTimeout(ctx, 5*time.Second)
		defer finCancel()
		_ = s.markProxyUncertain(finCtx, &run, "metadata stamp failed (not dispatched): "+err.Error())
		_ = s.finalizeFencing(gc, false, false)
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "uncertain_outcome", "state": engine.StateUncertain, "run_id": run.ID, "detail": run.ErrorSummary})
		return
	}
	// The claim is used up here, in memory and in the store. After this nobody
	// can send the call under it again, also not this server after a restart.
	if err := claim.Use(ctx, run); err != nil {
		s.refuseClaim(w, ctx, run, gc, err)
		return
	}
	// Never dispatch externally if recording the dispatched event fails.
	if _, err := s.store.AppendEvent(ctx, s.identity, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventDispatched, TimestampUTC: s.nowUTC(), Actor: "http-proxy",
		Summary: fmt.Sprintf("Dispatched %s %s with Idempotency-Key%s", method, proof.RedactTextSecrets(upstreamURL), stampNote),
		Details: map[string]any{"timeout": targetTimeout(target).String()},
	}); err != nil {
		_ = s.finalizeFencing(gc, false, true)
		s.internalError(w, "persist dispatched event", err, map[string]any{"run_id": run.ID})
		return
	}

	reqCtx, reqCancel := context.WithTimeout(ctx, targetTimeout(target))
	defer reqCancel()
	// A server that stops and runs out of time cuts the call off, so that there
	// is time to record it as UNCERTAIN.
	defer context.AfterFunc(s.cut, reqCancel)()

	// Start background lease + fence renewal so long upstream calls never expire prematurely (H-2/C5).
	// If the dispatch lease is lost, cancel reqCtx immediately.
	leaseTTL := targetTimeout(target) + 30*time.Second
	var fenceTok *concurrency.FenceToken
	if gc != nil {
		fenceTok = gc.fencingTok
	}
	stopRenew := guard.StartLeaseRenewerWithFence(reqCtx, s.store, run.ID, run.DispatchOwner, run.DispatchGeneration, leaseTTL, s.guards, fenceTok, reqCancel)
	defer stopRenew()

	// RFC-003 + Round 5 B1-C1/B1-M5: expand templated URL secrets and inject
	// broker SecretRefs ONLY after CAS claim + policy + guards + approval pass,
	// pinned to exact (origin, path_prefix).
	var injected *broker.Injected
	dispatchURL := upstreamURL
	var clearance broker.Clearance
	if len(target.SecretRefs) > 0 && s.broker != nil {
		origin, pathPrefix, oErr := broker.ClearanceOriginFromBaseURL(target.BaseURL)
		if oErr != nil {
			finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer finCancel()
			_ = s.markProxyUncertain(finCtx, &run, "broker origin error: "+oErr.Error())
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_origin_error", "run_id": run.ID})
			return
		}
		clearance = broker.Clearance{
			RunID:              run.ID,
			Owner:              run.DispatchOwner,
			Generation:         run.DispatchGeneration,
			PolicyPassed:       true,
			GuardsPassed:       true,
			Approved:           true,
			ExpectedOrigin:     origin,
			ExpectedPathPrefix: pathPrefix,
		}
		expURL, urlInj, expErr := s.broker.ExpandURL(reqCtx, upstreamURL, target.SecretRefs, clearance)
		if expErr != nil {
			finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer finCancel()
			_ = s.markProxyUncertain(finCtx, &run, "broker url expansion failed: "+expErr.Error())
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_secret_error", "run_id": run.ID})
			return
		}
		dispatchURL = expURL
		injected = injected.Merge(urlInj)
	}

	req, err := http.NewRequestWithContext(reqCtx, method, dispatchURL, bytes.NewReader(bodyBytes))
	if err != nil {
		finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finCancel()
		_ = s.markProxyUncertain(finCtx, &run, injected.ScrubString(err.Error()))
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "uncertain_outcome", "state": engine.StateUncertain, "run_id": run.ID, "detail": injected.ScrubString(err.Error())})
		return
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Idempotency-Key", run.IdempotencyKey)
	if gc != nil && gc.fencingTok != nil {
		// RFC-006 structured fence token format ("ft1.<b64url(resource)>.<epoch>.<version>").
		req.Header.Set(protocol.HeaderFenceToken, protocol.FenceToken{
			ResourceKey: gc.fencingTok.ResourceKey,
			Epoch:       gc.fencingTok.FenceEpoch,
			Version:     gc.fencingTok.Version,
		}.String())
	}
	if isMCP {
		// RFC-006: preserve MCP Streamable-HTTP transport headers on outbound dispatch.
		for _, hdr := range protocol.MCPTransportHeaders {
			if v := strings.TrimSpace(run.Inputs["_mcp_hdr_"+strings.ToLower(hdr)]); v != "" {
				req.Header.Set(hdr, v)
			}
		}
	}
	if acct := run.Inputs[inputStripeAccount]; acct != "" && !isMCP {
		req.Header.Set(headerStripeAccount, acct)
	}
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if len(target.SecretRefs) > 0 && s.broker != nil {
		hdrInj, injErr := s.broker.Inject(reqCtx, req, target.SecretRefs, clearance)
		if injErr != nil {
			finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer finCancel()
			_ = s.markProxyUncertain(finCtx, &run, "broker inject failed: "+injErr.Error())
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_secret_error", "run_id": run.ID})
			return
		}
		injected = injected.Merge(hdrInj)
	}

	resp, err := s.httpClient.Do(req)
	// Detached bounded finalization context ensures client disconnect cannot drop terminal/UNCERTAIN persistence.
	finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer finCancel()

	if err != nil {
		if s.cut.Err() != nil {
			err = errors.New("the server stopped before the answer came")
		}
		if mErr := s.markProxyUncertain(finCtx, &run, injected.ScrubString(fmt.Sprintf("upstream transport error: %v", err))); errors.Is(mErr, store.ErrLeaseLost) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
			return
		}
		w.Header().Set("X-Seigo-Run-Id", run.ID)
		w.Header().Set("X-Seigo-State", engine.StateUncertain)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "uncertain_outcome", "state": engine.StateUncertain,
			"run_id": run.ID, "operation_key": run.IdempotencyKey, "detail": run.ErrorSummary,
		})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	maxResp := s.maxBodyBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxBodyBytes
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	respBody = injected.Scrub(respBody)
	// Settling the run comes first, whether or not the labels are recorded: the
	// call was made. Only the answer is withheld.
	labelErr := s.recordRunOutput(finCtx, run, target)
	if int64(len(respBody)) > maxResp {
		reason := fmt.Sprintf("upstream response exceeded max size (%d bytes)", maxResp)
		_ = s.markProxyUncertain(finCtx, &run, reason)
		w.Header().Set("X-Seigo-Run-Id", run.ID)
		w.Header().Set("X-Seigo-State", engine.StateUncertain)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "uncertain_outcome", "state": engine.StateUncertain,
			"run_id": run.ID, "operation_key": run.IdempotencyKey, "detail": reason,
		})
		return
	}
	if readErr != nil || outcomeUnknownStatus(resp.StatusCode) {
		reason := fmt.Sprintf("upstream returned HTTP %d (readErr=%v)", resp.StatusCode, readErr)
		if mErr := s.markProxyUncertain(finCtx, &run, reason); errors.Is(mErr, store.ErrLeaseLost) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
			return
		}
		w.Header().Set("X-Seigo-Run-Id", run.ID)
		w.Header().Set("X-Seigo-State", engine.StateUncertain)
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error": "uncertain_outcome", "state": engine.StateUncertain, "upstream_status": resp.StatusCode,
			"run_id": run.ID, "operation_key": run.IdempotencyKey, "detail": reason,
		})
		return
	}

	statusCode := resp.StatusCode
	run.ExitCode = &statusCode
	run.DispatchPID = 0
	run.TargetOutput = string(respBody)
	run.UpdatedAt = s.nowUTC()

	// Only HTTP 2xx with valid non-error MCP payload is REPORTED_SUCCESS;
	// any other 4xx or MCP error/isError is FAILED; unparsable MCP 2xx is UNCERTAIN.
	isSuccess := statusCode >= 200 && statusCode < 300
	mcpErrReason := ""
	if isSuccess && isMCP {
		reason := "unparsable MCP upstream response (marking UNCERTAIN)"
		errMsg, unparsable := detectMCPError(resp.Header.Get("Content-Type"), respBody)
		if envErr := checkMCPResponse(resp.Header.Get("Content-Type"), respBody); envErr != nil {
			// Another parser could read another outcome: neither success
			// nor failure is proven.
			unparsable, reason = true, protocol.AmbiguousReplyReason+envErr.Error()
			w.Header().Set(headerMCPWarning, warnOutcomeNotTrusted)
		}
		if unparsable {
			if mErr := s.markProxyUncertain(finCtx, &run, reason); errors.Is(mErr, store.ErrLeaseLost) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
				return
			}
			w.Header().Set("X-Seigo-Run-Id", run.ID)
			w.Header().Set("X-Seigo-State", engine.StateUncertain)
			writeJSON(w, http.StatusBadGateway, map[string]any{
				"error": "uncertain_outcome", "state": engine.StateUncertain,
				"run_id": run.ID, "operation_key": run.IdempotencyKey, "detail": reason,
			})
			return
		}
		if errMsg != "" {
			isSuccess = false
			mcpErrReason = errMsg
		}
	}

	if !isSuccess {
		run.State = engine.StateFailed
		if mcpErrReason != "" {
			run.ErrorSummary = mcpErrReason
		} else {
			run.ErrorSummary = fmt.Sprintf("upstream returned non-2xx HTTP %d", statusCode)
		}
		if err := s.completeDispatched(finCtx, run, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: proof.EventFailed, TimestampUTC: s.nowUTC(), Actor: "upstream-http",
			Summary: run.ErrorSummary,
		}); err != nil {
			_ = s.finalizeFencing(gc, false, true)
			if errors.Is(err, store.ErrLeaseLost) {
				writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
				return
			}
			s.internalError(w, "persist failed run", err, map[string]any{"run_id": run.ID})
			return
		}
		_ = s.finalizeFencing(gc, false, true)
		w.Header().Set("X-Seigo-Run-Id", run.ID)
		w.Header().Set("X-Seigo-State", run.State)
		if labelErr != nil {
			s.withholdOutput(w, run, labelErr)
			return
		}
		copyUpstreamHeaders(w.Header(), resp.Header, isMCP, injected)
		if isMCP && errors.Is(checkMCPResponse(resp.Header.Get("Content-Type"), respBody), protocol.ErrAmbiguousEnvelope) {
			w.Header().Set(headerMCPWarning, warnAmbiguousResponse)
		}
		writeTargetAnswer(w, statusCode, resp.Header.Get("Content-Type"), respBody, isMCP)
		return
	}

	run.State = engine.StateReported
	if err := s.completeDispatched(finCtx, run, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventTargetReported, TimestampUTC: s.nowUTC(), Actor: "upstream-http",
		Summary: fmt.Sprintf("Upstream returned HTTP %d", statusCode),
	}); err != nil {
		if errors.Is(err, store.ErrLeaseLost) {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "dispatch_lease_lost", "run_id": run.ID})
			return
		}
		s.internalError(w, "persist reported run", err, map[string]any{"run_id": run.ID})
		return
	}
	if fErr := s.finalizeFencing(gc, true, false); fErr != nil {
		// H-2: Never return a non-2xx HTTP status after upstream REPORTED_SUCCESS;
		// record warning header and event instead.
		w.Header().Set("X-Seigo-Fence-Warning", s.hideError("commit the fence", fErr))
		store.RecordAudit(finCtx, s.store, s.identity, proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: "fencing_warning", TimestampUTC: s.nowUTC(), Actor: "http-proxy",
			Summary: fmt.Sprintf("Fence commit warning after REPORTED_SUCCESS: %v", fErr),
		})
	}

	w.Header().Set("X-Seigo-Run-Id", run.ID)
	w.Header().Set("X-Seigo-State", run.State)
	if labelErr != nil {
		s.withholdOutput(w, run, labelErr)
		return
	}
	speculate.ApplyWaitHeaders(w.Header(), speculate.ClassifyWait(run.State, protocol.EffectClass(effectForRun(target, run.Inputs)), 0))
	copyUpstreamHeaders(w.Header(), resp.Header, isMCP, injected)
	if isMCP {
		s.observeServerRequests(finCtx, w, mcpPeer{runTenant(run), runActor(run), run.Inputs["_seigo_target"],
			mcpSession(resp.Header, run.Inputs["_mcp_hdr_"+strings.ToLower(protocol.HeaderMCPSessionID)])}, resp.Header.Get("Content-Type"), respBody)
	}
	w.WriteHeader(statusCode)
	_, _ = w.Write(respBody)
}

// failedEvent is the evidence that a run failed, for the transaction that says so.
func (s *Server) failedEvent(run store.RunRecord, actor, summary string) proof.Event {
	return proof.Event{RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventFailed, TimestampUTC: s.nowUTC(), Actor: actor, Summary: summary}
}

// completeDispatched stores the outcome of a claimed run and its evidence.
func (s *Server) completeDispatched(ctx context.Context, run store.RunRecord, evs ...proof.Event) error {
	if run.DispatchOwner != "" && run.DispatchGeneration > 0 {
		if err := s.store.CompleteWithEvents(ctx, s.identity, run.DispatchOwner, run.DispatchGeneration, run, evs...); err != nil {
			return err
		}
		if admission.IntentResolved(run.State) {
			s.runEpochs().Settle(ctx, run)
			s.dropIFCEvidence(ctx, run)
		}
		return nil
	}
	// Round 5 B1-C4: an outcome write is ALWAYS fenced by (owner, generation).
	// A run without a dispatch lease never had the right to dispatch, so there
	// is no unfenced UpdateRun fallback.
	return fmt.Errorf("%w: run %s has no dispatch lease (owner=%q generation=%d); refusing unfenced outcome write", store.ErrLeaseLost, run.ID, run.DispatchOwner, run.DispatchGeneration)
}

// failCorruptRun fails a run awaiting approval whose stored request does not
// match its admitted input hash.
func (s *Server) failCorruptRun(ctx context.Context, run store.RunRecord, actor string, cause error) {
	_, _ = s.store.TransitionWithEvent(ctx, s.identity, run.ID, engine.StateAwaitingApproval, engine.StateFailed, cause.Error(), s.nowUTC(), s.failedEvent(run, actor, cause.Error()))
}

func (s *Server) dispatchApprovedProxyRun(ctx context.Context, run store.RunRecord, approval *permit.ApprovalPermit, targetName, actor string) (*store.RunRecord, int, error) {
	if err := approval.Use(run, actor); err != nil {
		return nil, http.StatusConflict, err
	}
	target, ok := s.cfg.Targets[targetName]
	if !ok {
		return nil, http.StatusNotFound, fmt.Errorf("unknown target %q", targetName)
	}
	// T15: never dispatch bytes other than the ones admitted and approved.
	if err := verifyStoredRequest(target, run); err != nil {
		s.failCorruptRun(ctx, run, actor, err)
		return nil, http.StatusConflict, err
	}
	if intent := run.Inputs["_seigo_git_intent"]; intent != "" {
		request, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost", nil)
		request.Header.Set("X-Seigo-Git-Intent", intent)
		request.Header.Set("X-Seigo-Git-Lease-Id", run.Inputs["_seigo_git_lease_id"])
		response := &captureResponseWriter{header: make(http.Header)}
		release, ok := s.enforceGitIntent(response, request, authPrincipal{Principal: run.Inputs["_seigo_submitter"], Enforced: true})
		if !ok {
			return nil, http.StatusConflict, errors.New("git intent conflict at approval")
		}
		defer release()
	}
	// C2: Re-enforce persisted Airlock, Epoch, Lease, and Fencing guards at approval dispatch time!
	restoredReq := guard.RestoreFromRun(run, run.ActionName, s.ownerID)
	restoredReq.MinLockTTL = targetTimeout(target) + 30*time.Second
	gp := s.guardPolicyForTarget(target, effectForRun(target, run.Inputs))
	if err := s.guards.CheckIdentityAndEpoch(restoredReq, gp); err != nil {
		code := http.StatusForbidden
		if errors.Is(err, guard.ErrEpochRejected) {
			code = http.StatusConflict
		}
		return nil, code, err
	}
	storedBody := []byte(run.Inputs["_http_body"])
	// Round 5 B1-C1/B1-H3: re-evaluate the target policy on the exact stored
	// bytes at approval (dispatch) time. Approval satisfies require_approval; it
	// never overrides a deny that holds now.
	isMCPRun := run.Inputs["_seigo_is_mcp"] == "true"
	effect := effectForRun(target, run.Inputs)
	bodyParams, polErr := storedPolicyDeny(target, run.Inputs, storedBody)
	if polErr != nil {
		reason := "policy denied at approval time: " + polErr.Error()
		_, _ = s.store.TransitionWithEvent(ctx, s.identity, run.ID, engine.StateAwaitingApproval, engine.StateFailed, reason, s.nowUTC(), s.failedEvent(run, actor, reason))
		updated, _ := s.store.GetRunByID(ctx, run.ID)
		return updated, http.StatusForbidden, errors.New(reason)
	}
	tok, gErr := s.guards.CheckExecutionAndAcquire(restoredReq, gp, bodyParams)
	if gErr != nil {
		code := http.StatusConflict
		if errors.Is(gErr, guard.ErrLeaseDenied) {
			code = http.StatusForbidden
		}
		return nil, code, gErr
	}
	gc := &guardContext{req: restoredReq, fencingTok: tok, effect: effect}

	leaseExp := s.now().Add(targetTimeout(target) + 30*time.Second).Format(time.RFC3339Nano)
	claim, err := permit.Dispatch(ctx, s.store, &run, engine.StateAwaitingApproval, permit.Lease{Owner: s.ownerID, ExpiresAt: leaseExp, Now: s.nowUTC()})
	if err != nil {
		_ = s.finalizeFencing(gc, false, true)
		return nil, http.StatusInternalServerError, errors.New(s.hideError("claim approval lease", err))
	}
	if claim == nil {
		_ = s.finalizeFencing(gc, false, true)
		return nil, http.StatusConflict, errors.New("run is no longer awaiting approval")
	}
	s.recordGuardProvenance(gc, run.ID)
	if _, err := s.store.AppendEvent(ctx, s.identity, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventApproved, TimestampUTC: s.nowUTC(), Actor: actor,
		Summary: fmt.Sprintf("Run approved by %s", actor),
	}); err != nil {
		_ = s.finalizeFencing(gc, false, true)
		return nil, http.StatusInternalServerError, errors.New(s.hideError("persist approved event", err))
	}

	recW := &captureResponseWriter{header: http.Header{}}
	s.dispatchRESTClaimed(recW, ctx, run, claim, target, run.Inputs["_http_method"], s.upstreamForRun(target, run, ""), run.Inputs["_content_type"], storedBody, isMCPRun, gc)
	updated, err := s.store.GetRunByID(ctx, run.ID)
	if err != nil {
		return nil, http.StatusInternalServerError, errors.New(s.hideError("read the run", err))
	}
	if recW.header.Get("Content-Type") == "application/problem+json" {
		// A gateway refusal before egress (for example the v0.8 pre-dispatch
		// gate) is returned to the approver as the same RFC 9457 problem.
		return updated, recW.status, &capturedProblem{status: recW.status, body: recW.body.Bytes()}
	}
	return updated, recW.status, nil
}

// capturedProblem carries an RFC 9457 problem written by a nested handler.
type capturedProblem struct {
	status int
	body   []byte
}

func (c *capturedProblem) Error() string { return string(c.body) }

func (c *capturedProblem) write(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(c.status)
	_, _ = w.Write(c.body)
}

// --- Streamable-HTTP MCP Proxy (/mcp/<target>) ---

func (s *Server) handleHTTPMCPProxy(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	releaseIntent, ok := s.enforceGitIntent(w, r, principal)
	if !ok {
		return
	}
	defer releaseIntent()
	// There is no server-sent stream to open and no session to delete here. A
	// client that tries one expects 405 and carries on.
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	targetName := strings.Trim(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/")
	target, ok := s.cfg.Targets[targetName]
	if !ok || strings.TrimSpace(target.BaseURL) == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeUnknownTarget, "detail": fmt.Sprintf("unknown mcp target %q", targetName)})
		return
	}
	if s.refuseUngranted(w, principal, targetName) {
		return
	}
	if !target.ServesMCP() {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeToolNotAllowed})
		return
	}

	rawBody, err := readBodyStrict(w, r, s.maxBodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	// T15: Go decodes struct fields case-insensitively and keeps the last
	// duplicate; a JS or Python target may not. Reject any envelope that is
	// not unambiguous under seigo.profile.v1 before classifying it, so Seigo
	// and the target always see the same method, tool and arguments.
	if _, perr := protocol.JCS(rawBody); perr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error: ambiguous or non-profile JSON: " + perr.Error()}})
		return
	}
	if perr := protocol.CheckExactEnvelopeMembers(rawBody); perr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error: " + perr.Error()}})
		return
	}
	var rpcReq struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(rawBody, &rpcReq); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "error": map[string]any{"code": -32700, "message": "parse error"}})
		return
	}

	if rpcReq.Method != protocol.MCPToolsCall {
		// Only an exact, case-sensitive allowlist of methods passes without
		// admission; a client's response to a server request (no method,
		// with result or error) is forwarded as well. Everything else,
		// including resources/read, prompts/get, vendor methods and case
		// variants such as "Tools/call", fails closed unless the target
		// lists it in mcp_passthrough_methods. A response must answer a
		// request the target sent this client (mcp_server_requests.go).
		isResponse := rpcReq.Method == "" && len(rpcReq.ID) > 0 && (len(rpcReq.Result) > 0 || len(rpcReq.Error) > 0)
		if !isResponse {
			allow, aerr := protocol.NewMCPMethodAllowlist(target.MCPPassthroughMethods)
			if aerr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32603, "message": s.hideError("read the MCP passthrough allowlist", aerr)}})
				return
			}
			if !allow.Allows(rpcReq.Method) {
				writeJSON(w, http.StatusForbidden, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32601,
					"message": fmt.Sprintf("method %q is not forwarded by Seigo (not in the MCP passthrough allowlist for target %q)", rpcReq.Method, targetName)}})
				return
			}
		}
		// B1 (CRITICAL): enforce IFC sink guard on ALL forwarded HTTP-MCP
		// methods, not just tools/call.
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, rpcReq.Method, rawBody) {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceMCP, mcpCall(targetName, rawBody)) {
			return
		}
		if isResponse {
			peer := mcpPeer{s.tenantFromRequest(r), principal.actor(), targetName, strings.TrimSpace(r.Header.Get(protocol.HeaderMCPSessionID))}
			if cerr := s.consumeServerRequest(r.Context(), peer, rpcReq.ID); cerr != nil {
				status, code, message := http.StatusForbidden, -32600, cerr.Error()
				if !errors.Is(cerr, errUnsolicitedMCPResponse) {
					status, code, message = http.StatusInternalServerError, -32603, s.hideError("match the MCP response", cerr)
				}
				writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": code, "message": message}})
				return
			}
		}
		if rpcReq.Method == "tools/list" {
			// v0.8 B1: observe the downstream tool definitions so a run's
			// pinned tool_schema_hash can detect a redefined or vanished
			// tool. The list is withheld unless the observation is durable:
			// a client never acts on a list Seigo could not record.
			s.forwardRawPOST(w, r, target.BaseURL, target, rawBody, "", func(contentType string, body []byte) error {
				oerr := admission.RecordToolsList(r.Context(), s.store, targetName, rawBody, contentType, body, s.identity)
				// Descriptions are marked untrusted but do not taint the
				// principal: every MCP client lists before it calls, so a
				// durable taint would refuse every later call on an IFC
				// target. Destination and authority arguments of a pinned
				// target are protected by the signed-envelope requirement.
				if oerr == nil {
					w.Header().Set("X-Seigo-Tool-Descriptions", "untrusted_tool_output")
				}
				if oerr != nil {
					status := http.StatusInternalServerError
					if errors.Is(oerr, admission.ErrManifestDrift) {
						status = http.StatusConflict
					}
					if errors.Is(oerr, admission.ErrToolsListUnobservable) {
						status = http.StatusBadGateway
					}
					reason := oerr.Error()
					if status == http.StatusInternalServerError {
						reason = s.hideError("record the tool list", oerr)
					}
					writeJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32603, "message": "tools/list withheld: " + reason}})
				}
				return oerr
			})
			return
		}
		s.forwardRawPOST(w, r, target.BaseURL, target, rawBody, "", nil)
		return
	}

	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rpcReq.Params, &params); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32602, "message": "invalid params"}})
		return
	}
	// Without a name the effect of the whole target would apply, but a tool is
	// read_only only when tool_effects names it.
	if strings.TrimSpace(params.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"jsonrpc": "2.0", "id": rpcReq.ID, "error": map[string]any{"code": -32602, "message": "invalid params: tools/call needs a tool name"}})
		return
	}

	if !target.AllowsTool(params.Name) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeToolNotAllowed})
		return
	}

	manifestDigest, manifestErr := admission.CheckManifest(r.Context(), s.store, targetName, params.Name, r.Header.Get(admission.ManifestHeader))
	if manifestErr != nil || (manifestDigest != "" && r.Header.Get("X-Seigo-Code-Mode") == "true" && r.Header.Get(admission.ManifestHeader) == "") {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "manifest_drift"})
		return
	}

	occurrence, err := protocol.Occurrence(rpcReq.Params)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidOccurrence})
		return
	}

	actionName := "mcp-http:" + targetName + ":" + params.Name
	effect := target.EffectFor(params.Name)
	if effect != config.EffectUnspecified {
		w.Header().Set("X-Seigo-Effect", string(effect))
	}
	// RFC-002: tools explicitly declared read_only perform no external write;
	// forward without a durable run, but still through the airlock and IFC sink guard.
	if config.RulesFor(effect).Passthrough {
		if _, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, actionName, params.Name, effect); !ok {
			return
		}
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, params.Name, rawBody) {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceMCP, mcpCall(targetName, rawBody)) {
			return
		}
		rec, record := s.recordForShadow(w, r, principal, targetName, target.BaseURL, rawBody, true)
		s.forwardCachedPassthrough(rec, r, target.BaseURL, target, rawBody, effect, true)
		record()
		return
	}

	// Discovery and read-only tools were served above. Whatever the HTTP method,
	// the body decides what an MCP request does.
	if s.refuseExclusive(w, r, targetName) {
		return
	}

	// Enforce Airlock quarantine & Checkpoint Epoch continuity before creating/replaying any MCP run.
	gc, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, actionName, params.Name, effect)
	if !ok {
		return
	}

	// RFC-004: enforce IFC taint sink guard on HTTP MCP mutations.
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, params.Name, rawBody) {
		return
	}

	// B2 (HIGH): honor explicit X-Seigo-Key / Idempotency-Key (rejecting mismatches
	// with 400) and namespace both explicit and implicit MCP keys by authenticated
	// principal so two principals never collide with 403.
	if args, err := policy.ParamsFromJSONStrict(params.Arguments); err == nil { // an unreadable one is refused below
		if err := reconcile.CheckReservedMetadata(target.Reconcile, args); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	explicitKey := strings.TrimSpace(r.Header.Get("X-Seigo-Key"))
	idemHdr := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if explicitKey != "" && idemHdr != "" && explicitKey != idemHdr {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "conflicting X-Seigo-Key and Idempotency-Key headers"})
		return
	}
	if explicitKey == "" {
		explicitKey = idemHdr
	}
	if explicitKey != "" && occurrence > 1 {
		// The key names the intent already.
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidOccurrence})
		return
	}
	var opKey, legacyKey string
	derived := explicitKey == ""
	if explicitKey != "" {
		if opKey, err = boundExplicitKey(principal, "mcp:"+targetName, explicitKey); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("invalid explicit key: %v", err)})
			return
		}
	} else {
		mcpScope := "http-mcp:" + targetName
		if principal.Enforced && strings.TrimSpace(principal.Principal) != "" {
			mcpScope = "http-mcp:" + principal.Principal + ":" + targetName
		}
		// RFC-006 derived key: sk1_ CanonicalKey over (principal,
		// "mcp:<target>", tool, arguments minus _meta); the pre-v0.8
		// ForMCPTool key is kept only to find runs admitted before the
		// upgrade.
		opKey, err = protocol.CanonicalKey(mcpDerivedKeyInput(principal, targetName, params.Name, params.Arguments, occurrence))
		if err == nil {
			legacyKey, err = identity.ForMCPTool(mcpScope, params.Name, params.Arguments)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	inputs := map[string]string{
		"_seigo_target":       targetName,
		"_seigo_submitter":    principal.Principal,
		"_seigo_git_intent":   strings.TrimSpace(r.Header.Get("X-Seigo-Git-Intent")),
		"_seigo_git_lease_id": strings.TrimSpace(r.Header.Get("X-Seigo-Git-Lease-Id")),
		"_seigo_is_mcp":       "true",
		"_http_method":        http.MethodPost,
		"_http_url":           target.BaseURL,
		"_http_body":          string(rawBody),
		"_content_type":       "application/json",
		"tool":                params.Name,
	}
	for _, hdr := range protocol.MCPTransportHeaders {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			inputs["_mcp_hdr_"+strings.ToLower(hdr)] = v
		}
	}
	guard.PersistToInputs(inputs, gc.req)
	bindIFCContext(inputs, r, principal)
	canonArgs := string(params.Arguments)
	if len(params.Arguments) > 0 {
		if jcs, err := protocol.JCS(params.Arguments); err == nil {
			canonArgs = string(jcs)
		}
	}
	descriptor := map[string]string{
		"target":    targetName,
		"tool":      params.Name,
		"arguments": canonArgs,
	}
	inputHash, _ := admittedInputHash(descriptor, inputs)
	now := s.nowUTC()

	tenantID := s.tenantFromRequest(r)
	scopedKey := scopedIdempotencyKey(tenantID, opKey)
	// Earlier versions had no occurrences, so their key can only be that of the
	// first one.
	firstLegacyKey := ""
	if occurrence > 1 {
		if occurrence == 2 {
			firstLegacyKey = legacyKey
		}
		legacyKey = ""
	}
	if derived {
		if scopedKey, err = s.resolveDerivedKey(r.Context(), tenantID, principal, opKey, legacyKey); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "idempotency key lookup failed"})
			return
		}
	}
	previousKey := ""
	if occurrence > 1 {
		if previousKey, err = protocol.CanonicalKey(mcpDerivedKeyInput(principal, targetName, params.Name, params.Arguments, occurrence-1)); err == nil {
			previousKey, err = s.resolveDerivedKey(r.Context(), tenantID, principal, previousKey, firstLegacyKey)
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "idempotency key lookup failed"})
			return
		}
	}
	if !s.gateNewMCPCall(w, r.Context(), targetName, params.Name, scopedKey, previousKey) {
		return
	}
	snapshot, ok := s.admitSemantics(w, r.Context(), targetName, target, params.Name, true, gc, inputs)
	if !ok {
		return
	}
	mcpCandidate := store.RunRecord{
		ID: s.newRunID(), TenantID: tenantID, PrincipalID: principal.Principal, ActionName: actionName, IdempotencyKey: scopedKey,
		Inputs: inputs, InputHash: inputHash, State: engine.StatePending,
		CommandRendered: "mcp-http " + params.Name, CreatedAt: now, UpdatedAt: now,
		SemanticSnapshot: snapshot,
	}
	run, created, err := s.store.CreateRunWithEventIfNotExists(r.Context(), s.identity, mcpCandidate, store.AdmittedEvent(mcpCandidate, "mcp-http-proxy"))
	if err != nil {
		s.internalError(w, "record the run", err, nil)
		return
	}
	if !created {
		if principal.Enforced && principal.Role == RoleAgent && run.Inputs["_seigo_submitter"] != principal.Principal {
			writeProblem(w, http.StatusForbidden, problemTypePrincipalRevoked, "Idempotency Key Forbidden", "idempotency key belongs to another principal", map[string]any{
				"error": "idempotency_key_forbidden",
			})
			return
		}
		if run.ActionName != actionName || !sameAdmittedRequest(target, run, descriptor) {
			writeProblem(w, http.StatusUnprocessableEntity, problemTypeIdempotencyMismatch, "Idempotency Key Payload Mismatch", "idempotency key already used for a different MCP tool or arguments", map[string]any{
				"error":  "idempotency_conflict",
				"run_id": run.ID,
			})
			return
		}
		s.handleExistingRESTRun(w, r, run, targetName, target, target.BaseURL, rawBody, true, rpcReq.ID)
		return
	}
	if !s.persistIFCEvidence(w, r, run, gc) {
		return
	}
	if !s.registerAdmittedIntent(w, r.Context(), run, gc) {
		return
	}
	if !s.admitByRules(w, r, run, gc) {
		return
	}

	argParams, argErr := policy.ParamsFromJSONStrict(params.Arguments)
	if argErr != nil {
		_ = s.failPolicyRun(r.Context(), run, argErr.Error())
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": argErr.Error()})
		return
	}
	// H-1: Enforce global circuit breaker AND target policy keyed by target scope.
	policyScope := "mcp-http:" + targetName + ":*"
	if s.cfg.CircuitBreaker != nil {
		if err := policy.EvaluateLimits(r.Context(), s.now(), s.store, policyScope, s.cfg.CircuitBreaker, argParams); err != nil {
			s.pauseRun(w, r.Context(), run, err)
			return
		}
	}
	polRes, err := s.evaluateTargetPolicy(r.Context(), run, policyScope, target, effect, params.Name, argParams)
	if err != nil {
		if errors.Is(err, policy.ErrCircuitBreakerOpen) {
			s.pauseRun(w, r.Context(), run, err)
			return
		}
		if fErr := s.failPolicyRun(r.Context(), run, err.Error()); fErr != nil {
			s.internalError(w, "persist policy failure", fErr, nil)
			return
		}
		writePolicyDenied(w, targetName, target, run.ID, err.Error(), argParams)
		return
	}

	if _, err := s.store.AppendEvent(r.Context(), s.identity, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventAuthorized, TimestampUTC: s.nowUTC(), Actor: "mcp-http-proxy",
		Summary: fmt.Sprintf("Authorized HTTP MCP tool %s", params.Name),
	}); err != nil {
		s.internalError(w, "persist authorized event", err, nil)
		return
	}

	if polRes.Decision == policy.DecisionRequireApproval {
		ok, err := s.store.TransitionWithEvent(r.Context(), s.identity, run.ID, engine.StatePending, engine.StateAwaitingApproval, "", s.nowUTC(), proof.Event{
			RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: proof.EventApprovalRequested, TimestampUTC: s.nowUTC(), Actor: "mcp-http-proxy",
			Summary: fmt.Sprintf("Approval required (%s)", polRes.Reason),
		})
		if err != nil {
			s.internalError(w, "persist awaiting_approval", err, nil)
			return
		}
		if !ok {
			writeJSON(w, http.StatusConflict, map[string]any{"error": "concurrent state transition", "run_id": run.ID})
			return
		}
		w.Header().Set("X-Seigo-Run-Id", run.ID)
		s.notifyEvent(r.Context(), w, run.ID, notify.ApprovalPending)
		w.Header().Set("X-Seigo-State", engine.StateAwaitingApproval)
		speculate.ApplyWaitHeaders(w.Header(), speculate.ClassifyWait(engine.StateAwaitingApproval, protocol.EffectClass(effect), 0))
		writeHeld(w, targetName, target, run, polRes)
		return
	}

	if gErr := s.enforceExecutionGuards(w, gc, target, argParams); gErr != nil {
		if errors.Is(gErr, guard.ErrResourceConflict) {
			_, _ = s.store.TransitionRunState(r.Context(), run.ID, engine.StatePending, engine.StateRetryableConflict, gErr.Error(), s.nowUTC())
		} else {
			_ = s.failPolicyRun(r.Context(), run, gErr.Error())
		}
		return
	}

	leaseExp := s.now().Add(targetTimeout(target) + 30*time.Second).Format(time.RFC3339Nano)
	claim, err := permit.Dispatch(r.Context(), s.store, &run, engine.StatePending, permit.Lease{Owner: s.ownerID, ExpiresAt: leaseExp, Now: s.nowUTC()}, policy.CircuitLimits(policyScope, s.cfg.CircuitBreaker, target.Policy)...)
	if err != nil {
		_ = s.finalizeFencing(gc, false, true)
		if s.refuseCircuitFull(w, r.Context(), run, gc, err) {
			return
		}
		s.internalError(w, "claim dispatch lease", err, nil)
		return
	}
	if claim == nil {
		_ = s.finalizeFencing(gc, false, true)
		writeJSON(w, http.StatusConflict, map[string]any{"error": "concurrent claim failed", "run_id": run.ID})
		return
	}
	s.recordGuardProvenance(gc, run.ID)
	s.dispatchRESTClaimed(w, r.Context(), run, claim, target, http.MethodPost, target.BaseURL, "application/json", rawBody, true, gc)
}

// detectMCPError classifies the response to an MCP call (JSON or SSE) from the
// messages protocol.MCPMessages reads, the same ones checkMCPResponse checks.
// Every message must be readable: one that is not makes the whole response
// unparsable, whatever the others say, and the run UNCERTAIN.
func detectMCPError(contentType string, respBody []byte) (errReason string, unparsable bool) {
	msgs, ok := protocol.MCPMessages(contentType, respBody)
	if !ok || bytes.HasPrefix(bytes.TrimSpace(respBody), []byte("[")) { // a batch does not answer one call
		return "", true
	}
	answered := false
	for _, m := range msgs {
		if m.Method != "" {
			continue // a notification or server request
		}
		var msg struct {
			Error *struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
			Result *struct {
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if json.Unmarshal(m.Raw, &msg) != nil || (msg.Error == nil && msg.Result == nil) {
			return "", true
		}
		answered = true
		switch {
		case errReason != "": // the first error is reported
		case msg.Error != nil:
			errReason = fmt.Sprintf("MCP JSON-RPC error %d: %s", msg.Error.Code, msg.Error.Message)
		case msg.Result.IsError:
			errReason = "MCP tool returned isError=true"
		}
	}
	return errReason, !answered
}

func rewriteJSONRPCID(respBody []byte, newID json.RawMessage) []byte {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(respBody, &m); err != nil {
		return respBody
	}
	m["id"] = newID
	b, err := json.Marshal(m)
	if err != nil {
		return respBody
	}
	return b
}

func (s *Server) driverForTarget(targetName string) (reconcile.Driver, error) {
	if s.drivers != nil {
		if d, ok := s.drivers[targetName]; ok && d != nil {
			return d, nil
		}
	}
	if t, ok := s.cfg.Targets[targetName]; ok && t.Reconcile != nil {
		return reconcile.FromConfig(t.Reconcile)
	}
	return nil, nil
}

func (s *Server) forwardPassthrough(w http.ResponseWriter, r *http.Request, upstreamURL string, target config.TargetConfig, body []byte) {
	stripeAccount, err := callerStripeAccount(r.Header, target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	reqCtx, cancel := context.WithTimeout(r.Context(), targetTimeout(target))
	defer cancel()
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	var injected *broker.Injected
	dispatchURL := upstreamURL
	var clearance broker.Clearance
	if len(target.SecretRefs) > 0 && s.broker != nil {
		if origin, pathPrefix, oErr := broker.ClearanceOriginFromBaseURL(target.BaseURL); oErr == nil {
			clearance = broker.Clearance{
				ReadOnly:           true,
				ExpectedOrigin:     origin,
				ExpectedPathPrefix: pathPrefix,
			}
			if expURL, urlInj, expErr := s.broker.ExpandURL(reqCtx, upstreamURL, target.SecretRefs, clearance); expErr == nil {
				dispatchURL = expURL
				injected = injected.Merge(urlInj)
			}
		}
	}
	req, err := http.NewRequestWithContext(reqCtx, r.Method, dispatchURL, bodyReader)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	if body != nil {
		if ct := r.Header.Get("Content-Type"); ct != "" {
			req.Header.Set("Content-Type", ct)
		}
	}
	if stripeAccount != "" {
		req.Header.Set(headerStripeAccount, stripeAccount)
	}
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if len(target.SecretRefs) > 0 && s.broker != nil && clearance.ExpectedOrigin != "" {
		hdrInj, injErr := s.broker.Inject(reqCtx, req, target.SecretRefs, clearance)
		if injErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_secret_error"})
			return
		}
		injected = injected.Merge(hdrInj)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	maxResp := s.maxBodyBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxBodyBytes
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if readErr != nil || int64(len(respBody)) > maxResp {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream response incomplete or too large"})
		return
	}
	respBody = injected.Scrub(respBody)
	// RFC-004 + Round 5 B2-C2/B2-H2: persist read-only response taint BEFORE writing response bytes.
	if err := s.recordPassthroughIFCTaint(r, target); err != nil {
		s.internalError(w, "record the taint of the answer", err, map[string]any{"error": "ifc_taint_persist_failed"})
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	copyUpstreamHeaders(w.Header(), resp.Header, false, injected)
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

// forwardRawPOST forwards an unadmitted MCP message and returns the response.
// accept, when set, sees a successful response before anything of it reaches
// the client; when it returns an error it has written the refusal itself and
// the response is withheld, with no trace of it left behind.
func (s *Server) forwardRawPOST(w http.ResponseWriter, r *http.Request, upstreamURL string, target config.TargetConfig, body []byte, idemKey string, accept func(contentType string, body []byte) error) {
	reqCtx, cancel := context.WithTimeout(r.Context(), targetTimeout(target))
	defer cancel()
	var injected *broker.Injected
	dispatchURL := upstreamURL
	var clearance broker.Clearance
	if len(target.SecretRefs) > 0 && s.broker != nil {
		if origin, pathPrefix, oErr := broker.ClearanceOriginFromBaseURL(target.BaseURL); oErr == nil {
			clearance = broker.Clearance{
				ReadOnly:           true,
				ExpectedOrigin:     origin,
				ExpectedPathPrefix: pathPrefix,
			}
			if expURL, urlInj, expErr := s.broker.ExpandURL(reqCtx, upstreamURL, target.SecretRefs, clearance); expErr == nil {
				dispatchURL = expURL
				injected = injected.Merge(urlInj)
			}
		}
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, dispatchURL, bytes.NewReader(body))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	// RFC-006: preserve MCP Streamable-HTTP transport headers on outbound request.
	protocol.CopyMCPHeaders(req.Header, r.Header)
	for k, v := range target.Headers {
		req.Header.Set(k, v)
	}
	if len(target.SecretRefs) > 0 && s.broker != nil && clearance.ExpectedOrigin != "" {
		hdrInj, injErr := s.broker.Inject(reqCtx, req, target.SecretRefs, clearance)
		if injErr != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "broker_secret_error"})
			return
		}
		injected = injected.Merge(hdrInj)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": injected.ScrubString(err.Error())})
		return
	}
	defer func() { _ = resp.Body.Close() }()
	maxResp := s.maxBodyBytes
	if maxResp <= 0 {
		maxResp = DefaultMaxBodyBytes
	}
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
	if readErr != nil || int64(len(respBody)) > maxResp {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "upstream response incomplete or too large"})
		return
	}
	respBody = injected.Scrub(respBody)
	// RFC-004: persist read-only MCP response taint BEFORE returning bytes.
	if err := s.recordPassthroughIFCTaint(r, target); err != nil {
		s.internalError(w, "record the taint of the answer", err, map[string]any{"error": "ifc_taint_persist_failed"})
		return
	}
	success := resp.StatusCode >= 200 && resp.StatusCode < 300
	if success && accept != nil && accept(resp.Header.Get("Content-Type"), respBody) != nil {
		return
	}
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	copyUpstreamHeaders(w.Header(), resp.Header, true, injected)
	if success {
		// Last, when the response is certain to be written: a server request
		// the client never saw must not become answerable.
		p, _ := s.authenticate(r)
		targetName := strings.Trim(strings.TrimPrefix(r.URL.Path, "/mcp/"), "/")
		s.observeServerRequests(r.Context(), w, mcpPeer{s.boundTenant(p), p.actor(), targetName, mcpSession(resp.Header, r.Header.Get(protocol.HeaderMCPSessionID))},
			resp.Header.Get("Content-Type"), respBody)
	}
	writeTargetAnswer(w, resp.StatusCode, resp.Header.Get("Content-Type"), respBody, true)
}

func (s *Server) failPolicyRun(ctx context.Context, run store.RunRecord, reason string) error {
	_, err := s.store.TransitionWithEvent(ctx, s.identity, run.ID, engine.StatePending, engine.StateFailed, reason, s.nowUTC(), s.failedEvent(run, "seigo", "Refused before dispatch: "+reason))
	return err
}

func (s *Server) markProxyUncertain(ctx context.Context, run *store.RunRecord, reason string) error {
	now := s.nowUTC()
	run.State = engine.StateUncertain
	run.DispatchPID = 0
	run.ErrorSummary = reason
	run.UpdatedAt = now
	if err := s.completeDispatched(ctx, *run, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: proof.EventUncertain, TimestampUTC: now, Actor: "http-proxy",
		Summary: reason,
	}); err != nil {
		return err
	}
	if s.notifier != nil {
		s.notifier.Emit(alert.Payload{
			Event: "uncertain", RunID: run.ID, ActionName: run.ActionName,
			IdempotencyKey: run.IdempotencyKey, State: run.State, Detail: reason,
		})
	}
	return nil
}

type captureResponseWriter struct {
	header http.Header
	body   bytes.Buffer
	status int
}

// code returns the response status; a body without WriteHeader means 200.
func (c *captureResponseWriter) code() int {
	if c.status == 0 {
		return http.StatusOK
	}
	return c.status
}

func (c *captureResponseWriter) Header() http.Header         { return c.header }
func (c *captureResponseWriter) WriteHeader(statusCode int)  { c.status = statusCode }
func (c *captureResponseWriter) Write(b []byte) (int, error) { return c.body.Write(b) }

func writeJSON(w http.ResponseWriter, status int, v any) {
	if body, ok := v.(map[string]any); ok {
		if a := agentReplyOf(w); a != nil {
			a.answer(status, "application/json", body, "")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encodeJSON(w, v)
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

// --- Multi-Step Sagas (/v1/tx/*) & Surgical Quarantine (/v1/quarantine) ---

func (s *Server) handleTxBegin(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		TxID string `json:"tx_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	txID, ok := s.scopedID(w, principal, req.TxID)
	if !ok {
		return
	}
	saga, err := s.txCoord.Begin(txID)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, saga)
}

func (s *Server) handleTxList(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	visible, err := s.txCoord.ListFiltered(func(txID string) bool {
		return s.canAccessScopedID(principal, txID)
	})
	if err != nil {
		fmt.Fprintf(s.warnings, "seigo: tx list failed reading sagas: %v\n", err)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "sagas cannot be read"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sagas": visible})
}

func (s *Server) handleTxGet(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, saga)
}

func (s *Server) handleTxAddStep(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		tx.Step
		OperationPrincipal string `json:"operation_principal"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	st := req.Step
	if st.OperationKey, err = stepRunKey(principal.Enforced, memoryTenantOf(saga.TxID), st, req.OperationPrincipal); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err := s.txCoord.AddStep(saga.TxID, st); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"added": st.ID})
}

func (s *Server) handleTxCommitStep(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		StepID string `json:"step_id"`
		RunID  string `json:"run_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	// A step may cite only a run the operator can see.
	if run, err := s.store.GetRunByID(r.Context(), strings.TrimSpace(req.RunID)); err == nil && !s.canAccessRun(principal, *run) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "run not found"})
		return
	}
	if err := s.txCoord.CommitStep(saga.TxID, req.StepID, req.RunID); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"committed": req.StepID})
}

func (s *Server) handleTxCompensate(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		FailedStepID    string `json:"failed_step_id"`
		Reason          string `json:"reason"`
		AllowUnverified bool   `json:"allow_unverified"`
	}
	if len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
			return
		}
	}
	// Terminal compensation retries still repair memory after a partial failure.
	saga, ok := s.sagaForCaller(w, r, principal)
	if !ok {
		return
	}
	txID := saga.TxID
	if saga.State == tx.StateCompensated {
		if err := s.memory.RollbackTx(r.Context(), memoryTenantOf(txID), txID); err != nil {
			writeJSON(w, 500, map[string]any{"error": "memory rollback failed"})
			return
		}
		writeJSON(w, 200, map[string]any{"tx_id": txID, "final_state": saga.State})
		return
	}
	pending, err := tx.PendingInverses(saga)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if s.refuseShellInverses(w, pending, "compensate", map[string]any{"tx_id": txID}) {
		return
	}
	rep, compErr := s.txCoord.FailStepAndCompensate(r.Context(), txID, req.FailedStepID, req.Reason, s.inverses(txID, req.AllowUnverified), tx.WithIdempotentCompensate())
	current, getErr := s.txCoord.Get(txID)
	if getErr != nil {
		writeJSON(w, 500, map[string]any{"error": "cannot read compensation state"})
		return
	}
	switch current.State {
	case tx.StateCompensating, tx.StateCompensated, tx.StateCompensationUncertain, tx.StateAborted:
		if err := s.memory.RollbackTx(r.Context(), memoryTenantOf(txID), txID); err != nil {
			writeJSON(w, 500, map[string]any{"error": "memory rollback pending recovery"})
			return
		}
	}
	if compErr != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": compErr.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleQuarantine(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Target string `json:"target"`
		Reason string `json:"reason"`
		Scope  string `json:"scope,omitempty"` // optional: "tx" to explicitly quarantine a tx ID
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	kind, target, err := s.resolveQuarantine(r.Context(), principal, req.Target, strings.EqualFold(strings.TrimSpace(req.Scope), "tx"))
	if errors.Is(err, errWildcardScope) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "global_operator_required", "detail": err.Error()})
		return
	}
	if errors.Is(err, errForeignScope) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "tenant_scope_denied", "detail": "the quarantine target is outside the operator's tenant"})
		return
	}
	if err != nil {
		s.internalError(w, "look up the quarantine target", err, nil)
		return
	}
	rep, err := s.airlock.QuarantineWithin(kind, target, req.Reason, s.quarantineLimits(r.Context(), principal))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.notifyEvent(r.Context(), w, newRunID(), notify.AirlockQuarantined)
	rep.Target = s.unscopeForCaller(principal, rep.Target)
	for i, id := range rep.QuarantinedTxs {
		rep.QuarantinedTxs[i] = s.unscopeForCaller(principal, id)
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleQuarantineStatus(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	agents, runs := s.airlock.Status()
	for id := range agents {
		if !s.canActOnPrincipal(principal, id) {
			delete(agents, id)
		}
	}
	for id := range runs {
		if ok, err := s.canSeeQuarantine(r.Context(), principal, id); err != nil || !ok {
			delete(runs, id)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"quarantined_agents": agents,
		"quarantined_runs":   runs,
	})
}

// copyUpstreamHeaders copies the only upstream response headers Seigo
// forwards (Content-Type, plus the MCP transport headers for MCP targets).
// T11: an upstream can reflect an injected credential into a header, so a
// value that still contains any injected secret representation after
// scrubbing is dropped rather than forwarded.
func copyUpstreamHeaders(dst, src http.Header, mcp bool, inj *broker.Injected) {
	names := []string{"Content-Type"}
	if mcp {
		names = append(names, protocol.MCPTransportHeaders...)
	}
	for _, h := range names {
		vs := src.Values(h)
		if len(vs) == 0 {
			continue
		}
		dst.Del(h)
		for _, v := range vs {
			if scrubbed := inj.ScrubString(v); scrubbed == v {
				dst.Add(h, v)
			}
		}
	}
}

// HeaderBusinessIntent carries a domain-owned business intent identity
// (T12). It is optional; when present it must stay stable across retries.
const HeaderBusinessIntent = "Seigo-Business-Intent"
