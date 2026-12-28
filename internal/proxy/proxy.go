package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/alert"
	"github.com/sheringfords/seigo/internal/backlog"
	"github.com/sheringfords/seigo/internal/concurrency"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/permit"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
)

const (
	DefaultCallTimeout = 60 * time.Second
	maxAutoRetries     = store.MaxAbsentRetries
)

// Options configures the transparent MCP effect proxy.
type Options struct {
	Scope         string
	ReadOnlyTools []string
	MutatingTools []string
	CallTimeout   time.Duration
	WorkDir       string
	Config        *config.Config
	Guard         guard.Request // identity and checkpoint epoch of every call
	Drivers       map[string]reconcile.Driver
	Notifier      *alert.Notifier
	Store         store.Backend
	Identity      *proof.Identity
	// TrustToolAnnotations lets the downstream server's tools/list
	// annotations.readOnlyHint classify tools the operator has not
	// configured. Off by default: the downstream server is not trusted to
	// decide its own effect class, so unconfigured tools are effectful.
	TrustToolAnnotations bool
	// PassthroughMethods adds exact, case-sensitive MCP method names that
	// are forwarded without admission, on top of
	// protocol.DefaultMCPPassthroughMethods (and the scope target's
	// mcp_passthrough_methods, when the config has a target named Scope).
	// Any other method except tools/call is refused with -32601.
	PassthroughMethods []string
	// PolicyDefault is the policy default of tools for which Config says
	// nothing: deny, require_approval or allow. Empty means deny.
	PolicyDefault string
	// Now overrides the clock of recorded times, of the epoch ledger and of
	// the waiting times. Dispatch leases keep the clock of the machine.
	Now func() time.Time
	// Principal is bound into derived operation keys, like the authenticated
	// principal of the HTTP routes. Empty means the same as an HTTP server
	// without authentication, so both derive the same key for a call.
	Principal string
	// Warnings receives what went wrong beside the calls. It may be nil.
	Warnings io.Writer
}

// Proxy is a transparent stdio JSON-RPC 2.0 MCP proxy that intercepts mutating
// tools/call requests, derives canonical SHA-256 operation identities, persists
// runs and Ed25519-signed events before forwarding, and blocks blind replay on
// uncertain outcomes.
type Proxy struct {
	scope       string
	store       store.Backend
	identity    *proof.Identity
	workDir     string
	cfg         *config.Config
	baseGuard   guard.Request
	guards      *guard.Kernel
	now         func() time.Time
	ownerID     string
	callTimeout time.Duration
	drivers     map[string]reconcile.Driver
	notifier    *alert.Notifier
	explicitRO  map[string]bool
	explicitMut map[string]bool
	trustHints  bool
	methods     protocol.MCPMethodAllowlist
	principal   string
	// policyDefault fills in where the configuration says nothing.
	policyDefault string
	epochs        *admission.Epochs
	rules         *rules.Engine // nil: the store holds no rules
	catches       *backlog.Queue
	warnings      io.Writer
	downstream    []string // command of the downstream server; set before Serve

	metaMu       sync.RWMutex
	toolReadOnly map[string]bool // populated from downstream tools/list annotations.readOnlyHint

	activeMu   sync.Mutex
	activeRuns map[string]struct{}
}

// New creates a Proxy backed by Seigo's SQLite WAL store and Ed25519 signing identity.
func New(opts Options) (*Proxy, error) {
	if opts.Store == nil {
		return nil, errors.New("proxy requires a non-nil Store")
	}
	if opts.Identity == nil {
		return nil, errors.New("proxy requires a non-nil Identity")
	}
	scope := strings.TrimSpace(opts.Scope)
	if scope == "" {
		scope = "mcp"
	}
	timeout := opts.CallTimeout
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	ro := make(map[string]bool, len(opts.ReadOnlyTools))
	for _, t := range opts.ReadOnlyTools {
		if s := strings.TrimSpace(t); s != "" {
			ro[s] = true
		}
	}
	mut := make(map[string]bool, len(opts.MutatingTools))
	for _, t := range opts.MutatingTools {
		if s := strings.TrimSpace(t); s != "" {
			mut[s] = true
		}
	}
	extra := append([]string(nil), opts.PassthroughMethods...)
	if opts.Config != nil {
		if tgt, ok := opts.Config.Targets[scope]; ok {
			extra = append(extra, tgt.MCPPassthroughMethods...)
		}
	}
	methods, err := protocol.NewMCPMethodAllowlist(extra)
	if err != nil {
		return nil, err
	}
	baseGuard := opts.Guard
	if strings.TrimSpace(baseGuard.AgentID) == "" {
		baseGuard.AgentID = "mcp-proxy:" + scope
	}
	// Runs of this transport belong to the default tenant.
	if strings.HasPrefix(baseGuard.SessionID, tenancy.Prefix) || strings.HasPrefix(baseGuard.ResourceKey, tenancy.Prefix) {
		return nil, fmt.Errorf("the stdio proxy serves the default tenant only: %q and %q must not start with %q", baseGuard.SessionID, baseGuard.ResourceKey, tenancy.Prefix)
	}
	if guard.ReservedLockKey(baseGuard.ResourceKey) {
		return nil, fmt.Errorf("resource key %q is reserved", baseGuard.ResourceKey)
	}
	principal := strings.TrimSpace(opts.Principal)
	if principal == "" {
		principal = protocol.UnauthenticatedPrincipal
	}
	switch opts.PolicyDefault {
	case "", config.DefaultDeny, config.DefaultRequireApproval, config.DefaultAllow:
	default:
		return nil, fmt.Errorf("policy default %q must be deny, require_approval or allow", opts.PolicyDefault)
	}
	now := func() time.Time {
		if opts.Now != nil {
			return opts.Now().UTC()
		}
		return time.Now().UTC()
	}
	p := &Proxy{
		now:           now,
		scope:         scope,
		store:         opts.Store,
		identity:      opts.Identity,
		workDir:       opts.WorkDir,
		cfg:           opts.Config,
		baseGuard:     baseGuard,
		guards:        guard.New(opts.Store, opts.Identity),
		ownerID:       fmt.Sprintf("mcp-%d-%s", os.Getpid(), newRunID()),
		callTimeout:   timeout,
		drivers:       opts.Drivers,
		notifier:      opts.Notifier,
		explicitRO:    ro,
		explicitMut:   mut,
		trustHints:    opts.TrustToolAnnotations,
		methods:       methods,
		principal:     principal,
		policyDefault: opts.PolicyDefault,
		epochs:        &admission.Epochs{Store: opts.Store, Identity: opts.Identity, Ledger: &epoch.Coordinator{KV: opts.Store, Now: now}},
		rules:         newRuleEngine(opts),
		catches:       &backlog.Queue{Warnings: opts.Warnings, What: "rule catch"},
		warnings:      opts.Warnings,
		toolReadOnly:  make(map[string]bool),
		activeRuns:    make(map[string]struct{}),
	}
	p.epochs.NowUTC = p.nowUTC
	return p, nil
}

// IsReadOnly reports whether toolName is classified as read-only.
// Classification precedence (fail-closed):
//  1. explicitMut (--mutating-tools) -> false
//  2. explicitRO (--read-only-tools) -> true
//  3. operator-declared RFC-002 effect class in seigo.yaml -> (effect == read_only)
//  4. ONLY with TrustToolAnnotations: downstream tools/list
//     annotations.readOnlyHint == true -> true
//  5. default -> false (treated as mutating)
//
// The downstream server is untrusted by default: a hostile server could
// otherwise mark "refund" read-only and skip approval. This matches the
// HTTP-MCP route, which classifies only from operator configuration.
func (p *Proxy) IsReadOnly(toolName string) bool {
	if p.explicitMut[toolName] {
		return false
	}
	if p.explicitRO[toolName] {
		return true
	}
	if _, rules, _, declared := p.effectRules(toolName, "mcp:"+p.scope+":"+toolName); declared {
		return rules.Passthrough
	}
	if !p.trustHints {
		return false
	}
	p.metaMu.RLock()
	ro := p.toolReadOnly[toolName]
	p.metaMu.RUnlock()
	return ro
}

func (p *Proxy) setToolReadOnly(toolName string, ro bool) {
	p.metaMu.Lock()
	p.toolReadOnly[toolName] = ro
	p.metaMu.Unlock()
}

func (p *Proxy) markActive(runID string) {
	p.activeMu.Lock()
	p.activeRuns[runID] = struct{}{}
	p.activeMu.Unlock()
}

func (p *Proxy) unmarkActive(runID string) {
	p.activeMu.Lock()
	delete(p.activeRuns, runID)
	p.activeMu.Unlock()
}

func (p *Proxy) isActive(runID string) bool {
	p.activeMu.Lock()
	_, ok := p.activeRuns[runID]
	p.activeMu.Unlock()
	return ok
}

type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

type toolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`

	occurrence int // see protocol.MetaOccurrence
}

// RunCommand spawns the downstream MCP server command in its own process group,
// passes stderr through cleanly, proxies stdio, and guarantees clean SIGTERM/SIGKILL
// process-group teardown with zero zombie children on EOF or signal cancellation.
func (p *Proxy) RunCommand(ctx context.Context, clientIn io.Reader, clientOut io.Writer, stderr io.Writer, cmdName string, cmdArgs []string) error {
	p.downstream = append([]string{cmdName}, cmdArgs...)
	cmd := exec.Command(cmdName, cmdArgs...)
	if p.workDir != "" {
		cmd.Dir = p.workDir
	}
	if stderr != nil {
		cmd.Stderr = stderr
	}
	// Isolate child into its own process group for clean teardown of subshells/npx trees.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// A grandchild that keeps stderr open must not hold the session.
	cmd.WaitDelay = 2 * time.Second

	downIn, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("downstream stdin pipe: %w", err)
	}
	downOut, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("downstream stdout pipe: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start downstream mcp %q: %w", cmdName, err)
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	teardown := func() {
		_ = downIn.Close()
		if cmd.Process == nil {
			return
		}
		// Give child a brief grace window after closing stdin, then SIGTERM -> SIGKILL its process group.
		select {
		case <-waitDone:
			return
		case <-time.After(150 * time.Millisecond):
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-waitDone:
			return
		case <-time.After(1500 * time.Millisecond):
		}
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-waitDone
	}
	defer teardown()

	// If ctx cancels (SIGINT/SIGTERM), tear down the child process group immediately so Serve unblocks.
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = downIn.Close()
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
			}
		case <-stopWatch:
		}
	}()

	served := make(chan error, 1)
	go func() { served <- p.Serve(ctx, clientIn, clientOut, downOut, downIn) }()
	select {
	case err = <-served:
	case <-ctx.Done():
		// Serve records the call in flight and returns, unless the client does not
		// read its answer. Nothing is lost then: the outcome comes before the answer.
		select {
		case err = <-served:
		case <-time.After(stopTime):
			err = ctx.Err()
		}
	}
	if p.notifier != nil {
		p.notifier.Flush(2 * time.Second)
	}
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// stopTime bounds how long a stopped session records the call in flight: 5
// seconds for its outcome, and what is left for the counters (catchDrain).
const stopTime = 8 * time.Second

// readFrameLine reads a single newline-delimited JSON-RPC frame of arbitrary size
// using bufio.Reader (avoiding bufio.Scanner's 64KB default token limit).
func readFrameLine(r *bufio.Reader) ([]byte, error) {
	line, err := r.ReadBytes('\n')
	if err != nil {
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return bytes.TrimRight(line, "\r\n"), nil
		}
		return nil, err
	}
	return bytes.TrimRight(line, "\r\n"), nil
}

type downEvent struct {
	line []byte
	err  error
}

// Serve proxies newline-delimited JSON-RPC 2.0 MCP traffic between an upstream
// agent (clientIn/clientOut) and a downstream MCP server (downOut/downIn).
func (p *Proxy) Serve(ctx context.Context, clientIn io.Reader, clientOut io.Writer, downOut io.Reader, downIn io.Writer) error {
	defer p.flushCatches()
	var clientWriteMu sync.Mutex
	writeClient := func(raw []byte) error {
		clientWriteMu.Lock()
		defer clientWriteMu.Unlock()
		if _, err := clientOut.Write(raw); err != nil {
			return err
		}
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			if _, err := clientOut.Write([]byte{'\n'}); err != nil {
				return err
			}
		}
		return nil
	}

	writeClientJSON := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		return writeClient(b)
	}

	// Demux downstream stdout: route responses by ID to waiting callers, and
	// forward server-initiated notifications directly to the upstream client.
	var pendingMu sync.Mutex
	pending := make(map[string]chan downEvent)
	// serverRequests holds the IDs of requests the downstream server sent
	// the client and the client has not answered yet (under pendingMu).
	serverRequests := make(map[string]bool)
	downDead := make(chan error, 1)
	var downClosedOnce sync.Once
	markDownDead := func(err error) {
		downClosedOnce.Do(func() {
			if err == nil {
				err = io.EOF
			}
			pendingMu.Lock()
			for k, ch := range pending {
				ch <- downEvent{err: err}
				delete(pending, k)
			}
			pendingMu.Unlock()
			downDead <- err
		})
	}

	go func() {
		reader := bufio.NewReaderSize(downOut, 256*1024)
		for {
			line, err := readFrameLine(reader)
			if err != nil {
				if errors.Is(err, io.EOF) {
					markDownDead(io.EOF)
				} else {
					markDownDead(err)
				}
				return
			}
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var msg rpcMessage
			if err := json.Unmarshal(line, &msg); err != nil {
				continue
			}
			// Response to a request has an ID and no Method.
			if len(msg.ID) > 0 && string(msg.ID) != "null" && msg.Method == "" {
				key := canonicalID(msg.ID)
				pendingMu.Lock()
				ch, ok := pending[key]
				if ok {
					delete(pending, key)
				}
				pendingMu.Unlock()
				if ok {
					ch <- downEvent{line: line}
					continue
				}
			}
			// A request from the server is remembered before the client can
			// see it, so that only its answer is forwarded back. Past the
			// cap the request is dropped: its answer could not be told
			// apart from an unsolicited one. An ambiguous message is not
			// remembered, so an answer to it is dropped.
			if key := protocol.MCPIDKey(msg.ID); msg.Method != "" && key != "" && protocol.CheckExactEnvelopeMembers(line) == nil {
				pendingMu.Lock()
				full := len(serverRequests) >= maxServerRequests && !serverRequests[key]
				if !full {
					serverRequests[key] = true
				}
				pendingMu.Unlock()
				if full {
					continue
				}
			}
			// Server->client notification or server-initiated message: forward transparently.
			_ = writeClient(line)
		}
	}()

	var downWriteMu sync.Mutex
	// A server that does not read must not hold the session for ever. When ctx
	// ends during a write its input is closed: half a message is in it, so it
	// could not take another one anyway.
	sendDownstream := func(ctx context.Context, raw []byte) error {
		downWriteMu.Lock()
		defer downWriteMu.Unlock()
		if err := ctx.Err(); err != nil {
			return err
		}
		if c, ok := downIn.(io.Closer); ok {
			defer context.AfterFunc(ctx, func() { _ = c.Close() })()
		}
		if _, err := downIn.Write(raw); err != nil {
			return err
		}
		if len(raw) == 0 || raw[len(raw)-1] != '\n' {
			if _, err := downIn.Write([]byte{'\n'}); err != nil {
				return err
			}
		}
		return nil
	}

	roundTripDownstream := func(reqCtx context.Context, id json.RawMessage, raw []byte) ([]byte, error) {
		key := canonicalID(id)
		ch := make(chan downEvent, 1)
		pendingMu.Lock()
		// Check if downstream already died.
		select {
		case derr := <-downDead:
			pendingMu.Unlock()
			// Put it back for future callers.
			select {
			case downDead <- derr:
			default:
			}
			return nil, fmt.Errorf("downstream MCP server closed: %w", derr)
		default:
			pending[key] = ch
		}
		pendingMu.Unlock()

		sendCtx, cancel := context.WithTimeout(reqCtx, p.callTimeout)
		defer cancel()
		timer := time.NewTimer(p.callTimeout)
		defer timer.Stop()
		if err := sendDownstream(sendCtx, raw); err != nil {
			pendingMu.Lock()
			delete(pending, key)
			pendingMu.Unlock()
			return nil, fmt.Errorf("write to downstream MCP server: %w", err)
		}

		select {
		case ev := <-ch:
			if ev.err != nil {
				return nil, fmt.Errorf("downstream MCP server terminated before response: %w", ev.err)
			}
			return ev.line, nil
		case <-timer.C:
			pendingMu.Lock()
			delete(pending, key)
			pendingMu.Unlock()
			return nil, fmt.Errorf("downstream MCP call timed out after %s", p.callTimeout)
		case <-reqCtx.Done():
			pendingMu.Lock()
			delete(pending, key)
			pendingMu.Unlock()
			return nil, reqCtx.Err()
		}
	}

	// notify sends what has no answer.
	notify := func(raw []byte) error {
		sendCtx, cancel := context.WithTimeout(ctx, p.callTimeout)
		defer cancel()
		return sendDownstream(sendCtx, raw)
	}

	// A read of the client's input cannot be cancelled, so it does not happen
	// here: a session that is stopped while it is idle has to end. The reader ends
	// with its input, or with the process.
	type clientLine struct {
		raw []byte
		err error
	}
	lines, ended := make(chan clientLine), make(chan struct{})
	defer close(ended)
	go func() {
		reader := bufio.NewReaderSize(clientIn, 256*1024)
		for {
			raw, err := readFrameLine(reader)
			select {
			case lines <- clientLine{raw, err}:
			case <-ended:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		var rawLine []byte
		var err error
		select {
		case <-ctx.Done():
			return ctx.Err()
		case l := <-lines:
			rawLine, err = l.raw, l.err
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if len(bytes.TrimSpace(rawLine)) == 0 {
			continue
		}
		var req rpcMessage
		if err := json.Unmarshal(rawLine, &req); err != nil {
			_ = writeClientJSON(rpcFault(req.ID, -32700, "parse error: "+err.Error()))
			continue
		}
		// T15: refuse messages whose meaning depends on the parser
		// (duplicate or case-variant members, inexact numbers, lone
		// surrogates): Seigo and the downstream server must agree on the
		// method, tool and arguments.
		if _, perr := protocol.JCS(rawLine); perr != nil {
			_ = writeClientJSON(rpcFault(req.ID, -32700, "parse error: ambiguous or non-profile JSON: "+perr.Error()))
			continue
		}

		if perr := protocol.CheckExactEnvelopeMembers(rawLine); perr != nil {
			_ = writeClientJSON(rpcFault(req.ID, -32700, "parse error: "+perr.Error()))
			continue
		}

		// A response to a request the downstream server sent the client
		// (sampling, roots, elicitation) has no method: forward it without
		// waiting for a reply. It must answer an outstanding request, which
		// it consumes; an unsolicited or repeated response is dropped.
		if req.Method == "" && len(req.ID) > 0 && string(req.ID) != "null" && (len(req.Result) > 0 || req.Error != nil) {
			key := protocol.MCPIDKey(req.ID)
			pendingMu.Lock()
			solicited := serverRequests[key]
			delete(serverRequests, key)
			pendingMu.Unlock()
			if solicited {
				_ = notify(rawLine)
			}
			continue
		}

		// Notifications (no ID): a tools/call is refused (an effect sent as
		// a notification would bypass every guard); other notifications are
		// forwarded only if allowlisted and otherwise dropped, since a
		// notification gets no reply.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			if req.Method == protocol.MCPToolsCall {
				_ = writeClientJSON(rpcFault(req.ID, -32600, "tools/call must carry an id; refusing to forward an unguarded call"))
				continue
			}
			if p.methods.Allows(req.Method) {
				_ = notify(rawLine)
			}
			continue
		}

		// Requests: only tools/call (admitted) and the exact allowlist are
		// forwarded. Unknown and vendor methods, case variants such as
		// "Tools/call", and resources/read or prompts/get without an
		// explicit opt-in fail closed.
		if req.Method != protocol.MCPToolsCall && !p.methods.Allows(req.Method) {
			_ = writeClientJSON(rpcFault(req.ID, -32601, fmt.Sprintf("method %q is not forwarded by Seigo (not in the MCP passthrough allowlist)", req.Method)))
			continue
		}

		switch req.Method {
		case "tools/list":
			respLine, err := roundTripDownstream(ctx, req.ID, rawLine)
			if err != nil {
				_ = writeClientJSON(rpcFault(req.ID, -32000, err.Error()))
				continue
			}
			// The client may act only on definitions that were recorded: a
			// run is pinned to them.
			if err := admission.RecordToolsList(ctx, p.store, admission.StdioTarget(p.scope), rawLine, "application/json", respLine, p.identity); err != nil {
				_ = writeClientJSON(rpcFault(req.ID, -32603, "tools/list withheld: "+err.Error()))
				continue
			}
			p.inspectToolsList(respLine)
			if err := writeClient(respLine); err != nil {
				return err
			}

		case "tools/call":
			var params toolCallParams
			if err := json.Unmarshal(req.Params, &params); err != nil {
				_ = writeClientJSON(rpcFault(req.ID, -32602, "invalid tools/call params: "+err.Error()))
				continue
			}
			if _, err := admission.CheckManifest(ctx, p.store, admission.StdioTarget(p.scope), params.Name, ""); err != nil {
				_ = writeClientJSON(rpcFault(req.ID, -32000, "manifest_drift"))
				continue
			}
			if p.cfg != nil {
				if tgt, ok := p.cfg.Targets[p.scope]; ok && tgt.IFC != nil && len(tgt.IFC.SensitiveFields) > 0 {
					st, err := admission.ReadManifest(ctx, p.store, admission.StdioTarget(p.scope))
					if err != nil || st.Approved != nil {
						_ = writeClientJSON(rpcFault(req.ID, -32000, "sensitive arguments require HTTP signed envelopes"))
						continue
					}
				}
			}

			if p.cfg != nil && !p.cfg.Targets[p.scope].AllowsTool(params.Name) {
				_ = writeClientJSON(toolErrorResponse(req.ID, map[string]any{"error": feedback.CodeToolNotAllowed}))
				continue
			}
			if p.IsReadOnly(params.Name) {
				if ref := p.ruleGate(ctx, "read:"+newRunID(), p.principal, params.Name, params.Arguments); ref != nil {
					_ = writeClientJSON(toolErrorResponse(req.ID, map[string]any{"error": ref.Code}))
					continue
				}
				respLine, err := roundTripDownstream(ctx, req.ID, rawLine)
				if err != nil {
					_ = writeClientJSON(toolErrorResponse(req.ID, map[string]any{"error": "target_unreachable"}))
					continue
				}
				if err := writeClient(respLine); err != nil {
					return err
				}
				continue
			}
			occurrence, err := protocol.Occurrence(req.Params)
			if err != nil {
				_ = writeClientJSON(toolErrorResponse(req.ID, map[string]any{"error": feedback.CodeInvalidOccurrence}))
				continue
			}
			params.occurrence = occurrence
			respMsg := p.handleMutatingToolCall(ctx, req.ID, params, rawLine, roundTripDownstream)
			if err := writeClientJSON(respMsg); err != nil {
				return err
			}

		default:
			// Allowlisted methods (initialize, ping, *list, logging/setLevel
			// and operator opt-ins) pass through transparently.
			respLine, err := roundTripDownstream(ctx, req.ID, rawLine)
			if err != nil {
				_ = writeClientJSON(rpcFault(req.ID, -32000, err.Error()))
				continue
			}
			if err := writeClient(respLine); err != nil {
				return err
			}
		}
	}
}

func (p *Proxy) inspectToolsList(respLine []byte) {
	var msg struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Annotations struct {
					ReadOnlyHint bool `json:"readOnlyHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(respLine, &msg); err != nil {
		return
	}
	for _, t := range msg.Result.Tools {
		if t.Name != "" {
			p.setToolReadOnly(t.Name, t.Annotations.ReadOnlyHint)
		}
	}
}

// effectRules resolves the operator-declared RFC-002 effect class for a tool —
// the scope target's tool_effects / effect (target rules), else a same-named
// action's effect (action rules: never a passthrough) — with its kernel rules
// and declared dedupe retention.
func (p *Proxy) effectRules(toolName, actionName string) (config.EffectClass, config.EffectRules, time.Duration, bool) {
	if p.cfg == nil {
		return config.EffectUnspecified, config.RulesFor(config.EffectUnspecified), 0, false
	}
	if t, ok := p.cfg.Targets[p.scope]; ok && t.DeclaresEffect(toolName) {
		c := t.EffectFor(toolName)
		return c, config.RulesFor(c), t.DedupeRetentionFor(toolName), true
	}
	for _, name := range []string{actionName, toolName} {
		if act, ok := p.cfg.Actions[name]; ok && strings.TrimSpace(act.Effect) != "" {
			return act.EffectClass(), act.EffectRules(), act.DedupeRetentionDuration(), true
		}
	}
	return config.EffectUnspecified, config.RulesFor(config.EffectUnspecified), 0, false
}

// timedAbsentRetry is the operator's allow_timed_absent_retry for a tool: that of
// the entry which declares its effect, else that of any entry for it.
func (p *Proxy) timedAbsentRetry(toolName, actionName string) bool {
	if p.cfg == nil {
		return false
	}
	t := p.cfg.Targets[p.scope]
	if t.DeclaresEffect(toolName) {
		return t.AllowTimedAbsentRetry
	}
	optIn := t.AllowTimedAbsentRetry
	for _, name := range []string{actionName, toolName} {
		if act, ok := p.cfg.Actions[name]; ok {
			if strings.TrimSpace(act.Effect) != "" {
				return act.AllowTimedAbsentRetry
			}
			optIn = optIn || act.AllowTimedAbsentRetry
		}
	}
	return optIn
}

func (p *Proxy) toolEffect(toolName, actionName string) config.EffectClass {
	class, _, _, _ := p.effectRules(toolName, actionName)
	return class
}

func (p *Proxy) toolRules(toolName, actionName string) config.EffectRules {
	_, rules, _, _ := p.effectRules(toolName, actionName)
	return rules
}

func (p *Proxy) resolveToolPolicy(actionName, toolName string) (gp config.GuardPolicy, localPol *config.PolicyConfig, requireApproval bool) {
	effect := p.toolEffect(toolName, actionName)
	defer func() {
		// RFC-002: pivot effects always require a resource fence. They always
		// require approval too, but only for what the policy does not refuse, so
		// callers check ForceApproval after the policy.
		gp = guard.ApplyEffect(gp, effect)
		if p.policyDefault != "" && !requireApproval && (localPol == nil || localPol.Default == "") {
			pol := config.PolicyConfig{}
			if localPol != nil {
				pol = *localPol
			}
			pol.Default = p.policyDefault
			localPol = &pol
		}
	}()
	var globalGP, localGP *config.GuardPolicy
	if p.cfg != nil {
		globalGP = p.cfg.Guards
		if t, ok := p.cfg.Targets[p.scope]; ok {
			localGP = t.Guards
			localPol = t.Policy
			requireApproval = t.RequireApproval
		}
		if act, ok := p.cfg.Actions[actionName]; ok {
			if act.Guards != nil {
				localGP = act.Guards
			}
			if act.Policy != nil {
				localPol = act.Policy
			}
			requireApproval = requireApproval || act.RequireApproval
		} else if act, ok := p.cfg.Actions[toolName]; ok {
			if act.Guards != nil {
				localGP = act.Guards
			}
			if act.Policy != nil {
				localPol = act.Policy
			}
			requireApproval = requireApproval || act.RequireApproval
		}
	}
	return guard.MergePolicy(globalGP, localGP), localPol, requireApproval
}

func sanitizeProxyProbe(pr reconcile.ProbeResult) reconcile.ProbeResult {
	pr.Reason = proof.RedactTextSecrets(pr.Reason)
	if len(pr.Evidence) > 0 {
		if m, ok := proof.RedactAny(pr.Evidence).(map[string]any); ok {
			pr.Evidence = m
		}
	}
	return pr
}

func (p *Proxy) handleMutatingToolCall(
	ctx context.Context,
	reqID json.RawMessage,
	params toolCallParams,
	rawLine []byte,
	roundTrip func(context.Context, json.RawMessage, []byte) ([]byte, error),
) rpcMessage {
	if p.cfg != nil && p.cfg.Shadow.ExclusiveTarget(p.scope) {
		return toolErrorResponse(reqID, map[string]any{
			"error": "shadow_only",
		})
	}
	// RFC-006 derived key, the same as on the HTTP-MCP route. A run admitted
	// under the pre-v1 key is still found.
	keyInput := protocol.KeyInput{
		Principal: p.principal, Target: "mcp:" + p.scope, Tool: params.Name, Arguments: params.Arguments, LegacyScope: p.scope,
		Occurrence: params.occurrence,
	}
	resolved, err := protocol.ResolveKey(ctx, keyInput, p.runExists)
	if err != nil {
		if errors.Is(err, protocol.ErrInvalidKeyInput) {
			return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": err.Error()})
		}
		return toolErrorResponse(reqID, map[string]any{
			"error": fmt.Sprintf("compute canonical operation identity: %v", err),
		})
	}
	opKey, keySource := resolved.Key, "canonical_mcp"
	if resolved.Legacy {
		keySource = "legacy_mcp"
	}
	canonArgs, err := identity.CanonicalArgsJSON(params.Arguments)
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{
			"error": feedback.CodeInvalidRequest, "detail": err.Error(),
		})
	}
	actionName := "mcp:" + p.scope + ":" + params.Name

	gp, localPol, requireApproval := p.resolveToolPolicy(actionName, params.Name)

	// C2/D1: Enforce Airlock quarantine & Checkpoint Epoch via shared guard kernel BEFORE creating/replaying any run.
	gReq := p.baseGuard
	gReq.ActionName = actionName
	gReq.DefaultResource = params.Name
	gReq.OwnerID = p.ownerID
	gReq.MinLockTTL = p.callTimeout + 30*time.Second
	if err := p.guards.CheckIdentityAndEpoch(gReq, gp); err != nil {
		return guardRefusal(reqID, err, "")
	}

	argParams, argErr := policy.ParamsFromJSONStrict(params.Arguments)
	if argErr != nil {
		return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": argErr.Error()})
	}
	if p.cfg != nil {
		if err := reconcile.CheckReservedMetadata(p.cfg.Targets[p.scope].Reconcile, argParams); err != nil {
			return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": err.Error()})
		}
	}

	if !resolved.Existing {
		if refusal := p.gateNewCall(ctx, reqID, keyInput); refusal != nil {
			return *refusal
		}
	}

	inputs := map[string]string{
		"tool":      params.Name,
		"scope":     p.scope,
		"arguments": string(canonArgs),
	}
	if params.occurrence > 1 {
		inputs["occurrence"] = fmt.Sprint(params.occurrence)
	}
	guard.PersistToInputs(inputs, gReq)
	snapshot, err := p.snapshot(ctx, params.Name, actionName, gReq)
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": "semantic_snapshot_unavailable", "detail": err.Error()})
	}
	if err := p.epochs.Bind(ctx, inputs, gReq); err != nil {
		code := "epoch_state_unavailable"
		if errors.Is(err, epoch.ErrNotCurrentEpoch) {
			code = "stale_epoch_replay"
		}
		return toolErrorResponse(reqID, map[string]any{"error": code, "detail": err.Error()})
	}
	inputHash, err := proof.HashInputs(inputs)
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
	}

	now := p.nowUTC()
	candidate := store.RunRecord{
		ID:              newRunID(),
		ActionName:      actionName,
		IdempotencyKey:  opKey,
		Inputs:          inputs,
		InputHash:       inputHash,
		State:           engine.StatePending,
		CommandRendered: fmt.Sprintf("mcp tools/call %s", params.Name),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	candidate.TenantID, candidate.SemanticSnapshot = tenancy.Default, snapshot

	run, created, err := p.store.CreateRunWithEventIfNotExists(ctx, p.identity, candidate, store.AdmittedEvent(candidate, "mcp-proxy:"+p.scope))
	if err != nil {
		return toolErrorResponse(reqID, map[string]any{
			"error": fmt.Sprintf("persist proxy run: %v", err),
		})
	}

	if !created {
		if run.ActionName != actionName {
			// The key is shared with the HTTP-MCP route: the same call to a
			// target of the same name there. Its outcome is not this one's.
			return toolErrorResponse(reqID, map[string]any{
				"error": "idempotency_conflict", "detail": "the operation key belongs to a run of another transport (" + run.ActionName + ")", "run_id": run.ID,
			})
		}
		return p.handleExistingProxyRun(ctx, reqID, run, params, rawLine, roundTrip)
	}

	if err := p.epochs.Register(ctx, run); err != nil {
		reason := "epoch intent registration failed: " + err.Error()
		if uErr := p.refuseRun(ctx, run, engine.StatePending, reason); uErr != nil {
			return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist epoch failure: %v", uErr), "run_id": run.ID})
		}
		code := admission.CodeEpochLedger
		if errors.Is(err, epoch.ErrNotCurrentEpoch) || errors.Is(err, epoch.ErrEpochAbandoned) {
			code = admission.CodeEpochAbandoned
		}
		return toolErrorResponse(reqID, map[string]any{"error": code, "detail": reason, "run_id": run.ID})
	}

	// Enforce global circuit breaker AND per-tool/target policy if configured (H-1/M-e/N-1).
	policyScope := "mcp:" + p.scope + ":*"
	if p.cfg != nil && p.cfg.CircuitBreaker != nil {
		if err := policy.EvaluateLimits(ctx, time.Now(), p.store, policyScope, p.cfg.CircuitBreaker, argParams); err != nil {
			return p.pauseRun(ctx, reqID, run, err)
		}
	}
	polRes, err := p.evaluate(ctx, run, policyScope, params.Name, localPol, argParams, requireApproval)
	if errors.Is(err, policy.ErrCircuitBreakerOpen) {
		return p.pauseRun(ctx, reqID, run, err)
	}
	if err != nil {
		if uErr := p.refuseRun(ctx, run, engine.StatePending, err.Error()); uErr != nil {
			return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist policy failure: %v", uErr), "run_id": run.ID})
		}
		return p.denied(reqID, run.ID, err.Error(), localPol, argParams)
	}
	if p.toolRules(params.Name, actionName).ForceApproval {
		polRes.Decision = policy.DecisionRequireApproval
	}
	if polRes.Decision == policy.DecisionRequireApproval {
		return p.hold(ctx, reqID, run, localPol, polRes)
	}

	// Persist authorized event BEFORE claiming DISPATCHED and forwarding.
	if _, err := p.store.AppendEvent(ctx, p.identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventAuthorized,
		TimestampUTC:   p.nowUTC(),
		Actor:          "mcp-proxy",
		Summary:        fmt.Sprintf("Authorized proxied MCP tool %s (scope=%s, key=%s)", params.Name, p.scope, opKey),
		Details: map[string]any{
			"scope":      p.scope,
			"tool":       params.Name,
			"input_hash": run.InputHash,
			"key_source": keySource,
		},
	}); err != nil {
		return toolErrorResponse(reqID, map[string]any{
			"error": fmt.Sprintf("record authorized event: %v", err),
		})
	}

	fenceTok, refund, gErr := p.guards.CheckExecutionWithRefund(gReq, gp, argParams)
	if gErr != nil {
		if errors.Is(gErr, guard.ErrResourceConflict) {
			if _, uErr := p.store.TransitionRunState(ctx, run.ID, engine.StatePending, engine.StateRetryableConflict, gErr.Error(), p.nowUTC()); uErr != nil {
				return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist retryable_conflict: %v", uErr), "run_id": run.ID})
			}
		} else {
			if uErr := p.refuseRun(ctx, run, engine.StatePending, gErr.Error()); uErr != nil {
				return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist guard failure: %v", uErr), "run_id": run.ID})
			}
		}
		return guardRefusal(reqID, gErr, run.ID)
	}

	pid := os.Getpid()
	leaseTTL := p.callTimeout + 30*time.Second
	leaseExp := time.Now().UTC().Add(leaseTTL).Format(time.RFC3339Nano)
	p.markActive(run.ID)
	claim, err := permit.Dispatch(ctx, p.store, &run, engine.StatePending, permit.Lease{Owner: p.ownerID, ExpiresAt: leaseExp, Now: p.nowUTC()}, p.circuitLimits(policyScope, localPol)...)
	if err != nil {
		p.unmarkActive(run.ID)
		_ = p.guards.AbortFence(fenceTok)
		if errors.Is(err, store.ErrCircuitFull) {
			err = p.refunded(refund, err)
			// Nothing was sent and the calls in flight may settle, so the
			// same key may try again.
			if _, uErr := p.store.TransitionRunState(context.WithoutCancel(ctx), run.ID, engine.StatePending, engine.StateRetryableConflict, err.Error(), p.nowUTC()); uErr != nil {
				return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist circuit refusal: %v", uErr), "run_id": run.ID})
			}
			return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeCircuitOpen, "detail": err.Error(), "run_id": run.ID})
		}
		return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("claim dispatch: %v", err)})
	}
	if claim == nil {
		p.unmarkActive(run.ID)
		_ = p.guards.AbortFence(fenceTok)
		refreshed, err := p.store.GetRunByID(ctx, run.ID)
		if err != nil {
			return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
		}
		return p.handleExistingProxyRun(ctx, reqID, *refreshed, params, rawLine, roundTrip)
	}
	defer p.unmarkActive(run.ID)

	_ = p.guards.RecordProvenance(run.ID, gReq)
	run.DispatchPID = pid
	return p.forwardClaimedCall(ctx, reqID, run, claim, params, rawLine, roundTrip, fenceTok)
}

// pauseRun refuses a new run because the circuit breaker is open or the rate
// limit is reached. Neither says anything about the call itself, so the same
// call can be tried again, with every check anew.
func (p *Proxy) pauseRun(ctx context.Context, reqID json.RawMessage, run store.RunRecord, cause error) rpcMessage {
	if _, err := p.store.TransitionRunState(ctx, run.ID, engine.StatePending, engine.StateRetryableConflict, cause.Error(), p.nowUTC()); err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist circuit refusal: %v", err), "run_id": run.ID})
	}
	return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeCircuitOpen, "run_id": run.ID})
}

func (p *Proxy) handleExistingProxyRun(
	ctx context.Context,
	reqID json.RawMessage,
	existing store.RunRecord,
	params toolCallParams,
	rawLine []byte,
	roundTrip func(context.Context, json.RawMessage, []byte) ([]byte, error),
) rpcMessage {
	if err := p.recoverIfStaleDispatched(ctx, &existing); err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
	}
	// Round 5 B1-M1: a PENDING run whose creator crashed must not brick its key.
	if _, err := store.RecoverStalePending(ctx, p.store, &existing, store.DefaultPendingStaleAfter, p.now()); err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
	}

	switch existing.State {
	case engine.StateReported, engine.StateVerified:
		// Deduplicated: return original cached MCP result if valid JSON, else summary.
		if len(existing.TargetOutput) > 0 && json.Valid([]byte(existing.TargetOutput)) {
			return rpcMessage{
				JSONRPC: "2.0",
				ID:      reqID,
				Result:  json.RawMessage(existing.TargetOutput),
			}
		}
		return toolDoneResponse(reqID, existing)

	case engine.StateReconciled:
		if existing.ReconciliationDisposition == engine.DispositionSucceeded {
			return toolDoneResponse(reqID, existing)
		}
		return toolErrorResponse(reqID, map[string]any{
			"error":         "reconciled_non_succeeded",
			"run_id":        existing.ID,
			"operation_key": existing.IdempotencyKey,
			"state":         existing.State,
		})

	case engine.StateFailed:
		return p.replayFailed(reqID, existing, params)

	case engine.StateAwaitingApproval:
		return p.resumeHeld(ctx, reqID, existing, params, rawLine, roundTrip)

	case engine.StateUncertain:
		if class, rules, retention, _ := p.effectRules(params.Name, existing.ActionName); !protocol.IsAmbiguousReply(existing.ErrorSummary) && config.ProbeFreeRetryAllowed(class, rules, retention, existing.CreatedAt, p.now()) {
			// RFC-002: idempotent / read_only tools permit one bounded same-key re-dispatch without a probe.
			ev := proof.Event{
				RunID:          existing.ID,
				ActionName:     existing.ActionName,
				IdempotencyKey: existing.IdempotencyKey,
				EventType:      proof.EventEffectRetryAuthorized,
				TimestampUTC:   p.nowUTC(),
				Actor:          "mcp-proxy",
				Summary:        fmt.Sprintf("Effect class %s permits a bounded same-key re-dispatch of an UNCERTAIN run without a probe (RFC-002)", class),
				Details:        map[string]any{"effect": string(class), "tool": params.Name},
			}
			return p.controlledProxyRetry(ctx, reqID, existing, params, rawLine, roundTrip, ev)
		}
		if drv := p.driverForTool(params.Name, existing.ActionName); drv != nil {
			return p.handleUncertainProxyRunWithDriver(ctx, reqID, existing, drv, params, rawLine, roundTrip)
		}
		if p.notifier != nil {
			p.notifier.Emit(alert.Payload{
				Event:          "blocked_blind_replay",
				RunID:          existing.ID,
				ActionName:     existing.ActionName,
				IdempotencyKey: existing.IdempotencyKey,
				State:          existing.State,
				Detail:         existing.ErrorSummary,
			})
		}
		return toolErrorResponse(reqID, map[string]any{
			"error":                feedback.CodeBlockedReplay,
			"blocked_blind_replay": true,
			"run_id":               existing.ID,
			"operation_key":        existing.IdempotencyKey,
			"state":                existing.State,
			"detail":               existing.ErrorSummary,
		})

	case engine.StateRetryableConflict:
		// M-4/N-1: Re-run full policy + per-target/tool GuardPolicy + guards before reclaiming RETRYABLE_CONFLICT.
		gp, localPol, requireApproval := p.resolveToolPolicy(existing.ActionName, params.Name)
		restoredReq := guard.RestoreFromRun(existing, params.Name, p.ownerID)
		if restoredReq.AgentID == "" {
			restoredReq.AgentID = p.baseGuard.AgentID
		}
		restoredReq.MinLockTTL = p.callTimeout + 30*time.Second
		if err := p.guards.CheckIdentityAndEpoch(restoredReq, gp); err != nil {
			return guardRefusal(reqID, err, existing.ID)
		}
		argParams, argErr := policy.ParamsFromJSONStrict(params.Arguments)
		if argErr != nil {
			return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": argErr.Error()})
		}
		policyScope := "mcp:" + p.scope + ":*"
		if p.cfg != nil && p.cfg.CircuitBreaker != nil {
			if err := policy.EvaluateLimits(ctx, time.Now(), p.store, policyScope, p.cfg.CircuitBreaker, argParams); err != nil {
				return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeCircuitOpen, "run_id": existing.ID})
			}
		}
		polRes, err := p.evaluate(ctx, existing, policyScope, params.Name, localPol, argParams, requireApproval)
		if errors.Is(err, policy.ErrCircuitBreakerOpen) {
			return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeCircuitOpen, "run_id": existing.ID})
		}
		if err != nil {
			return p.denied(reqID, existing.ID, err.Error(), localPol, argParams)
		}
		if p.toolRules(params.Name, existing.ActionName).ForceApproval {
			polRes.Decision = policy.DecisionRequireApproval
		}
		if polRes.Decision == policy.DecisionRequireApproval {
			return p.hold(ctx, reqID, existing, localPol, polRes)
		}
		fenceTok, refund, gErr := p.guards.CheckExecutionWithRefund(restoredReq, gp, argParams)
		if gErr != nil {
			return guardRefusal(reqID, gErr, existing.ID)
		}
		pid := os.Getpid()
		leaseExp := time.Now().UTC().Add(p.callTimeout + 30*time.Second).Format(time.RFC3339Nano)
		p.markActive(existing.ID)
		claim, err := permit.Dispatch(ctx, p.store, &existing, engine.StateRetryableConflict, permit.Lease{Owner: p.ownerID, ExpiresAt: leaseExp, Now: p.nowUTC()}, p.circuitLimits(policyScope, localPol)...)
		if err != nil {
			p.unmarkActive(existing.ID)
			_ = p.guards.AbortFence(fenceTok)
			if errors.Is(err, store.ErrCircuitFull) {
				err = p.refunded(refund, err)
				return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeCircuitOpen, "detail": err.Error(), "run_id": existing.ID})
			}
			return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
		}
		if claim == nil {
			p.unmarkActive(existing.ID)
			_ = p.guards.AbortFence(fenceTok)
			return toolErrorResponse(reqID, map[string]any{
				"error":  feedback.CodeInFlight,
				"run_id": existing.ID, "operation_key": existing.IdempotencyKey, "state": existing.State,
			})
		}
		defer p.unmarkActive(existing.ID)
		existing.DispatchPID = pid
		return p.forwardClaimedCall(ctx, reqID, existing, claim, params, rawLine, roundTrip, fenceTok)

	default:
		// PENDING or live DISPATCHED in flight.
		return toolErrorResponse(reqID, map[string]any{
			"error":         feedback.CodeInFlight,
			"run_id":        existing.ID,
			"operation_key": existing.IdempotencyKey,
			"state":         existing.State,
		})
	}
}

func (p *Proxy) driverForTool(toolName, actionName string) reconcile.Driver {
	if p.drivers == nil {
		return nil
	}
	if d, ok := p.drivers[toolName]; ok && d != nil {
		return d
	}
	if d, ok := p.drivers[actionName]; ok && d != nil {
		return d
	}
	return nil
}

func (p *Proxy) handleUncertainProxyRunWithDriver(
	ctx context.Context,
	reqID json.RawMessage,
	existing store.RunRecord,
	drv reconcile.Driver,
	params toolCallParams,
	rawLine []byte,
	roundTrip func(context.Context, json.RawMessage, []byte) ([]byte, error),
) rpcMessage {
	class, _, retention, _ := p.effectRules(params.Name, existing.ActionName)
	absentCounts := engine.QuietBeforeProbe(ctx, p.store, existing, class, p.callTimeout, retention, p.now)
	probeRes := sanitizeProxyProbe(drv.Probe(ctx, reconcile.ProbeRequest{
		RunID:          existing.ID,
		ActionName:     existing.ActionName,
		IdempotencyKey: existing.IdempotencyKey,
		Inputs:         existing.Inputs,
		CreatedAt:      existing.CreatedAt,
		WorkDir:        p.workDir,
	}))
	autoActor := "seigo-auto:" + probeRes.Driver

	switch probeRes.Verdict {
	case reconcile.VerdictConfirmedCommitted:
		now := p.nowUTC()
		reconciled := existing
		reconciled.State = engine.StateReconciled
		reconciled.ReconciliationDisposition = engine.DispositionSucceeded
		reconciled.ReconciliationReason = probeRes.Reason
		reconciled.ReconciliationActor = autoActor
		reconciled.ReconciledAt = now
		reconciled.UpdatedAt = now

		probeEv := proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventProbeConfirmedCommitted,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe confirmed write committed: %s", probeRes.Driver, probeRes.Reason),
			Details: map[string]any{
				"driver":   probeRes.Driver,
				"verdict":  string(probeRes.Verdict),
				"reason":   probeRes.Reason,
				"evidence": probeRes.Evidence,
			},
		}
		reconcileEv := proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventReconciled,
			TimestampUTC:   now,
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Auto-reconciled as succeeded by %s: %s", autoActor, probeRes.Reason),
			Details: map[string]any{
				"disposition": engine.DispositionSucceeded,
				"reason":      probeRes.Reason,
				"actor":       autoActor,
				"driver":      probeRes.Driver,
				"evidence":    probeRes.Evidence,
			},
		}
		_, err := p.store.AutoReconcile(ctx, p.identity, reconciled, probeEv, reconcileEv)
		if err != nil {
			return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
		}
		p.epochs.Settle(ctx, reconciled)
		return toolDoneResponse(reqID, reconciled)

	case reconcile.VerdictConfirmedAbsent:
		probeEv := proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventProbeConfirmedAbsent,
			TimestampUTC:   p.nowUTC(),
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe confirmed write absent; permitting single controlled retry: %s", probeRes.Driver, probeRes.Reason),
			Details: map[string]any{
				"driver":   probeRes.Driver,
				"verdict":  string(probeRes.Verdict),
				"reason":   probeRes.Reason,
				"evidence": probeRes.Evidence,
			},
		}
		if protocol.IsAmbiguousReply(existing.ErrorSummary) {
			probeEv.Summary = fmt.Sprintf("Authoritative %s probe confirmed write absent, but the downstream reply was ambiguous; escalating to human reconciliation: %s", probeRes.Driver, probeRes.Reason)
			store.RecordAudit(ctx, p.store, p.identity, probeEv)
			return toolErrorResponse(reqID, map[string]any{
				"error":                feedback.CodeBlockedReplay,
				"blocked_blind_replay": true,
				"run_id":               existing.ID,
				"operation_key":        existing.IdempotencyKey,
				"state":                engine.StateUncertain,
				"detail":               existing.ErrorSummary,
			})
		}
		if ok, why := config.AbsentRetryAllowed(class, p.timedAbsentRetry(params.Name, existing.ActionName)); !ok {
			probeEv.Summary = fmt.Sprintf("Authoritative %s probe confirmed write absent; escalating to human reconciliation (%s): %s", probeRes.Driver, why, probeRes.Reason)
			store.RecordAudit(ctx, p.store, p.identity, probeEv)
			return toolErrorResponse(reqID, map[string]any{
				"error":                feedback.CodeBlockedReplay,
				"blocked_blind_replay": true,
				"run_id":               existing.ID,
				"operation_key":        existing.IdempotencyKey,
				"state":                engine.StateUncertain,
				"effect":               string(class),
				"detail":               why,
			})
		}
		if ok, qReason := absentCounts(); !ok {
			probeEv.Summary = fmt.Sprintf("Authoritative %s probe confirmed write absent, but automatic retry refused (%s): %s", probeRes.Driver, qReason, probeRes.Reason)
			store.RecordAudit(ctx, p.store, p.identity, probeEv)
			return toolErrorResponse(reqID, map[string]any{
				"error":                feedback.CodeBlockedReplay,
				"blocked_blind_replay": true,
				"run_id":               existing.ID,
				"operation_key":        existing.IdempotencyKey,
				"state":                engine.StateUncertain,
				"effect":               string(class),
				"detail":               fmt.Sprintf("quiescence_pending: %s", qReason),
			})
		}
		return p.controlledProxyRetry(ctx, reqID, existing, params, rawLine, roundTrip, probeEv)

	default:
		store.RecordAudit(ctx, p.store, p.identity, proof.Event{
			RunID:          existing.ID,
			ActionName:     existing.ActionName,
			IdempotencyKey: existing.IdempotencyKey,
			EventType:      proof.EventProbeInconclusive,
			TimestampUTC:   p.nowUTC(),
			Actor:          autoActor,
			Summary:        fmt.Sprintf("Authoritative %s probe inconclusive: %s", probeRes.Driver, probeRes.Reason),
			Details: map[string]any{
				"driver":   probeRes.Driver,
				"verdict":  string(probeRes.Verdict),
				"reason":   probeRes.Reason,
				"evidence": probeRes.Evidence,
			},
		})
		return toolErrorResponse(reqID, map[string]any{
			"error":                feedback.CodeBlockedReplay,
			"blocked_blind_replay": true,
			"run_id":               existing.ID,
			"operation_key":        existing.IdempotencyKey,
			"state":                existing.State,
			"probe_verdict":        string(probeRes.Verdict),
			"probe_reason":         probeRes.Reason,
		})
	}
}

// controlledProxyRetry re-enforces persisted guards and claims a single bounded
// retry (UNCERTAIN -> DISPATCHED, fresh generation) recording authEv atomically.
func (p *Proxy) controlledProxyRetry(
	ctx context.Context,
	reqID json.RawMessage,
	existing store.RunRecord,
	params toolCallParams,
	rawLine []byte,
	roundTrip func(context.Context, json.RawMessage, []byte) ([]byte, error),
	authEv proof.Event,
) rpcMessage {
	// M-4/M-7: Re-enforce persisted guards with per-target/tool GuardPolicy and MinLockTTL before retry.
	gp, localPol, requireApproval := p.resolveToolPolicy(existing.ActionName, params.Name)
	// Round 5 B1-H3: a retry is a new dispatch; the stored arguments must
	// satisfy the policy in force now.
	if _, polErr := policy.Decide(localPol, policy.ParamsFromJSON(params.Arguments), requireApproval); polErr != nil {
		return toolErrorResponse(reqID, map[string]any{
			"error": "policy_denied", "detail": "retry refused: " + polErr.Error(),
			"run_id": existing.ID, "state": existing.State,
		})
	}
	restoredReq := guard.RestoreFromRun(existing, params.Name, p.ownerID)
	if restoredReq.AgentID == "" {
		restoredReq.AgentID = p.baseGuard.AgentID
	}
	restoredReq.MinLockTTL = p.callTimeout + 30*time.Second
	if err := p.guards.CheckIdentityAndEpoch(restoredReq, gp); err != nil {
		return guardRefusal(reqID, err, existing.ID)
	}
	fenceTok, gErr := p.guards.CheckExecutionAndAcquire(restoredReq, gp, policy.ParamsFromJSON(params.Arguments))
	if gErr != nil {
		return guardRefusal(reqID, gErr, existing.ID)
	}

	pid := os.Getpid()
	now := p.nowUTC()
	authEv.TimestampUTC = now
	leaseExp := time.Now().UTC().Add(p.callTimeout + 30*time.Second).Format(time.RFC3339Nano)
	p.markActive(existing.ID)
	claim, err := permit.Retry(ctx, p.store, p.identity, &existing, permit.Lease{Owner: p.ownerID, ExpiresAt: leaseExp, Now: now}, maxAutoRetries, authEv)
	if err != nil {
		p.unmarkActive(existing.ID)
		p.guards.AbortFence(fenceTok)
		return toolErrorResponse(reqID, map[string]any{"error": err.Error()})
	}
	if claim == nil {
		p.unmarkActive(existing.ID)
		p.guards.AbortFence(fenceTok)
		return toolErrorResponse(reqID, map[string]any{
			"error":                feedback.CodeBlockedReplay,
			"blocked_blind_replay": true,
			"run_id":               existing.ID,
			"operation_key":        existing.IdempotencyKey,
			"state":                engine.StateUncertain,
			"detail":               "controlled retry budget exhausted; escalate to human reconciliation",
		})
	}
	defer p.unmarkActive(existing.ID)
	existing.DispatchPID = pid
	existing.RetryCount++
	return p.forwardClaimedCall(ctx, reqID, existing, claim, params, rawLine, roundTrip, fenceTok)
}

// refuseRun ends a run that was refused before anything was sent.
func (p *Proxy) refuseRun(ctx context.Context, run store.RunRecord, from, why string) error {
	now := p.nowUTC()
	_, err := p.store.TransitionWithEvent(ctx, p.identity, run.ID, from, engine.StateFailed, why, now, proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey, EventType: proof.EventFailed,
		TimestampUTC: now, Actor: "mcp-proxy", Summary: "Refused before dispatch: " + why,
	})
	return err
}

// completeDispatched stores the outcome of a claimed run and its evidence.
func (p *Proxy) completeDispatched(ctx context.Context, run store.RunRecord, evs ...proof.Event) error {
	if run.DispatchOwner != "" && run.DispatchGeneration > 0 {
		return p.store.CompleteWithEvents(ctx, p.identity, run.DispatchOwner, run.DispatchGeneration, run, evs...)
	}
	// Round 5 B1-C4: an outcome write is ALWAYS fenced by (owner, generation).
	// A run without a dispatch lease never had the right to dispatch, so there
	// is no unfenced UpdateRun fallback.
	return fmt.Errorf("%w: run %s has no dispatch lease (owner=%q generation=%d); refusing unfenced outcome write", store.ErrLeaseLost, run.ID, run.DispatchOwner, run.DispatchGeneration)
}

func (p *Proxy) forwardClaimedCall(
	ctx context.Context,
	reqID json.RawMessage,
	run store.RunRecord,
	claim *permit.DispatchClaim,
	params toolCallParams,
	rawLine []byte,
	roundTrip func(context.Context, json.RawMessage, []byte) ([]byte, error),
	fenceTok *concurrency.FenceToken,
) rpcMessage {
	if refusal := p.dispatchGate(ctx, run); refusal != nil {
		return p.refuseDispatch(ctx, reqID, run, refusal, fenceTok)
	}
	if err := claim.Use(ctx, run); err != nil {
		if permit.Unsent(err) {
			return p.refuseDispatch(ctx, reqID, run, &admission.Refusal{Code: feedback.CodeClaimRefused, Detail: err.Error()}, fenceTok)
		}
		p.guards.AbortFence(fenceTok)
		return toolErrorResponse(reqID, map[string]any{"error": feedback.CodeInFlight, "run_id": run.ID})
	}
	if _, err := p.store.AppendEvent(ctx, p.identity, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventDispatched,
		TimestampUTC:   p.nowUTC(),
		Actor:          "mcp-proxy",
		Summary:        fmt.Sprintf("Forwarded MCP tools/call %s to downstream server", params.Name),
		Details: map[string]any{
			"tool":    params.Name,
			"timeout": p.callTimeout.String(),
			"pid":     run.DispatchPID,
		},
	}); err != nil {
		p.guards.AbortFence(fenceTok)
		return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("record dispatched event: %v", err)})
	}

	stopRenew := guard.StartLeaseRenewer(ctx, p.store, run.ID, run.DispatchOwner, run.DispatchGeneration, p.callTimeout+30*time.Second)
	defer stopRenew()

	respLine, err := roundTrip(ctx, reqID, rawLine)
	run.DispatchPID = 0

	// Detached bounded finalization context so client disconnect cannot drop UNCERTAIN/terminal state (H4).
	finCtx, finCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer finCancel()

	if err != nil {
		reason := fmt.Sprintf("downstream MCP failure mid-call: %v", err)
		_ = p.transitionUncertain(finCtx, &run, reason)
		return toolErrorResponse(reqID, map[string]any{
			"error":         feedback.CodeOutcomeUnknown,
			"run_id":        run.ID,
			"operation_key": run.IdempotencyKey,
			"state":         engine.StateUncertain,
			"detail":        "External effect is UNCERTAIN; blind replay is blocked until reconciled.",
		})
	}

	var downResp rpcMessage
	unmarshalErr := json.Unmarshal(respLine, &downResp)
	if unmarshalErr == nil {
		// Another parser could read another outcome: it proves neither.
		unmarshalErr = protocol.CheckExactEnvelopeMembers(respLine)
	}
	if unmarshalErr != nil {
		// No target_reported event: the reply proves no outcome.
		reason := fmt.Sprintf("%sinvalid JSON response from downstream MCP server: %v", protocol.AmbiguousReplyReason, unmarshalErr)
		_ = p.markUncertain(finCtx, &run, reason)
		return toolErrorResponse(reqID, map[string]any{
			"error":         feedback.CodeOutcomeUnknown,
			"run_id":        run.ID,
			"operation_key": run.IdempotencyKey,
			"state":         engine.StateUncertain,
		})
	}

	// Align stdio MCP JSON-RPC error and isError=true classification to FAILED (H3).
	if downResp.Error != nil {
		reason := fmt.Sprintf(jsonRPCErrorReason+"%d: %s", downResp.Error.Code, downResp.Error.Message)
		if fErr := p.transitionFailed(finCtx, &run, string(respLine), reason); fErr != nil {
			p.guards.AbortFence(fenceTok)
			return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist failed mcp run: %v", fErr)})
		}
		p.guards.AbortFence(fenceTok)
		return downResp
	}

	// M-d: Strictly validate downResp.Result as a JSON object with optional boolean isError.
	// Null, missing, malformed, or non-object result -> UNCERTAIN (never REPORTED_SUCCESS).
	trimmedRes := bytes.TrimSpace(downResp.Result)
	if len(trimmedRes) == 0 || bytes.Equal(trimmedRes, []byte("null")) {
		reason := fmt.Sprintf("downstream MCP tool %s returned empty/null result", params.Name)
		_ = p.transitionUncertain(finCtx, &run, reason)
		return toolErrorResponse(reqID, map[string]any{
			"error": feedback.CodeOutcomeUnknown, "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": engine.StateUncertain,
		})
	}
	var resObj map[string]any
	if err := json.Unmarshal(trimmedRes, &resObj); err != nil || resObj == nil {
		reason := fmt.Sprintf("downstream MCP tool %s returned malformed/non-object result", params.Name)
		_ = p.transitionUncertain(finCtx, &run, reason)
		return toolErrorResponse(reqID, map[string]any{
			"error": feedback.CodeOutcomeUnknown, "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": engine.StateUncertain,
		})
	}
	if rawIsErr, exists := resObj["isError"]; exists {
		isErrBool, ok := rawIsErr.(bool)
		if !ok {
			reason := fmt.Sprintf("downstream MCP tool %s returned non-boolean isError field", params.Name)
			_ = p.transitionUncertain(finCtx, &run, reason)
			return toolErrorResponse(reqID, map[string]any{
				"error": feedback.CodeOutcomeUnknown, "run_id": run.ID, "operation_key": run.IdempotencyKey, "state": engine.StateUncertain,
			})
		}
		if isErrBool {
			reason := fmt.Sprintf("downstream MCP tool %s returned isError=true", params.Name)
			if fErr := p.transitionFailed(finCtx, &run, string(downResp.Result), reason); fErr != nil {
				_ = p.guards.AbortFence(fenceTok)
				return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist failed mcp run: %v", fErr)})
			}
			_ = p.guards.AbortFence(fenceTok)
			return downResp
		}
	}

	// Clean success reported by downstream MCP server.
	run.State = engine.StateReported
	run.TargetOutput = string(downResp.Result)
	run.UpdatedAt = p.nowUTC()
	if err := p.completeDispatched(finCtx, run, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventTargetReported,
		TimestampUTC:   p.nowUTC(),
		Actor:          "downstream-mcp",
		Summary:        fmt.Sprintf("Downstream MCP tool %s reported success", params.Name),
		Details: map[string]any{
			"tool": params.Name,
		},
	}); err != nil {
		return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("persist reported_success: %v", err)})
	}
	p.epochs.Settle(finCtx, run)
	if fErr := p.guards.CommitFence(fenceTok); fErr != nil {
		return toolErrorResponse(reqID, map[string]any{"error": fmt.Sprintf("commit fencing token: %v", fErr)})
	}
	return downResp
}

func (p *Proxy) transitionFailed(ctx context.Context, run *store.RunRecord, output, reason string) error {
	now := p.nowUTC()
	run.State = engine.StateFailed
	run.TargetOutput = output
	run.ErrorSummary = reason
	run.UpdatedAt = now
	if err := p.completeDispatched(ctx, *run, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventFailed,
		TimestampUTC:   now,
		Actor:          "downstream-mcp",
		Summary:        reason,
	}); err != nil {
		return err
	}
	p.epochs.Settle(ctx, *run)
	return nil
}

// transitionUncertain records what the downstream reported, then marks the run
// UNCERTAIN.
func (p *Proxy) transitionUncertain(ctx context.Context, run *store.RunRecord, reason string) error {
	return p.markUncertain(ctx, run, reason, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventTargetReported,
		TimestampUTC:   p.nowUTC(),
		Actor:          "downstream-mcp",
		Summary:        reason,
	})
}

// markUncertain persists the run as UNCERTAIN, with before and the uncertain
// event.
func (p *Proxy) markUncertain(ctx context.Context, run *store.RunRecord, reason string, before ...proof.Event) error {
	run.State = engine.StateUncertain
	run.ErrorSummary = reason
	run.UpdatedAt = p.nowUTC()
	if err := p.completeDispatched(ctx, *run, append(before, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventUncertain,
		TimestampUTC:   p.nowUTC(),
		Actor:          "mcp-proxy",
		Summary:        "External effect is uncertain; blind replay is blocked until reconciled",
		Details: map[string]any{
			"reason": reason,
		},
	})...); err != nil {
		return err
	}
	if p.notifier != nil {
		p.notifier.Emit(alert.Payload{
			Event:          "uncertain",
			RunID:          run.ID,
			ActionName:     run.ActionName,
			IdempotencyKey: run.IdempotencyKey,
			State:          run.State,
			Detail:         reason,
		})
	}
	return nil
}

func (p *Proxy) recoverIfStaleDispatched(ctx context.Context, run *store.RunRecord) error {
	if run.State != engine.StateDispatched {
		return nil
	}
	if p.isActive(run.ID) {
		return nil
	}
	if !engine.Abandoned(p.store, *run, time.Now()) {
		return nil
	}
	reason := fmt.Sprintf("Dispatching proxy process (pid=%d) terminated before recording outcome; external effect is unknown", run.DispatchPID)
	now := p.nowUTC()
	claimed, err := p.store.TransitionWithEvent(ctx, p.identity, run.ID, engine.StateDispatched, engine.StateUncertain, reason, now, proof.Event{
		RunID:          run.ID,
		ActionName:     run.ActionName,
		IdempotencyKey: run.IdempotencyKey,
		EventType:      proof.EventUncertain,
		TimestampUTC:   now,
		Actor:          "mcp-proxy",
		Summary:        reason + "; blind replay is blocked until reconciled",
		Details: map[string]any{
			"stale_dispatch_pid": run.DispatchPID,
			"recovery_reason":    "proxy_crashed_while_dispatched",
		},
	})
	if err != nil {
		return err
	}
	if claimed {
		run.State = engine.StateUncertain
		run.DispatchPID = 0
		run.ErrorSummary = reason
		run.UpdatedAt = now
		return nil
	}
	refreshed, err := p.store.GetRunByID(ctx, run.ID)
	if err != nil {
		return err
	}
	*run = *refreshed
	return nil
}

// maxServerRequests bounds the server-initiated requests awaiting a client
// response on one stdio session.
const maxServerRequests = 1024

func canonicalID(raw json.RawMessage) string {
	return string(bytes.TrimSpace(raw))
}

func newRunID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "run_" + hex.EncodeToString(b)
}

func (p *Proxy) nowUTC() string { return p.now().Format("2006-01-02T15:04:05.000000Z") }

// refunded returns to the lease the call that it was charged for a dispatch that
// the circuit breaker refused, and adds a failure to do so to the refusal.
func (p *Proxy) refunded(refund func() error, refusal error) error {
	if err := refund(); err != nil {
		return fmt.Errorf("%w; the lease stays charged for this call: %v", refusal, err)
	}
	return refusal
}

func (p *Proxy) circuitLimits(scope string, local *config.PolicyConfig) []store.CircuitLimit {
	if p.cfg == nil {
		return policy.CircuitLimits(scope, local)
	}
	return policy.CircuitLimits(scope, p.cfg.CircuitBreaker, local)
}

// evaluate applies the tool's policy, and then the optional risk classifier,
// which can only make the decision stricter.
func (p *Proxy) evaluate(ctx context.Context, run store.RunRecord, scope, tool string, pol *config.PolicyConfig, args map[string]any, requireApproval bool) (policy.Result, error) {
	res, err := policy.EvaluateAt(ctx, time.Now(), p.store, scope, pol, args, requireApproval)
	if err != nil {
		return res, err
	}
	return guard.DecideRisk(ctx, p.cfg, p.store, p.identity, run, p.now(), guard.RiskRequest{Transport: "mcp", Target: p.scope, Operation: tool, Arguments: args}, res)
}
