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
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/logging"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/tenancy"
)

const (
	DefaultCallTimeout = 60 * time.Second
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

	active    effectkernel.Active
	simulated bool // the clock is not that of the machine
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
	guards := guard.New(opts.Store, opts.Identity)
	effectkernel.QueueLocks(guards, opts.Config)
	p := &Proxy{
		now:           now,
		scope:         scope,
		store:         opts.Store,
		identity:      opts.Identity,
		workDir:       opts.WorkDir,
		cfg:           opts.Config,
		baseGuard:     baseGuard,
		guards:        guards,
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
		simulated:     opts.Now != nil,
	}
	p.epochs.NowUTC = p.nowUTC
	if opts.Warnings != nil {
		p.guards.Log, _ = logging.New(opts.Warnings, "text") // the format is known
		p.epochs.Log = p.guards.Log
	}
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

	occurrence int      // see protocol.MetaOccurrence
	keys       []string // that the caller put into the call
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
				call, err := protocol.CarryKey(rawLine, nil, "")
				if err != nil {
					_ = writeClientJSON(toolErrorResponse(req.ID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": err.Error()}))
					continue
				}
				respLine, err := roundTripDownstream(ctx, req.ID, call)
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
			var place *protocol.KeyPlace
			if at, ok := p.scopeTarget().KeyPlaceFor(params.Name); ok {
				place = &at
			}
			keys, err := protocol.CallKeys(req.Params, place)
			if err != nil {
				_ = writeClientJSON(toolErrorResponse(req.ID, map[string]any{"error": feedback.CodeInvalidRequest, "detail": err.Error()}))
				continue
			}
			params.occurrence, params.keys = occurrence, keys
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

// scopeTarget is the target of the configuration that has the name of the scope.
func (p *Proxy) scopeTarget() config.TargetConfig {
	if p.cfg == nil {
		return config.TargetConfig{}
	}
	return p.cfg.Targets[p.scope]
}

// effectIdentity is the declared identity of a tool and the operation it belongs to:
// that of the scope target, else that of an action with the name of the tool.
func (p *Proxy) effectIdentity(toolName, actionName string) (config.EffectIdentity, string) {
	if p.cfg == nil {
		return config.EffectIdentity{}, ""
	}
	if t, ok := p.cfg.Targets[p.scope]; ok {
		id := t.IdentityFor(toolName, "", "")
		if _, own := t.ToolEffectIdentity[toolName]; own || len(id.Fields) > 0 {
			return id, "tool:" + p.scope + ":" + toolName
		}
	}
	for _, name := range []string{actionName, toolName} {
		if act, ok := p.cfg.Actions[name]; ok && len(act.EffectIdentity) > 0 {
			return act.Identity(), "action:" + name
		}
	}
	return config.EffectIdentity{}, ""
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
