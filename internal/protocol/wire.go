// Package protocol defines RFC-006, the harness-agnostic Seigo Effect Wire
// Protocol v1: the HTTP headers any agent harness uses to talk to a Seigo
// server, the portable Ed25519-signed ExecutionReceiptBundle that proves what
// Seigo observed for one effect, and zero-config connection shims for common
// agent harnesses.
package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/ifc"
)

// ProtocolVersion identifies this wire protocol revision.
const ProtocolVersion = "seigo.wire.v1"

// Wire headers. Names match the headers already served by internal/server and
// internal/proxy; HeaderIdempotencyKey is the IETF standard header accepted as
// an alias of HeaderKey.
const (
	// HeaderProtocol carries ProtocolVersion in both directions.
	HeaderProtocol = "X-Seigo-Protocol"

	// Request (harness -> Seigo).
	HeaderKey             = "X-Seigo-Key"              // idempotency key for the effect
	HeaderIdempotencyKey  = "Idempotency-Key"          // IETF alias of X-Seigo-Key
	HeaderAgentID         = "X-Seigo-Agent-Id"         // calling agent (ignored when bearer auth binds identity)
	HeaderParentRunID     = "X-Seigo-Parent-Run-Id"    // provenance edge for swarm DAGs
	HeaderTxID            = "X-Seigo-Tx-Id"            // saga / transaction grouping
	HeaderSessionID       = "X-Seigo-Session-Id"       // epoch-fenced session
	HeaderEpoch           = "X-Seigo-Epoch"            // positive session epoch; required with session id
	HeaderBranchID        = "X-Seigo-Branch-Id"        // speculative branch
	HeaderApprovalID      = "X-Seigo-Approval-Id"      // pre-granted human approval
	HeaderLease           = "X-Seigo-Lease"            // opaque lease token
	HeaderResourceKey     = "X-Seigo-Resource-Key"     // resource for optimistic concurrency / locks
	HeaderExpectedVersion = "X-Seigo-Expected-Version" // optimistic concurrency precondition
	HeaderLockTTLMs       = "X-Seigo-Lock-TTL-Ms"      // requested lock TTL in milliseconds
	HeaderTaintLabels     = "X-Seigo-Taint-Labels"     // RFC-004 IFC labels (comma-separated)

	// HeaderAttributePrefix begins the headers that set search attributes:
	// X-Seigo-Attr-Customer-Id sets customer_id.
	HeaderAttributePrefix = "X-Seigo-Attr-"

	// HeaderCallbackURL is where Seigo sends word when a run that has to wait goes on.
	// It must be in callback_allowlist, and the target never gets it.
	HeaderCallbackURL = "X-Seigo-Callback-URL"

	// HeaderForkToken carries a server-issued, MAC-authenticated fork token
	// (see IssueForkToken); clients never mint one.
	HeaderForkToken = "X-Seigo-Fork-Token"

	// Seigo -> upstream target.
	HeaderFenceToken = "X-Seigo-Fence-Token" // structured "ft1.<b64url resource>.<epoch>.<version>"

	// HeaderDispatchOwner and HeaderDispatchGeneration name the claim of the call.
	// A worker sends them back with each heartbeat for the run of HeaderRunID. All
	// three are there only when the target has a heartbeat_timeout.
	HeaderDispatchOwner      = "X-Seigo-Dispatch-Owner"
	HeaderDispatchGeneration = "X-Seigo-Dispatch-Generation"

	// Seigo -> the URL of HeaderCallbackURL. The key is the same each time that a
	// callback is sent. The signature is described at notify.SignCallback.
	HeaderCallbackKey       = "X-Seigo-Idempotency-Key"
	HeaderCallbackSignature = "X-Seigo-Callback-Signature"

	// Response (Seigo -> harness), and to a target with a heartbeat_timeout.
	HeaderRunID = "X-Seigo-Run-Id"
	HeaderState = "X-Seigo-State"
	// HeaderAnswerStatus is on /proxy/ and /mcp/ if the answer is Seigo's own: its
	// HTTP status, or the one that a JSON-RPC answer stands for. It is absent when
	// the target answered.
	HeaderAnswerStatus = "X-Seigo-Status"
	// HeaderAnsweredBy is AnsweredByTarget on every other answer on /proxy/ and /mcp/.
	// Nothing in such a body is a statement of Seigo's.
	HeaderAnsweredBy   = "X-Seigo-Answered-By"
	AnsweredByTarget   = "target"
	HeaderFenceWarning = "X-Seigo-Fence-Warning"
	// HeaderSettlementWarning is NotRecorded on the answer of a target that reported
	// success when Seigo could not store that. The effect took place. The run stays open
	// or becomes UNCERTAIN, and the same key is not sent again until it is reconciled.
	HeaderSettlementWarning = "X-Seigo-Settlement-Warning"
	NotRecorded             = "not_recorded"
	HeaderDeduplicated      = "X-Seigo-Deduplicated"
	// HeaderDuplicateOf goes with HeaderDeduplicated and names the run whose answer this is.
	HeaderDuplicateOf = "X-Seigo-Duplicate-Of"
	HeaderReconciled  = "X-Seigo-Reconciled"

	// MCP Streamable-HTTP transport headers that proxies and shims must
	// preserve end to end.
	HeaderMCPSessionID       = "Mcp-Session-Id"
	HeaderMCPProtocolVersion = "MCP-Protocol-Version"
	HeaderLastEventID        = "Last-Event-ID"
)

// MCPTransportHeaders lists the MCP Streamable-HTTP headers to preserve.
var MCPTransportHeaders = []string{HeaderMCPSessionID, HeaderMCPProtocolVersion, HeaderLastEventID}

// CopyMCPHeaders copies the MCP transport headers (and only those) from src
// to dst, replacing any existing values.
func CopyMCPHeaders(dst, src http.Header) {
	for _, h := range MCPTransportHeaders {
		if vs := src.Values(h); len(vs) > 0 {
			dst[http.CanonicalHeaderKey(h)] = slices.Clone(vs)
		}
	}
}

// MaxHeaderValueLen bounds every Seigo header value.
const MaxHeaderValueLen = 1024

var (
	// ErrInvalidHeader is returned for malformed, duplicated or conflicting headers.
	ErrInvalidHeader = errors.New("protocol: invalid wire header")
	// ErrUnsupportedProtocol is returned when a peer announces another protocol.
	ErrUnsupportedProtocol = errors.New("protocol: unsupported wire protocol version")
)

// FenceToken is the fencing credential Seigo forwards to targets so they can
// reject writes from stale lock holders.
type FenceToken struct {
	ResourceKey string
	Epoch       uint64
	Version     uint64
	// Signature is the canonical unpadded base64url Ed25519 signature for ft2
	// tokens, or empty for unsigned ft1/legacy tokens.
	Signature string
}

// fenceV1Prefix marks the unsigned structured fence-token encoding.
const fenceV1Prefix = "ft1."

// fenceV2Prefix marks the Ed25519-signed fence-token encoding.
const fenceV2Prefix = "ft2."

// fenceV2Domain domain-separates signed fence tokens from other Seigo signatures.
const fenceV2Domain = "seigo.fence.v2\x00"

func (f FenceToken) v2Payload() string {
	return fmt.Sprintf("%s%s.%d.%d", fenceV2Prefix, base64.RawURLEncoding.EncodeToString([]byte(f.ResourceKey)), f.Epoch, f.Version)
}

// Sign returns the signed v2 wire form "ft2.<b64url(resource)>.<epoch>.<version>.<b64url(sig)>".
func (f FenceToken) Sign(priv ed25519.PrivateKey) string {
	payload := f.v2Payload()
	sig := ed25519.Sign(priv, []byte(fenceV2Domain+payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Verify checks that f carries a valid Ed25519 signature made by pub.
func (f FenceToken) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid fence verification key", ErrInvalidHeader)
	}
	if f.Signature == "" {
		return fmt.Errorf("%w: fence token is unsigned", ErrInvalidHeader)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(f.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != f.Signature {
		return fmt.Errorf("%w: fence token signature is not canonical base64url", ErrInvalidHeader)
	}
	if !ed25519.Verify(pub, []byte(fenceV2Domain+f.v2Payload()), sig) {
		return fmt.Errorf("%w: fence token signature verification failed", ErrInvalidHeader)
	}
	return nil
}

// String renders the structured wire form: ft2 when signed, ft1 when unsigned.
func (f FenceToken) String() string {
	if f.Signature != "" {
		return f.v2Payload() + "." + f.Signature
	}
	return fmt.Sprintf("%s%s.%d.%d", fenceV1Prefix, base64.RawURLEncoding.EncodeToString([]byte(f.ResourceKey)), f.Epoch, f.Version)
}

// LegacyString renders the pre-v1 "<resource>:<epoch>:<version>" form sent
// by older servers.
func (f FenceToken) LegacyString() string {
	return fmt.Sprintf("%s:%d:%d", f.ResourceKey, f.Epoch, f.Version)
}

func parseCanonicalUint(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, fmt.Errorf("%q is not a canonical unsigned integer", s)
	}
	return v, nil
}

// ParseFenceToken parses the signed v2 form, structured v1 form, and (for
// compatibility with pre-v1 servers) the legacy colon form.
func ParseFenceToken(s string) (FenceToken, error) {
	s = strings.TrimSpace(s)
	if rest, ok := strings.CutPrefix(s, fenceV2Prefix); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 4 {
			return FenceToken{}, fmt.Errorf("%w: signed fence token must have 4 fields", ErrInvalidHeader)
		}
		res, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
		if err != nil || len(res) == 0 || !utf8.Valid(res) || base64.RawURLEncoding.EncodeToString(res) != parts[0] {
			return FenceToken{}, fmt.Errorf("%w: fence token resource is not canonical base64url", ErrInvalidHeader)
		}
		epoch, err1 := parseCanonicalUint(parts[1])
		ver, err2 := parseCanonicalUint(parts[2])
		if err1 != nil || err2 != nil {
			return FenceToken{}, fmt.Errorf("%w: fence token epoch/version", ErrInvalidHeader)
		}
		sig, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
		if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != parts[3] {
			return FenceToken{}, fmt.Errorf("%w: fence token signature is not canonical base64url", ErrInvalidHeader)
		}
		return FenceToken{ResourceKey: string(res), Epoch: epoch, Version: ver, Signature: parts[3]}, nil
	}
	if rest, ok := strings.CutPrefix(s, fenceV1Prefix); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 3 {
			return FenceToken{}, fmt.Errorf("%w: fence token must have 3 fields", ErrInvalidHeader)
		}
		res, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
		if err != nil || len(res) == 0 || !utf8.Valid(res) || base64.RawURLEncoding.EncodeToString(res) != parts[0] {
			return FenceToken{}, fmt.Errorf("%w: fence token resource is not canonical base64url", ErrInvalidHeader)
		}
		epoch, err1 := parseCanonicalUint(parts[1])
		ver, err2 := parseCanonicalUint(parts[2])
		if err1 != nil || err2 != nil {
			return FenceToken{}, fmt.Errorf("%w: fence token epoch/version", ErrInvalidHeader)
		}
		return FenceToken{ResourceKey: string(res), Epoch: epoch, Version: ver}, nil
	}
	j := strings.LastIndexByte(s, ':')
	if j <= 0 {
		return FenceToken{}, fmt.Errorf("%w: fence token %q", ErrInvalidHeader, s)
	}
	i := strings.LastIndexByte(s[:j], ':')
	if i <= 0 {
		return FenceToken{}, fmt.Errorf("%w: fence token %q", ErrInvalidHeader, s)
	}
	epoch, err1 := parseCanonicalUint(s[i+1 : j])
	ver, err2 := parseCanonicalUint(s[j+1:])
	if err1 != nil || err2 != nil {
		return FenceToken{}, fmt.Errorf("%w: fence token %q has non-numeric epoch/version", ErrInvalidHeader, s)
	}
	if !utf8.ValidString(s[:i]) { // the form of v1 has no way to write it
		return FenceToken{}, fmt.Errorf("%w: fence token resource is not UTF-8", ErrInvalidHeader)
	}
	return FenceToken{ResourceKey: s[:i], Epoch: epoch, Version: ver}, nil
}

// RequestHeaders are the headers a harness (or Seigo, when forwarding to an
// upstream target) attaches to an effect request.
type RequestHeaders struct {
	IdempotencyKey  string
	AgentID         string
	ParentRunID     string
	TxID            string
	SessionID       string
	Epoch           uint64
	BranchID        string
	ApprovalID      string
	Lease           string
	ResourceKey     string
	ExpectedVersion *uint64
	LockTTL         time.Duration
	TaintLabels     ifc.LabelSet
	FenceToken      *FenceToken
	// ForkToken is an opaque server-issued token (see VerifyForkToken).
	ForkToken string
}

// ResponseHeaders are the headers Seigo returns for an effect request.
type ResponseHeaders struct {
	RunID        string
	State        string
	FenceWarning string
	Deduplicated bool
	Reconciled   bool
	TaintLabels  ifc.LabelSet
}

func checkValue(name, v string) error {
	if len(v) > MaxHeaderValueLen {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrInvalidHeader, name, MaxHeaderValueLen)
	}
	if v != strings.TrimSpace(v) {
		return fmt.Errorf("%w: %s has surrounding whitespace", ErrInvalidHeader, name)
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; c < 0x20 || c == 0x7f {
			return fmt.Errorf("%w: %s contains control byte 0x%02x", ErrInvalidHeader, name, c)
		}
	}
	return nil
}

// single returns the one value of header name, rejecting repeated headers
// (which would let an intermediary and Seigo disagree on the value).
func single(h http.Header, name string) (string, error) {
	vals := h.Values(name)
	switch len(vals) {
	case 0:
		return "", nil
	case 1:
		v := strings.TrimSpace(vals[0])
		return v, checkValue(name, v)
	}
	return "", fmt.Errorf("%w: %s repeated %d times", ErrInvalidHeader, name, len(vals))
}

// CheckProtocol refuses headers that announce another protocol version. A peer
// that announces none is taken to speak this one.
func CheckProtocol(h http.Header) error {
	v, err := single(h, HeaderProtocol)
	if err != nil {
		return err
	}
	if v != "" && v != ProtocolVersion {
		return fmt.Errorf("%w: peer speaks %q, this side speaks %q", ErrUnsupportedProtocol, v, ProtocolVersion)
	}
	return nil
}

// Validate checks semantic constraints shared by Apply and ParseRequestHeaders.
func (r RequestHeaders) Validate() error {
	strs := map[string]string{
		HeaderKey: r.IdempotencyKey, HeaderAgentID: r.AgentID, HeaderParentRunID: r.ParentRunID,
		HeaderTxID: r.TxID, HeaderSessionID: r.SessionID, HeaderBranchID: r.BranchID,
		HeaderApprovalID: r.ApprovalID, HeaderLease: r.Lease, HeaderResourceKey: r.ResourceKey,
		HeaderForkToken: r.ForkToken,
	}
	for name, v := range strs {
		if err := checkValue(name, v); err != nil {
			return err
		}
	}
	if r.SessionID != "" && r.Epoch == 0 {
		return fmt.Errorf("%w: %s must be a positive integer when %s is set", ErrInvalidHeader, HeaderEpoch, HeaderSessionID)
	}
	if r.SessionID == "" && r.Epoch != 0 {
		return fmt.Errorf("%w: %s requires %s", ErrInvalidHeader, HeaderEpoch, HeaderSessionID)
	}
	if r.LockTTL < 0 || r.LockTTL%time.Millisecond != 0 {
		return fmt.Errorf("%w: lock TTL must be a non-negative whole number of milliseconds", ErrInvalidHeader)
	}
	if r.FenceToken != nil {
		if err := checkValue(HeaderFenceToken, r.FenceToken.String()); err != nil || r.FenceToken.ResourceKey == "" {
			return fmt.Errorf("%w: fence token requires a resource key", ErrInvalidHeader)
		}
	}
	return nil
}

func setIf(h http.Header, name, v string) {
	if v != "" {
		h.Set(name, v)
	}
}

// Apply validates r and writes it onto h, including HeaderProtocol. The
// idempotency key is written under both HeaderKey and HeaderIdempotencyKey.
func (r RequestHeaders) Apply(h http.Header) error {
	if err := r.Validate(); err != nil {
		return err
	}
	h.Set(HeaderProtocol, ProtocolVersion)
	setIf(h, HeaderKey, r.IdempotencyKey)
	setIf(h, HeaderIdempotencyKey, r.IdempotencyKey)
	setIf(h, HeaderAgentID, r.AgentID)
	setIf(h, HeaderParentRunID, r.ParentRunID)
	setIf(h, HeaderTxID, r.TxID)
	setIf(h, HeaderSessionID, r.SessionID)
	if r.Epoch != 0 {
		h.Set(HeaderEpoch, strconv.FormatUint(r.Epoch, 10))
	}
	setIf(h, HeaderBranchID, r.BranchID)
	setIf(h, HeaderApprovalID, r.ApprovalID)
	setIf(h, HeaderLease, r.Lease)
	setIf(h, HeaderResourceKey, r.ResourceKey)
	if r.ExpectedVersion != nil {
		h.Set(HeaderExpectedVersion, strconv.FormatUint(*r.ExpectedVersion, 10))
	}
	if r.LockTTL > 0 {
		h.Set(HeaderLockTTLMs, strconv.FormatInt(r.LockTTL.Milliseconds(), 10))
	}
	setIf(h, HeaderTaintLabels, r.TaintLabels.String())
	if r.FenceToken != nil {
		h.Set(HeaderFenceToken, r.FenceToken.String())
	}
	setIf(h, HeaderForkToken, r.ForkToken)
	return nil
}

// ParseRequestHeaders strictly decodes request headers. Key precedence:
// X-Seigo-Key and Idempotency-Key are aliases for the same explicit key; if
// both are present they must be byte-identical, otherwise the request is
// rejected (never "first wins" or "last wins"). The explicit key is then
// namespaced by (principal, target) via CanonicalKey before use, and the
// downstream Idempotency-Key is derived from it (DownstreamIdempotencyKey).
//
// Rejected: repeated headers,
// control bytes, malformed numbers, an epoch-less session, conflicting
// idempotency keys and foreign protocol versions are all rejected.
func ParseRequestHeaders(h http.Header) (RequestHeaders, error) {
	var r RequestHeaders
	if err := CheckProtocol(h); err != nil {
		return r, err
	}
	get := func(name string, dst *string) error {
		v, err := single(h, name)
		*dst = v
		return err
	}
	var key, alias, epoch, expected, ttl, taint, fence string
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{HeaderKey, &key}, {HeaderIdempotencyKey, &alias}, {HeaderAgentID, &r.AgentID},
		{HeaderParentRunID, &r.ParentRunID}, {HeaderTxID, &r.TxID}, {HeaderSessionID, &r.SessionID},
		{HeaderEpoch, &epoch}, {HeaderBranchID, &r.BranchID}, {HeaderApprovalID, &r.ApprovalID},
		{HeaderLease, &r.Lease}, {HeaderResourceKey, &r.ResourceKey}, {HeaderExpectedVersion, &expected},
		{HeaderLockTTLMs, &ttl}, {HeaderTaintLabels, &taint}, {HeaderFenceToken, &fence},
		{HeaderForkToken, &r.ForkToken},
	} {
		if err := get(f.name, f.dst); err != nil {
			return RequestHeaders{}, err
		}
	}
	if key != "" && alias != "" && key != alias {
		return RequestHeaders{}, fmt.Errorf("%w: %s and %s disagree", ErrInvalidHeader, HeaderKey, HeaderIdempotencyKey)
	}
	r.IdempotencyKey = key
	if r.IdempotencyKey == "" {
		r.IdempotencyKey = alias
	}
	if epoch != "" {
		v, err := strconv.ParseUint(epoch, 10, 64)
		if err != nil || v == 0 {
			return RequestHeaders{}, fmt.Errorf("%w: %s must be a positive integer", ErrInvalidHeader, HeaderEpoch)
		}
		r.Epoch = v
	}
	if expected != "" {
		v, err := strconv.ParseUint(expected, 10, 64)
		if err != nil {
			return RequestHeaders{}, fmt.Errorf("%w: %s must be a non-negative integer", ErrInvalidHeader, HeaderExpectedVersion)
		}
		r.ExpectedVersion = &v
	}
	if ttl != "" {
		ms, err := strconv.ParseInt(ttl, 10, 64)
		if err != nil || ms <= 0 || ms > int64(24*time.Hour/time.Millisecond) {
			return RequestHeaders{}, fmt.Errorf("%w: %s must be a positive integer of at most 24h", ErrInvalidHeader, HeaderLockTTLMs)
		}
		r.LockTTL = time.Duration(ms) * time.Millisecond
	}
	labels, err := ifc.ParseLabelSet(taint)
	if err != nil {
		return RequestHeaders{}, fmt.Errorf("%w: %s: %v", ErrInvalidHeader, HeaderTaintLabels, err)
	}
	r.TaintLabels = labels
	if fence != "" {
		ft, err := ParseFenceToken(fence)
		if err != nil {
			return RequestHeaders{}, err
		}
		r.FenceToken = &ft
	}
	if err := r.Validate(); err != nil {
		return RequestHeaders{}, err
	}
	return r, nil
}

// Apply writes the response headers onto h, including HeaderProtocol.
func (r ResponseHeaders) Apply(h http.Header) error {
	for name, v := range map[string]string{HeaderRunID: r.RunID, HeaderState: r.State, HeaderFenceWarning: r.FenceWarning} {
		if err := checkValue(name, v); err != nil {
			return err
		}
	}
	h.Set(HeaderProtocol, ProtocolVersion)
	setIf(h, HeaderRunID, r.RunID)
	setIf(h, HeaderState, r.State)
	setIf(h, HeaderFenceWarning, r.FenceWarning)
	if r.Deduplicated {
		h.Set(HeaderDeduplicated, "true")
	}
	if r.Reconciled {
		h.Set(HeaderReconciled, "true")
	}
	setIf(h, HeaderTaintLabels, r.TaintLabels.String())
	return nil
}

// ParseResponseHeaders strictly decodes response headers.
func ParseResponseHeaders(h http.Header) (ResponseHeaders, error) {
	var r ResponseHeaders
	if err := CheckProtocol(h); err != nil {
		return r, err
	}
	var dedup, recon, taint string
	for _, f := range []struct {
		name string
		dst  *string
	}{
		{HeaderRunID, &r.RunID}, {HeaderState, &r.State}, {HeaderFenceWarning, &r.FenceWarning},
		{HeaderDeduplicated, &dedup}, {HeaderReconciled, &recon}, {HeaderTaintLabels, &taint},
	} {
		v, err := single(h, f.name)
		if err != nil {
			return ResponseHeaders{}, err
		}
		*f.dst = v
	}
	parseBool := func(name, v string) (bool, error) {
		switch v {
		case "":
			return false, nil
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return false, fmt.Errorf("%w: %s must be true or false", ErrInvalidHeader, name)
	}
	var err error
	if r.Deduplicated, err = parseBool(HeaderDeduplicated, dedup); err != nil {
		return ResponseHeaders{}, err
	}
	if r.Reconciled, err = parseBool(HeaderReconciled, recon); err != nil {
		return ResponseHeaders{}, err
	}
	if r.TaintLabels, err = ifc.ParseLabelSet(taint); err != nil {
		return ResponseHeaders{}, fmt.Errorf("%w: %s: %v", ErrInvalidHeader, HeaderTaintLabels, err)
	}
	return r, nil
}
