// Package protocol defines RFC-006, the harness-agnostic Seigo Effect Wire
// Protocol v1: the HTTP headers any agent harness uses to talk to a Seigo
// server, the portable Ed25519-signed ExecutionReceiptBundle that proves what
// Seigo observed for one effect, and zero-config connection shims for common
// agent harnesses.
package protocol

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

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

	// Seigo -> upstream target.
	HeaderFenceToken = "X-Seigo-Fence-Token" // "<resource>:<epoch>:<version>"

	// Response (Seigo -> harness).
	HeaderRunID        = "X-Seigo-Run-Id"
	HeaderState        = "X-Seigo-State"
	HeaderFenceWarning = "X-Seigo-Fence-Warning"
	HeaderDeduplicated = "X-Seigo-Deduplicated"
	HeaderReconciled   = "X-Seigo-Reconciled"
)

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
}

// String renders "<resource>:<epoch>:<version>".
func (f FenceToken) String() string {
	return fmt.Sprintf("%s:%d:%d", f.ResourceKey, f.Epoch, f.Version)
}

// ParseFenceToken parses the String form. The resource key may itself
// contain ':'; epoch and version are taken from the right.
func ParseFenceToken(s string) (FenceToken, error) {
	s = strings.TrimSpace(s)
	j := strings.LastIndexByte(s, ':')
	if j <= 0 {
		return FenceToken{}, fmt.Errorf("%w: fence token %q", ErrInvalidHeader, s)
	}
	i := strings.LastIndexByte(s[:j], ':')
	if i <= 0 {
		return FenceToken{}, fmt.Errorf("%w: fence token %q", ErrInvalidHeader, s)
	}
	epoch, err1 := strconv.ParseUint(s[i+1:j], 10, 64)
	ver, err2 := strconv.ParseUint(s[j+1:], 10, 64)
	if err1 != nil || err2 != nil {
		return FenceToken{}, fmt.Errorf("%w: fence token %q has non-numeric epoch/version", ErrInvalidHeader, s)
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

func checkProtocol(h http.Header) error {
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
	return nil
}

// ParseRequestHeaders strictly decodes request headers: repeated headers,
// control bytes, malformed numbers, an epoch-less session, conflicting
// idempotency keys and foreign protocol versions are all rejected.
func ParseRequestHeaders(h http.Header) (RequestHeaders, error) {
	var r RequestHeaders
	if err := checkProtocol(h); err != nil {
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
	if err := checkProtocol(h); err != nil {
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
