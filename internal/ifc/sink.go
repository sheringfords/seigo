package ifc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/proof"
)

// SinkClass categorizes where data goes when it leaves a tool call.
type SinkClass string

const (
	// External sink classes: data crossing these leaves Seigo's trust boundary.
	SinkExternalHTTP SinkClass = "external_http"
	SinkEmail        SinkClass = "email"
	SinkGitPush      SinkClass = "git_push"
	SinkWebhook      SinkClass = "webhook"
	SinkMessaging    SinkClass = "messaging"
	SinkFileUpload   SinkClass = "file_upload"

	// Internal sink classes: data stays inside the trust boundary.
	SinkInternal SinkClass = "internal"
	SinkMemory   SinkClass = "memory"
	SinkLocalLog SinkClass = "local_log"
)

// ErrExfiltrationBlocked is the sentinel wrapped by every *ExfiltrationError.
var ErrExfiltrationBlocked = errors.New("ifc: exfiltration blocked by information flow policy")

// ErrInvalidSink is returned for a blank sink name.
var ErrInvalidSink = errors.New("ifc: invalid sink")

// ExfiltrationError describes a blocked flow. It never contains the payload
// itself, only its SHA-256 digest, so it is safe to log and sign into events.
type ExfiltrationError struct {
	Sink          string                    `json:"sink"`
	Class         SinkClass                 `json:"sink_class"`
	DataLabels    LabelSet                  `json:"data_labels"`
	Offending     LabelSet                  `json:"offending_labels"`
	PayloadSHA256 string                    `json:"payload_sha256,omitempty"`
	ContentScan   bool                      `json:"content_scan_hit,omitempty"`
	Scope         *Scope                    `json:"scope,omitempty"`
	AgentID       string                    `json:"agent_id,omitempty"`
	Quarantine    *airlock.QuarantineReport `json:"quarantine,omitempty"`
	QuarantineErr string                    `json:"quarantine_error,omitempty"`
}

func (e *ExfiltrationError) Error() string {
	msg := fmt.Sprintf("%v: labels [%s] may not flow to %s sink %q", ErrExfiltrationBlocked, e.Offending, e.Class, e.Sink)
	if e.ContentScan {
		msg += " (payload content scan detected secret material)"
	}
	if e.Quarantine != nil {
		msg += fmt.Sprintf("; auto-quarantined %q", e.Quarantine.Target)
	}
	if e.QuarantineErr != "" {
		msg += "; auto-quarantine failed: " + e.QuarantineErr
	}
	return msg
}

func (e *ExfiltrationError) Unwrap() error { return ErrExfiltrationBlocked }

// SinkPolicy is a fail-closed exfiltration guard.
//
// A sink class is internal only if listed in InternalClasses (default:
// internal, memory, local_log); every other class, including unknown ones, is
// treated as external. Data may reach an external sink only if none of its
// labels is blocked, or each blocked label is explicitly allowed for that
// sink name (AllowSink) or sink class (AllowClass).
//
// Blocked labels are: every confidentiality label (secret, secret:*), every
// integrity-lowering label (untrusted_web, untrusted_tool_output,
// untrusted:*), and any label in BlockedLabels (for custom domain labels).
//
// The zero SinkPolicy is valid and applies the defaults.
type SinkPolicy struct {
	// InternalClasses overrides the default set of internal sink classes.
	InternalClasses []SinkClass
	// BlockedLabels adds custom labels (for example domain:pii) to the
	// blocked set for external sinks.
	BlockedLabels []Label
	// AllowSink explicitly permits labels for an exact sink name.
	AllowSink map[string][]Label
	// AllowClass explicitly permits labels for every sink of a class. It
	// cannot permit confidentiality labels; secrets require a per-sink allow.
	AllowClass map[SinkClass][]Label
	// DisableContentScan turns off the payload heuristic that treats payloads
	// containing credential-shaped text as LabelSecret.
	DisableContentScan bool
}

var defaultInternal = []SinkClass{SinkInternal, SinkMemory, SinkLocalLog}

// IsExternal reports whether class is treated as external (fail-closed: any
// class not explicitly internal is external).
func (p *SinkPolicy) IsExternal(class SinkClass) bool {
	internal := defaultInternal
	if p != nil && p.InternalClasses != nil {
		internal = p.InternalClasses
	}
	return !slices.Contains(internal, class)
}

func (p *SinkPolicy) blocked(l Label) bool {
	if l.IsConfidential() || l.IsUntrusted() {
		return true
	}
	return p != nil && slices.Contains(p.BlockedLabels, l)
}

func (p *SinkPolicy) allowed(sink string, class SinkClass, l Label) bool {
	if p == nil {
		return false
	}
	if slices.Contains(p.AllowSink[sink], l) {
		return true
	}
	if l.IsConfidential() {
		return false
	}
	return slices.Contains(p.AllowClass[class], l)
}

// PayloadSHA256 returns the hex SHA-256 digest of payload ("" for nil).
func PayloadSHA256(payload []byte) string {
	if payload == nil {
		return ""
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// ContainsSecretMaterial reports whether payload contains credential-shaped
// text recognized by Seigo's proof redactor (bearer tokens, API keys, private
// keys, password assignments, ...).
func ContainsSecretMaterial(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	s := string(payload)
	return proof.RedactTextSecrets(s) != s
}

// CheckSink decides whether data labelled dataLabels (with optional raw
// payload) may flow to sinkName of class sinkClass. It returns nil when the
// flow is allowed and an *ExfiltrationError (wrapping ErrExfiltrationBlocked)
// otherwise.
func (p *SinkPolicy) CheckSink(sinkName string, sinkClass SinkClass, dataLabels LabelSet, payload []byte) error {
	sinkName = strings.TrimSpace(sinkName)
	if sinkName == "" {
		return fmt.Errorf("%w: sink name is required", ErrInvalidSink)
	}
	if sinkClass == "" {
		// An unclassified sink is assumed external (fail closed).
		sinkClass = SinkClass("unclassified")
	}
	if !p.IsExternal(sinkClass) {
		return nil
	}
	labels := dataLabels
	scanHit := false
	if (p == nil || !p.DisableContentScan) && ContainsSecretMaterial(payload) {
		scanHit = true
		labels = labels.Join(MustLabelSet(LabelSecret))
	}
	var offending []Label
	for _, l := range labels.labels {
		if p.blocked(l) && !p.allowed(sinkName, sinkClass, l) {
			offending = append(offending, l)
		}
	}
	if len(offending) == 0 {
		return nil
	}
	return &ExfiltrationError{
		Sink:          sinkName,
		Class:         sinkClass,
		DataLabels:    labels,
		Offending:     canonical(offending),
		PayloadSHA256: PayloadSHA256(payload),
		ContentScan:   scanHit && slices.Contains(offending, LabelSecret),
	}
}

// Quarantiner is the subset of *airlock.Airlock used for auto-quarantine.
type Quarantiner interface {
	Quarantine(target, reason string) (*airlock.QuarantineReport, error)
}

var _ Quarantiner = (*airlock.Airlock)(nil)

// FlowRequest is one attempted flow of tool-call data to a sink.
type FlowRequest struct {
	Scope   Scope
	AgentID string
	Sink    string
	Class   SinkClass
	// Labels are the labels the caller already knows the data carries; the
	// Guard joins in the Tracker's effective labels for Scope.
	Labels  LabelSet
	Payload []byte
}

// Guard couples a SinkPolicy with a Tracker and an optional auto-quarantine
// hook. A blocked flow quarantines the offending agent (or, if no agent ID is
// known, the run) through the Airlock, fencing its downstream provenance
// subgraph.
type Guard struct {
	Policy      *SinkPolicy
	Tracker     *Tracker
	Quarantiner Quarantiner
	// OnBlock, if set, is called synchronously for every blocked flow after
	// any auto-quarantine attempt.
	OnBlock func(ctx context.Context, e *ExfiltrationError)

	mu      sync.Mutex
	blocked int
}

// Blocked returns how many flows this Guard has blocked.
func (g *Guard) Blocked() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blocked
}

// CheckFlow enforces the policy for req. Taint lookups that fail are treated
// as maximally tainted (the flow is blocked) rather than as clean.
func (g *Guard) CheckFlow(ctx context.Context, req FlowRequest) error {
	labels := req.Labels
	var trackerErr error
	if g.Tracker != nil {
		eff, err := g.Tracker.EffectiveLabels(ctx, req.Scope)
		if err != nil {
			trackerErr = err
			labels = labels.Join(MustLabelSet(LabelSecret, LabelUntrustedToolOutput))
		} else {
			labels = labels.Join(eff)
		}
	}
	err := g.Policy.CheckSink(req.Sink, req.Class, labels, req.Payload)
	if err == nil {
		return nil
	}
	var xe *ExfiltrationError
	if !errors.As(err, &xe) {
		return err
	}
	scope := req.Scope
	xe.Scope = &scope
	xe.AgentID = strings.TrimSpace(req.AgentID)

	g.mu.Lock()
	g.blocked++
	g.mu.Unlock()

	if g.Quarantiner != nil {
		target := xe.AgentID
		if target == "" {
			target = strings.TrimSpace(req.Scope.RunID)
		}
		if target != "" {
			reason := fmt.Sprintf("ifc: blocked flow of [%s] to %s sink %q", xe.Offending, xe.Class, xe.Sink)
			rep, qErr := g.Quarantiner.Quarantine(target, reason)
			if qErr != nil {
				xe.QuarantineErr = qErr.Error()
			} else {
				xe.Quarantine = rep
			}
		}
	}
	if g.OnBlock != nil {
		g.OnBlock(ctx, xe)
	}
	if trackerErr != nil {
		return fmt.Errorf("%w (taint lookup failed, assumed tainted: %v)", xe, trackerErr)
	}
	return xe
}
