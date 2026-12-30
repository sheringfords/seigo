package ifc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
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
	// SinkUnclassified is assigned to sinks with no ifc: configuration; it
	// is external (fail closed).
	SinkUnclassified SinkClass = "unclassified"

	// Internal sink classes: data stays inside the trust boundary.
	SinkInternal SinkClass = "internal"
	SinkMemory   SinkClass = "memory"
	SinkLocalLog SinkClass = "local_log"
)

// ErrExfiltrationBlocked is the sentinel wrapped by every *ExfiltrationError.
var ErrExfiltrationBlocked = errors.New("ifc: exfiltration blocked by information flow policy")

// ErrInvalidSink is returned for a blank sink name.
var ErrInvalidSink = errors.New("ifc: invalid sink")

// SinkRegistry maps configured sink names (for example target names from the
// ifc: config section) to their classes.
type SinkRegistry map[string]SinkClass

// Classify returns the configured class of sink, or SinkUnclassified (an
// external class) when the sink has no configuration: a missing ifc: entry
// can never make a sink internal.
func (r SinkRegistry) Classify(sink string) SinkClass {
	if c, ok := r[strings.TrimSpace(sink)]; ok && c != "" {
		return c
	}
	return SinkUnclassified
}

// ExfiltrationError describes a blocked flow. It never contains the payload
// itself, only its SHA-256 digest, so it is safe to log and sign into events.
type ExfiltrationError struct {
	Sink          string                    `json:"sink"`
	Class         SinkClass                 `json:"sink_class"`
	DataLabels    LabelSet                  `json:"data_labels"`
	Offending     LabelSet                  `json:"offending_labels"`
	PayloadSHA256 string                    `json:"payload_sha256,omitempty"`
	ContentScan   bool                      `json:"content_scan_hit,omitempty"`
	CovertChannel string                    `json:"covert_channel,omitempty"`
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
	if e.CovertChannel != "" {
		msg += fmt.Sprintf(" (secret material in covert channel %q)", e.CovertChannel)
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
// internal, memory, local_log); every other class, including unknown and
// unclassified ones, is external. Data may reach an external sink only if
// none of its labels is blocked, or each blocked label is explicitly allowed
// for that sink name (AllowSink) or sink class (AllowClass).
//
// Blocked labels are: every confidentiality label (secret, secret:*), every
// integrity-lowering label (untrusted_web, untrusted_tool_output,
// untrusted:*), and any label in BlockedLabels (for custom domain labels).
//
// The zero SinkPolicy is valid and applies the defaults. Derive narrower
// policies with Attenuate.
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
	// containing credential-shaped text as LabelSecret. Covert channels are
	// always scanned.
	DisableContentScan bool
	// FineGrained permits per-argument labelling (FlowRequest.ArgumentLabels)
	// instead of whole-context taint. It is a top-level grant, never a
	// caveat: it relaxes the default, so Attenuate can only clear it.
	FineGrained bool
}

var defaultInternal = []SinkClass{SinkInternal, SinkMemory, SinkLocalLog}

func (p *SinkPolicy) internalClasses() []SinkClass {
	if p != nil && p.InternalClasses != nil {
		return p.InternalClasses
	}
	return defaultInternal
}

// IsExternal reports whether class is treated as external (fail-closed: any
// class not explicitly internal is external).
func (p *SinkPolicy) IsExternal(class SinkClass) bool {
	return !slices.Contains(p.internalClasses(), class)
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

func intersect(a, b []Label) []Label {
	var out []Label
	for _, l := range a {
		if slices.Contains(b, l) && !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// Attenuate returns the policy obtained by applying child's restrictions to
// p. The result is never more permissive than p: internal classes and allows
// are intersected, blocked labels are unioned, and the FineGrained grant and
// DisableContentScan survive only if both policies set them. A nil child
// returns a copy of p.
func (p *SinkPolicy) Attenuate(child *SinkPolicy) *SinkPolicy {
	if p == nil {
		p = &SinkPolicy{}
	}
	if child == nil {
		cp := *p
		cp.InternalClasses = slices.Clone(p.InternalClasses)
		cp.BlockedLabels = slices.Clone(p.BlockedLabels)
		cp.AllowSink = maps.Clone(p.AllowSink)
		cp.AllowClass = maps.Clone(p.AllowClass)
		return &cp
	}
	out := &SinkPolicy{
		FineGrained:        p.FineGrained && child.FineGrained,
		DisableContentScan: p.DisableContentScan && child.DisableContentScan,
		AllowSink:          map[string][]Label{},
		AllowClass:         map[SinkClass][]Label{},
	}
	out.InternalClasses = []SinkClass{}
	for _, c := range p.internalClasses() {
		if slices.Contains(child.internalClasses(), c) {
			out.InternalClasses = append(out.InternalClasses, c)
		}
	}
	out.BlockedLabels = slices.Clone(p.BlockedLabels)
	for _, l := range child.BlockedLabels {
		if !slices.Contains(out.BlockedLabels, l) {
			out.BlockedLabels = append(out.BlockedLabels, l)
		}
	}
	for s, ls := range p.AllowSink {
		if both := intersect(ls, child.AllowSink[s]); len(both) > 0 {
			out.AllowSink[s] = both
		}
	}
	for c, ls := range p.AllowClass {
		if both := intersect(ls, child.AllowClass[c]); len(both) > 0 {
			out.AllowClass[c] = both
		}
	}
	return out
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
// text recognized by Seigo's proof redactor (bearer tokens, secret-bearing URL
// parameters, URL credentials, ...).
func ContainsSecretMaterial(payload []byte) bool {
	if len(payload) == 0 {
		return false
	}
	s := string(payload)
	return proof.RedactTextSecrets(s) != s
}

func normalizeSink(sinkName string, sinkClass SinkClass) (string, SinkClass, error) {
	sinkName = strings.TrimSpace(sinkName)
	if sinkName == "" {
		return "", "", fmt.Errorf("%w: sink name is required", ErrInvalidSink)
	}
	if sinkClass == "" {
		sinkClass = SinkUnclassified
	}
	return sinkName, sinkClass, nil
}

func (p *SinkPolicy) offending(sink string, class SinkClass, labels LabelSet) []Label {
	if !p.IsExternal(class) {
		return nil
	}
	var out []Label
	for _, l := range labels.labels {
		if p.blocked(l) && !p.allowed(sink, class, l) {
			out = append(out, l)
		}
	}
	return out
}

// CheckSink decides whether data labelled dataLabels (with optional raw
// payload) may flow to sinkName of class sinkClass. It returns nil when the
// flow is allowed and an *ExfiltrationError (wrapping ErrExfiltrationBlocked)
// otherwise. An empty class is treated as SinkUnclassified (external).
func (p *SinkPolicy) CheckSink(sinkName string, sinkClass SinkClass, dataLabels LabelSet, payload []byte) error {
	sinkName, sinkClass, err := normalizeSink(sinkName, sinkClass)
	if err != nil {
		return err
	}
	labels := dataLabels
	scanHit := false
	if (p == nil || !p.DisableContentScan) && ContainsSecretMaterial(payload) {
		scanHit = true
		labels = labels.Join(MustLabelSet(LabelSecret))
	}
	off := p.offending(sinkName, sinkClass, labels)
	if len(off) == 0 {
		return nil
	}
	return &ExfiltrationError{
		Sink:          sinkName,
		Class:         sinkClass,
		DataLabels:    labels,
		Offending:     canonical(off),
		PayloadSHA256: PayloadSHA256(payload),
		ContentScan:   scanHit && slices.Contains(off, LabelSecret),
	}
}

// Quarantiner is the subset of *airlock.Airlock used for auto-quarantine.
type Quarantiner interface {
	Quarantine(ctx context.Context, target, reason string) (*airlock.QuarantineReport, error)
}

var _ Quarantiner = (*airlock.Airlock)(nil)

// CovertChannels are agent-chosen strings that travel to the sink alongside
// the payload and can smuggle data even when the payload is clean.
type CovertChannels struct {
	IdempotencyKey string
	Path           string
	Query          string
	ToolName       string
	ResourceKey    string
}

func (c CovertChannels) each(fn func(name, value string) bool) {
	for _, kv := range [][2]string{
		{"idempotency_key", c.IdempotencyKey}, {"path", c.Path}, {"query", c.Query},
		{"tool_name", c.ToolName}, {"resource_key", c.ResourceKey},
	} {
		if kv[1] != "" && !fn(kv[0], kv[1]) {
			return
		}
	}
}

// FlowRequest is one attempted flow of tool-call data to a sink.
type FlowRequest struct {
	Scope   Scope
	AgentID string
	Sink    string
	Class   SinkClass
	// Labels are labels the caller already knows the data carries.
	Labels  LabelSet
	Payload []byte
	// Channels are scanned for credential-shaped text and registered secret
	// fingerprints; a hit is never declassifiable.
	Channels CovertChannels
	// FineGrained requests per-argument labelling; it takes effect only if
	// the policy grants SinkPolicy.FineGrained. Arguments are then labelled
	// by ArgumentLabels (pointer -> labels); any argument not covered keeps
	// the full context taint.
	FineGrained    bool
	Arguments      json.RawMessage
	ArgumentLabels map[string]LabelSet
}

// Guard couples a SinkPolicy with a Tracker and an optional auto-quarantine
// hook. A blocked flow quarantines the offending agent (or principal, or
// run) through the Airlock, fencing its downstream provenance subgraph.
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

var maxTaint = MustLabelSet(LabelSecret, LabelUntrustedToolOutput)

// CheckFlow enforces the policy for req, fail closed:
//
//   - The data's labels are req.Labels joined with the Tracker's effective
//     labels for req.Scope (principal ⊔ session ⊔ call, plus
//     LabelUnattestedHarness for unattested harnesses). In granted
//     fine-grained mode, the per-argument labels replace the context taint
//     for covered arguments only.
//   - The payload and every covert channel are scanned for credential-shaped
//     text and registered secret fingerprints.
//   - Blocked labels on the payload may be released only by a matching
//     Declassification bound to (principal, run, label, payload SHA-256);
//     covert-channel hits are never declassifiable.
//   - Unknown sessions, taint lookup failures and malformed argument labels
//     are treated as maximally tainted.
func (g *Guard) CheckFlow(ctx context.Context, req FlowRequest) error {
	sink, class, err := normalizeSink(req.Sink, req.Class)
	if err != nil {
		return err
	}
	var faults []error
	baseline := LabelSet{}
	if !req.Scope.Attested {
		baseline = MustLabelSet(LabelUnattestedHarness)
	}
	ctxLabels := baseline
	if g.Tracker != nil {
		eff, err := g.Tracker.EffectiveLabels(ctx, req.Scope)
		if err != nil {
			faults = append(faults, fmt.Errorf("taint lookup failed, assumed tainted: %w", err))
			eff = maxTaint
		}
		ctxLabels = ctxLabels.Join(eff)
	}
	data := req.Labels.Join(baseline)
	if g.Policy != nil && g.Policy.FineGrained && req.FineGrained {
		argLabels, err := ArgumentLabels(req.Arguments, req.ArgumentLabels, ctxLabels)
		if err != nil {
			faults = append(faults, err)
			argLabels = ctxLabels.Join(maxTaint)
		}
		data = data.Join(argLabels)
	} else {
		data = data.Join(ctxLabels)
	}

	var fps []string
	if g.Tracker != nil && strings.TrimSpace(req.Scope.Principal) != "" {
		got, err := g.Tracker.secretFingerprints(ctx, req.Scope.Principal)
		if err != nil {
			faults = append(faults, err)
			data = data.Join(maxTaint)
		}
		fps = got
	}
	scanHit := false
	if g.Policy == nil || !g.Policy.DisableContentScan {
		scanHit = ContainsSecretMaterial(req.Payload)
	}
	if containsFingerprint(string(req.Payload), fps) {
		scanHit = true
	}
	if scanHit {
		data = data.Join(MustLabelSet(LabelSecret))
	}
	off := g.Policy.offending(sink, class, data)

	// Declassification releases payload labels for this exact value only.
	payloadHash := PayloadSHA256(req.Payload)
	if len(off) > 0 && g.Tracker != nil && payloadHash != "" {
		kept := off[:0:0]
		for _, l := range off {
			ok, err := g.Tracker.declassified(ctx, req.Scope.Principal, req.Scope.RunID, l, payloadHash)
			if err != nil {
				faults = append(faults, err)
			}
			if err != nil || !ok {
				kept = append(kept, l)
			}
		}
		off = kept
	}

	covert := ""
	req.Channels.each(func(name, value string) bool {
		if ContainsSecretMaterial([]byte(value)) || containsFingerprint(value, fps) {
			covert = name
			return false
		}
		return true
	})
	if covert != "" {
		chOff := g.Policy.offending(sink, class, MustLabelSet(LabelSecret))
		off = append(off, chOff...)
		data = data.Join(MustLabelSet(LabelSecret))
	}
	if len(off) == 0 {
		return nil
	}

	xe := &ExfiltrationError{
		Sink:          sink,
		Class:         class,
		DataLabels:    data,
		Offending:     canonical(off),
		PayloadSHA256: payloadHash,
		ContentScan:   scanHit,
		CovertChannel: covert,
		AgentID:       strings.TrimSpace(req.AgentID),
	}
	scope := req.Scope
	xe.Scope = &scope

	g.mu.Lock()
	g.blocked++
	g.mu.Unlock()

	if g.Quarantiner != nil {
		target := xe.AgentID
		for _, t := range []string{req.Scope.Principal, req.Scope.RunID} {
			if target == "" {
				target = strings.TrimSpace(t)
			}
		}
		if target != "" {
			reason := fmt.Sprintf("ifc: blocked flow of [%s] to %s sink %q", xe.Offending, xe.Class, xe.Sink)
			// Also when the caller has gone, or it could escape by hanging up.
			write, cancel := store.Detached(ctx)
			rep, qErr := g.Quarantiner.Quarantine(write, target, reason)
			cancel()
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
	if len(faults) > 0 {
		return fmt.Errorf("%w: %w", xe, errors.Join(faults...))
	}
	return xe
}
