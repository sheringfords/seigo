package witness

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	intentDomain = "seigo.intent.v1\x00"
	policyDomain = "seigo.policy.v1\x00"
)

var alwaysNotClaimed = []string{
	"that the target did what it reported, beyond the events listed here",
	"that the effect happened exactly once, or that nothing else caused it",
	"anything about the target after the last event",
	"raw arguments or outputs: only their digests are here",
}

// Export makes witnesses of what the store holds. It re-verifies the signed
// events before it signs anything, and takes the outcome only where those
// events support the state of the row, which nobody signs.
type Export struct {
	Identity *proof.Identity
	// EventKeys are more keys that may have signed events, from before the
	// server's key changed.
	EventKeys map[string]ed25519.PublicKey
	Config    *config.Config
	Now       time.Time
}

func (x Export) keys() map[string]ed25519.PublicKey {
	keys := map[string]ed25519.PublicKey{x.Identity.KeyID: x.Identity.PublicKey}
	maps.Copy(keys, x.EventKeys)
	return keys
}

// events re-verifies the signed log of a run or session and returns it without
// summaries, actors and details, which can hold raw data.
func (x Export) events(b proof.Bundle, rename map[string]string) ([]Event, error) {
	if _, err := proof.VerifyBundleWithKeys(b, x.keys()); err != nil {
		return nil, fmt.Errorf("the signed events do not verify: %w", err)
	}
	var out []Event
	for _, e := range b.Events {
		typ := e.EventType
		if to, ok := rename[typ]; ok {
			typ = to
		}
		out = append(out, Event{Type: typ, At: e.TimestampUTC, Detail: map[string]any{
			"source": map[string]any{"schema": "seigo.proof.v1", "type": e.EventType, "seq": e.Seq, "hash": e.EventHash, "key_id": e.KeyID}}})
	}
	return out, nil
}

// Run exports one run. session, if not nil, must be the shadow session whose
// promotion made it.
func (x Export) Run(run store.RunRecord, bundle proof.Bundle, session *shadow.Session) ([]byte, error) {
	if bundle.Run.RunID != run.ID || bundle.Run.IdempotencyKey != run.IdempotencyKey {
		return nil, errors.New("the proof is about another run")
	}
	events, err := x.events(bundle, nil)
	if err != nil {
		return nil, err
	}
	finality, err := outcome(run, bundle.Events)
	if err != nil {
		return nil, err
	}
	args := "sha256:" + run.InputHash
	for _, e := range bundle.Events {
		if h, ok := e.Details["input_hash"].(string); ok && h != run.InputHash {
			return nil, errors.New("the stored inputs are not those that were admitted")
		}
	}
	notClaimed := slices.Clone(alwaysNotClaimed)
	if finality == Failed && !slices.ContainsFunc(events, func(e Event) bool { return e.Type == proof.EventFailed }) {
		notClaimed = append(notClaimed, "why it failed: that is on record, but not among the signed events")
	}
	class, note := x.effectClass(run)
	if note != "" {
		notClaimed = append(notClaimed, note)
	}
	auth := map[string]any{"decision": decision(bundle.Events), "taint": taint(run)}
	if snap, err := admission.DecodeSnapshot(run.SemanticSnapshot); run.SemanticSnapshot != "" && err == nil {
		auth["policy_rev"] = snap.PolicyRev
	} else {
		auth["policy_rev"] = "unrecorded"
		notClaimed = append(notClaimed, "which policy was in force: the run did not record it")
	}
	if auth["policy_digest"], err = Digest(policyDomain, auth["policy_rev"]); err != nil {
		return nil, err
	}
	notClaimed = append(notClaimed, "that taint is complete: it lists the labels that the caller presented")
	if run.Inputs["_seigo_worker"] == "true" {
		notClaimed = append(notClaimed, "that Seigo saw the target answer: the worker that carried it out says so")
	}
	target, tool := "command", run.ActionName // an action of the CLI
	for _, transport := range []string{"http:", "mcp-http:", "mcp:", "effect:"} {
		if rest, ok := strings.CutPrefix(run.ActionName, transport); ok {
			if a, b, ok := strings.Cut(rest, ":"); ok && a != "" && b != "" {
				target, tool = a, b
			}
		}
	}
	subject := map[string]any{
		"kind": "effect", "run_id": run.ID, "tenant": tenantOf(run.TenantID), "action": proof.RedactTextSecrets(run.ActionName),
		"tool": proof.RedactTextSecrets(tool), "target": target, "effect_class": class,
		"idempotency_key": proof.RedactTextSecrets(run.IdempotencyKey), "args_digest": args,
	}
	if run.DispatchGeneration > 0 {
		subject["attempt"] = run.DispatchGeneration
	}
	d := Draft{Subject: subject, Authorization: auth, Finality: finality, Events: events, NotClaimed: notClaimed}
	if session != nil {
		if err := x.checkSession(session); err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(session.Receipt.API, func(c shadow.CallResult) bool { return c.RunID == run.ID }) {
			return nil, fmt.Errorf("run %s is not part of session %s", run.ID, session.ID)
		}
		subject["session_id"] = session.ID
		if d.Evidence, err = sessionEvidence(session); err != nil {
			return nil, err
		}
	}
	return x.issue(d)
}

// Session exports the promotion of a shadow session.
func (x Export) Session(s *shadow.Session) ([]byte, error) {
	if err := x.checkSession(s); err != nil {
		return nil, err
	}
	events, err := x.events(sessionBundle(s, x.Identity.KeyID), map[string]string{"shadow.promoted": "target_reported"})
	if err != nil {
		return nil, err
	}
	verified, err := s.Witness.Digest()
	if err != nil {
		return nil, err
	}
	policy, err := Digest(policyDomain, s.Witness.PolicyRev)
	if err != nil {
		return nil, err
	}
	d := Draft{Finality: Confirmed, Events: events, NotClaimed: append(slices.Clone(alwaysNotClaimed), "that the verify command proves the change correct"),
		Subject: map[string]any{"kind": "promotion", "run_id": s.ID, "session_id": s.ID, "tenant": tenantOf(s.Tenant), "action": "shadow:" + s.App,
			"tool": "seigo.shadow.promote", "target": "shadow:" + s.App, "effect_class": "non_idempotent", "idempotency_key": s.ID, "args_digest": "sha256:" + verified},
		Authorization: map[string]any{"decision": "allow", "policy_rev": s.Witness.PolicyRev, "policy_digest": policy, "taint": []any{}},
	}
	if !s.Receipt.Complete {
		// Code and database moved, but a call was refused.
		d.Finality = Uncertain
		d.NotClaimed = append(d.NotClaimed, "that the promotion is complete: the receipt says that an API call failed")
	}
	if d.Evidence, err = sessionEvidence(s); err != nil {
		return nil, err
	}
	return x.issue(d)
}

func (x Export) issue(d Draft) ([]byte, error) {
	d.IssuedAt = x.Now
	intent := without(d.Subject, "attempt")
	id, err := Digest(intentDomain, intent)
	if err != nil {
		return nil, err
	}
	d.Subject["intent_digest"] = id
	d.Observed, d.Verified = []string{}, []string{}
	for _, e := range d.Events {
		switch e.Type {
		case "independently_verified":
			d.Assurance = "independently_verified"
			d.Verified = append(d.Verified, "independently_verified: the configured check confirmed the effect at "+e.At)
		case "probe_confirmed_committed", "probe_confirmed_absent":
			if d.Assurance != "independently_verified" {
				d.Assurance = "probed"
			}
			d.Verified = append(d.Verified, e.Type+": a read-only probe asked the target at "+e.At)
		default:
			if e.Type == "target_reported" && d.Assurance == "" {
				d.Assurance = "reported"
			}
			d.Observed = append(d.Observed, e.Type+" at "+e.At)
		}
	}
	return Issue(x.Identity.Key(), d)
}

func tenantOf(t string) string {
	if t == "" {
		return "default"
	}
	return t
}

// outcome maps the state of a run to its finality. checkOutcome then holds it
// against the events, whatever the row says.
//
// Since v1.2 a state and its event are written in one transaction, so a row
// without them was changed by something else, or is older than that.
func outcome(run store.RunRecord, events []proof.Event) (string, error) {
	want, finality := []string(nil), ""
	switch run.State {
	case store.StateReported:
		want, finality = []string{proof.EventTargetReported}, Confirmed
	case store.StateVerified:
		want, finality = []string{proof.EventIndependentlyVerified}, Confirmed
	case store.StateFailed:
		want, finality = []string{proof.EventFailed, admission.EventEpochAbandoned}, Failed
	case store.StateUncertain:
		want, finality = []string{proof.EventUncertain}, Uncertain
	case store.StateReconciled:
	default:
		return "", fmt.Errorf("run %s is %s: there is no outcome to export yet", run.ID, run.State)
	}
	if finality != "" {
		last := ""
		for _, e := range events {
			switch e.EventType {
			case proof.EventDispatched, proof.EventTargetReported, proof.EventIndependentlyVerified, proof.EventVerificationFailed,
				proof.EventFailed, proof.EventUncertain, proof.EventReconciled, admission.EventEpochAbandoned:
				last = e.EventType
			}
		}
		if !slices.Contains(want, last) {
			return "", fmt.Errorf("the signed events do not show that run %s is %s: the last word is %q", run.ID, run.State, last)
		}
		return finality, nil
	}
	// The signed events say what it was reconciled as.
	signed := ""
	for _, e := range events {
		switch e.EventType {
		case proof.EventProbeConfirmedCommitted:
			signed = store.DispositionSucceeded
		case proof.EventProbeConfirmedAbsent:
			signed = store.DispositionFailed
		case proof.EventReconciled:
			if d, ok := e.Details["disposition"].(string); ok {
				signed = d
			}
		}
	}
	switch {
	case signed != run.ReconciliationDisposition:
	case signed == store.DispositionSucceeded:
		return ReconciledCommitted, nil
	case signed == store.DispositionFailed:
		return ReconciledAbsent, nil
	}
	return "", fmt.Errorf("the signed events do not show that run %s was reconciled as %q", run.ID, run.ReconciliationDisposition)
}

func decision(events []proof.Event) string {
	out := "deny"
	for _, e := range events {
		switch e.EventType {
		case proof.EventAuthorized, proof.EventApproved:
			out = "allow"
		case proof.EventApprovalRequested:
			out = "approval_required"
		}
	}
	return out
}

func taint(run store.RunRecord) []any {
	var ctx struct {
		Labels string `json:"taint_labels"`
	}
	_ = json.Unmarshal([]byte(run.Inputs["_seigo_ifc_ctx"]), &ctx)
	out := []any{}
	for l := range strings.SplitSeq(ctx.Labels, ",") {
		if l = strings.TrimSpace(l); l != "" && !slices.Contains(out, any(l)) {
			out = append(out, l)
		}
	}
	return out
}

// effectClass finds the class of a run. The run does not record it, so it
// comes from the configuration, which must still be the one of the admission.
func (x Export) effectClass(run store.RunRecord) (class, note string) {
	const unknown = "the effect class: it is not on record, and pivot is the most restrictive"
	var c config.EffectClass
	if name := run.Inputs["_seigo_target"]; name != "" {
		snap, err := admission.DecodeSnapshot(run.SemanticSnapshot)
		target, ok := x.Config.Targets[name]
		if err != nil || !ok || snap.PolicyRev != admission.PolicyRevision(target) {
			return "pivot", unknown
		}
		if tool := run.Inputs["tool"]; run.Inputs["_seigo_is_mcp"] != "" {
			c = target.EffectFor(tool)
		} else {
			c = target.EffectForRequest(run.Inputs["_http_method"], run.Inputs["_http_path"])
		}
	} else if act, ok := x.Config.Actions[run.ActionName]; ok {
		c, note = act.EffectClass(), "the effect class at the time of the run: it is that of the configuration at export"
	} else {
		return "pivot", unknown
	}
	switch c {
	case config.EffectReadOnly, config.EffectIdempotent, config.EffectPivot:
		return string(c), note
	}
	return "non_idempotent", note
}

func sessionBundle(s *shadow.Session, keyID string) proof.Bundle {
	b := proof.Bundle{SchemaVersion: proof.SchemaVersion, KeyID: keyID, Events: s.Events,
		Run: proof.RunSummary{RunID: s.ID, ActionName: "shadow:" + s.App, IdempotencyKey: s.ID}}
	if n := len(s.Events); n > 0 {
		b.RootHash = s.Events[n-1].EventHash
	}
	return b
}

// checkSession accepts only a session that reached production, with a receipt
// and a witness of this server that fit it, and a log that names the receipt.
func (x Export) checkSession(s *shadow.Session) error {
	if s.State != shadow.StatePromoted && s.State != shadow.StatePartial {
		return fmt.Errorf("session %s is %s: nothing was promoted", s.ID, s.State)
	}
	if err := s.CheckReceipt(x.Identity.PublicKey); err != nil {
		return err
	}
	if _, err := x.events(sessionBundle(s, x.Identity.KeyID), nil); err != nil {
		return err
	}
	d, err := s.Receipt.Digest()
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(s.Events, func(e proof.Event) bool {
		return e.EventType == "shadow.promoted" && e.Details["receipt_digest"] == d
	}) {
		return errors.New("the signed events do not name the session's receipt")
	}
	return nil
}

func sessionEvidence(s *shadow.Session) ([]any, error) {
	verified, err1 := s.Witness.Digest()
	receipt, err2 := s.Receipt.Digest()
	verdict := "complete"
	if !s.Receipt.Complete {
		verdict = "partial"
	}
	entry := func(kind, verdict, digest string) any {
		return map[string]any{"kind": kind, "verdict": verdict, "artifact_digest": "sha256:" + digest, "at": s.Receipt.PromotedAt}
	}
	mod, err3 := modProof(s)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	out := []any{entry("seigo.shadow-witness", "passed", verified), entry("seigo.shadow-receipt", verdict, receipt)}
	if mod != nil {
		out = append(out, mod)
	}
	return out, nil
}
