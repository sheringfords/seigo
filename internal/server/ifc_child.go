package server

// Child scopes with a credential of their own (APPA), and the labels of what
// Seigo hands out.

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

func bearerToken(r *http.Request) string {
	tok, ok := strings.CutPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(tok)
}

// actor names who made a request, for keys and caches: the principal, or one
// child scope of it. A child and its parent never share an entry.
func (p authPrincipal) actor() string {
	if p.Child == "" {
		return p.Principal
	}
	return p.Principal + "#" + p.Child
}

// identifyChild authenticates the credential of a child scope. The child acts
// for the scope's principal as an agent, whatever the principal's own role is,
// and only as long as the principal itself could still authenticate.
func (s *Server) identifyChild(ctx context.Context, token string, mesh *MeshIdentity) (authPrincipal, bool) {
	c, err := s.ifcScopes.ByToken(ctx, token)
	if err != nil {
		return authPrincipal{}, false
	}
	enforced := s.auth.Enabled() || mesh != nil
	if enforced != c.Attested {
		return authPrincipal{}, false
	}
	if enforced && !s.auth.hasToken(c.Principal) && (mesh == nil || mesh.WorkloadID != c.Principal) {
		return authPrincipal{}, false
	}
	return authPrincipal{Role: RoleAgent, Principal: c.Principal, Enforced: enforced, Child: c.ID}, true
}

// hasToken reports whether a configured bearer token belongs to principal.
func (a AuthConfig) hasToken(principal string) bool {
	for fallback, tokens := range map[string]map[string]string{RoleAgent: a.AgentTokens, RoleOperator: a.OperatorTokens} {
		for _, name := range tokens {
			if name == "" {
				name = fallback
			}
			if subtle.ConstantTimeCompare([]byte(name), []byte(principal)) == 1 {
				return true
			}
		}
	}
	return false
}

// childForbiddenHeaders name things that a child would share with its parent or
// its siblings: resources, sessions, sagas, leases, approvals and intents. Each
// is a place where the child could leave a message that no label and no budget
// covers, or spend what is not its own. The URL of a callback leaves Seigo.
var childForbiddenHeaders = []string{
	"X-Seigo-Resource-Key", "X-Seigo-Expected-Version", "X-Seigo-Lock-TTL-Ms",
	"X-Seigo-Session-Id", "X-Seigo-Epoch", "X-Seigo-Branch-Id",
	"X-Seigo-Tx-Id", "X-Seigo-Parent-Run-Id", "X-Seigo-Lease", "X-Seigo-Approval-Id",
	"X-Seigo-Git-Intent", "X-Seigo-Git-Lease-Id", HeaderBusinessIntent,
	protocol.HeaderCallbackURL,
}

// confineChild lets the credential of a child scope do what a child does: call
// targets under its own labels, report what it saw, and exit. Everything else
// belongs to the parent, and most of it would be a way to change what the
// parent sees. It writes the refusal and returns false.
func confineChild(w http.ResponseWriter, r *http.Request, p authPrincipal) bool {
	own := "/v1/ifc/scopes/" + p.Child
	clean, allowed := path.Clean(r.URL.Path), false
	for _, prefix := range []string{"/proxy/", "/mcp/"} {
		allowed = allowed || strings.HasPrefix(r.URL.Path, prefix) && strings.HasPrefix(clean, prefix)
	}
	if !allowed && r.URL.Path != own+"/taint" && r.URL.Path != own+"/exit" {
		ifcDeny(w, "child_scope_forbidden", "the credential of a child scope may call targets, and taint and exit its own scope")
		return false
	}
	if named := strings.TrimSpace(r.Header.Get(HeaderIFCScope)); named != "" && named != p.Child {
		ifcDeny(w, "child_scope_forbidden", "the credential belongs to another scope")
		return false
	}
	for _, h := range childForbiddenHeaders {
		if len(r.Header.Values(h)) > 0 {
			ifcDeny(w, "child_scope_forbidden", "a child scope may not send "+h+": it reaches out of the scope")
			return false
		}
	}
	r.Header.Set(HeaderIFCScope, p.Child)
	return true
}

// scopeQuarantiner is the automatic quarantine of a child scope: the child is
// retired. Its parent did nothing, and quarantining it would let the child
// choose when that happens.
type scopeQuarantiner struct {
	s   *Server
	ctx context.Context
	p   authPrincipal
}

func (q scopeQuarantiner) Quarantine(string, string) (*airlock.QuarantineReport, error) {
	return &airlock.QuarantineReport{}, q.s.ifcScopes.Refuse(q.ctx, q.p.Principal, q.p.Child)
}

// labelVocabulary collects the registered labels of a configuration: ifc_labels
// and every label that a target's ifc block names.
func labelVocabulary(cfg *config.Config) (ifc.Vocabulary, error) {
	var names []string
	add := func(where string, labels []string) error {
		for _, l := range labels {
			if err := ifc.Label(strings.TrimSpace(l)).Validate(); err != nil {
				return fmt.Errorf("%s: %w", where, err)
			}
		}
		names = append(names, labels...)
		return nil
	}
	if cfg != nil {
		if err := add("ifc_labels", cfg.IFCLabels); err != nil {
			return ifc.Vocabulary{}, err
		}
		for name, t := range cfg.Targets {
			if t.IFC == nil {
				continue
			}
			if err := add(fmt.Sprintf("ifc labels of target %q", name), slices.Concat(t.IFC.AllowedLabels, t.IFC.BlockedLabels, t.IFC.OutputLabels)); err != nil {
				return ifc.Vocabulary{}, err
			}
		}
	}
	return ifc.NewVocabulary(names...)
}

// CheckLabels refuses a configuration with a label that is not one. Package
// config does not know labels, so whoever starts a server asks here.
func CheckLabels(cfg *config.Config) error {
	_, err := labelVocabulary(cfg)
	return err
}

// parseLabels reads the labels a caller sent. They must be registered.
func (s *Server) parseLabels(raw ...string) (ifc.LabelSet, error) {
	var out ifc.LabelSet
	for _, v := range raw {
		ls, err := ifc.ParseLabelSet(v)
		if err != nil {
			return ifc.LabelSet{}, err
		}
		out = out.Join(ls)
	}
	return out, s.ifcLabels.Check(out)
}

// outputLabels are the labels of everything target answers.
func outputLabels(target config.TargetConfig) (ifc.LabelSet, error) {
	if target.IFC == nil {
		return ifc.LabelSet{}, nil
	}
	return ifc.ParseLabelSet(strings.Join(target.IFC.OutputLabels, ","))
}

// recordRunOutput puts the labels of target on the context that run was
// admitted under. It runs as soon as the target may have answered: an answer
// that is kept is read later, by a retry or in the run, and a crash in between
// can only taint too much.
func (s *Server) recordRunOutput(ctx context.Context, run store.RunRecord, target config.TargetConfig) error {
	labels, err := outputLabels(target)
	if err != nil || labels.IsEmpty() || s.ifcTracker == nil {
		return err
	}
	var adm ifcAdmission
	if raw, ok := run.Inputs[inputIFCContext]; ok {
		if err := json.Unmarshal([]byte(raw), &adm); err != nil {
			return fmt.Errorf("the run's admitted IFC context cannot be read: %w", err)
		}
	}
	p := authPrincipal{Principal: adm.Principal}
	if p.Principal == "" {
		p.Principal = run.Inputs["_seigo_submitter"]
	}
	if adm.Child {
		p.Child = adm.ScopeID
	}
	return s.recordOutput(ctx, p, adm.Session, "run:"+run.ID, labels)
}

// recordRunRead is recordRunOutput for a caller that is about to be shown the
// stored answer of run.
func (s *Server) recordRunRead(ctx context.Context, p authPrincipal, session string, run store.RunRecord) error {
	if s.ifcTracker == nil || s.cfg == nil {
		return nil
	}
	switch {
	case run.TargetOutput != "", run.State == store.StateUncertain, run.State == store.StateReconciled:
	default:
		return nil // the target has said nothing
	}
	labels, err := outputLabels(s.cfg.Targets[run.Inputs["_seigo_target"]])
	if err != nil || labels.IsEmpty() {
		return err
	}
	return s.recordOutput(ctx, p, session, "run:"+run.ID, labels)
}

// recordOutput taints whoever reads labelled output: the child scope alone, or
// the principal and its session. Without a session that Seigo issued, the
// principal's taint covers all of them.
func (s *Server) recordOutput(ctx context.Context, p authPrincipal, session, source string, labels ifc.LabelSet) error {
	if p.Child != "" {
		_, err := s.ifcScopes.Observe(ctx, p.Principal, p.Child, source, labels)
		return err
	}
	if session != "" {
		_, err := s.ifcTracker.RecordObservation(ctx, ifc.SessionRef{Principal: p.Principal, SessionID: session}, source, labels)
		if !errors.Is(err, ifc.ErrUnknownSession) {
			return err
		}
	}
	_, err := s.ifcTracker.TaintPrincipal(ctx, p.Principal, source, labels)
	return err
}

// withholdOutput answers in place of output whose labels could not be recorded.
// The run keeps the answer, and reading it later records them again.
func (s *Server) withholdOutput(w http.ResponseWriter, run store.RunRecord, err error) {
	s.warnf("ifc: the answer of run %s is withheld, its labels were not recorded: %v", run.ID, err)
	writeJSON(w, http.StatusInternalServerError, map[string]any{
		"error": "ifc_taint_persist_failed", "run_id": run.ID, "state": run.State,
		"detail": "the call is settled, but the labels of its answer could not be recorded; repeat the request to read it",
	})
}
