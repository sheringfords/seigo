package shadow

import (
	"context"
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/evidence"
)

func subject(s *Session) (evidence.Subject, error) {
	d, err := s.Witness.Digest()
	return evidence.Subject{App: s.App, SessionID: s.ID, WitnessDigest: d}, err
}

// SubmitEvidence stores the bundle of an external test engine for a verified
// session. Whoever may see the session may bring it: the engine's signature
// counts, not the messenger.
func (m *Manager) SubmitEvidence(ctx context.Context, c Caller, id string, b evidence.Bundle) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if err := m.Admit(ctx, c.Principal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	app, err := m.app(s.App, s.Tenant)
	if err != nil {
		return nil, err
	}
	req, err := requirement(app, b.Name)
	if err != nil {
		return nil, err
	}
	d, err := b.Digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	out, err := m.update(ctx, id, "", func(cur *Session) error {
		if m.busy(cur) {
			return ErrBusy
		}
		if cur.State != StateVerified || cur.Witness == nil {
			return fmt.Errorf("%w (it is %s; verify first, evidence is about the witness)", ErrState, cur.State)
		}
		about, err := subject(cur)
		if err != nil {
			return err
		}
		if err := req.Verify(b, about, m.Now()); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if old, ok := cur.Evidence[b.Name]; ok && old.Subject == b.Subject {
			if have, err := old.Digest(); err == nil && have == d {
				return nil
			}
			// Otherwise a flaky candidate only needs patience.
			if old.Verdict == evidence.Fail {
				return fmt.Errorf("%w: %s already failed this candidate; change it, or verify again", ErrEvidence, b.Name)
			}
		}
		if cur.Evidence == nil {
			cur.Evidence = map[string]evidence.Bundle{}
		}
		for name, old := range cur.Evidence {
			if old.Subject != b.Subject {
				delete(cur.Evidence, name)
			}
		}
		cur.Evidence[b.Name] = b
		return m.event(cur, "evidence", c.Principal, "Evidence "+b.Name+": "+b.Verdict, map[string]any{
			"name": b.Name, "engine": b.Engine, "verdict": b.Verdict, "cases": b.Cases, "failures": b.Failures, "digest": d, "witness_digest": b.Subject})
	})
	if err != nil {
		return nil, err
	}
	return out.view(), nil
}

func requirement(app config.ShadowApp, name string) (evidence.Requirement, error) {
	for _, e := range app.Evidence {
		if e.Name == name {
			return e.Requirement()
		}
	}
	return evidence.Requirement{}, fmt.Errorf("%w: the app does not ask for evidence %q", ErrInvalid, name)
}

// checkEvidence requires a passing bundle of every configured engine about the
// session's witness. The signatures are checked again: the store is not
// trusted with them.
func (m *Manager) checkEvidence(app config.ShadowApp, s *Session) error {
	if len(app.Evidence) == 0 {
		return nil
	}
	about, err := subject(s)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range app.Evidence {
		req, err := e.Requirement()
		if err != nil {
			return err
		}
		b, ok := s.Evidence[e.Name]
		if !ok || b.Subject != about.WitnessDigest {
			errs = append(errs, fmt.Errorf("evidence %q is missing for this candidate", e.Name))
			continue
		}
		if err = req.Verify(b, about, m.Now()); err == nil {
			err = req.Satisfied(b, m.Now())
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrEvidence, errors.Join(errs...))
	}
	return nil
}
