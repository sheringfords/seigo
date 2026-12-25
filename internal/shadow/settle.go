package shadow

import (
	"context"
	"errors"
	"fmt"
)

// SettlePromotion ends a promotion that started and cannot finish, for example
// because somebody else moved the target branch between its two steps, or a
// unique index finds duplicates in production. Promoting again would fail the
// same way for ever, and discarding would hide that production changed.
//
// It changes nothing in production. It reads what is there. If that is nothing,
// the session opens again. Otherwise the session ends, with a signed receipt
// that names what landed and what did not.
func (m *Manager) SettlePromotion(ctx context.Context, c Caller, id string) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	app, err := m.app(s.App, s.Tenant)
	if err != nil {
		return nil, err
	}
	if !steward(c, app, s) {
		return nil, ErrStewardOnly
	}
	if err := m.Admit(c.Principal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	s, nonce, err := m.claim(ctx, id, "settle", StatePromoting, promoteTimeout, StatePromoting)
	if err != nil {
		return nil, err
	}
	ctx = context.WithoutCancel(ctx)
	work, cancel := context.WithTimeout(ctx, promoteTimeout)
	defer cancel()
	p := &promotion{m: m, app: app, s: s, nonce: nonce, steward: c.Principal}
	unchanged, err := p.settle(work)
	if err != nil || unchanged {
		if unchanged && s.Lease != nil {
			if err := m.Fence.Release(ctx, s.Lease); err == nil {
				s.Lease = nil
			}
		}
		out, uerr := m.update(ctx, id, nonce, func(cur *Session) error {
			cur.Op, cur.Lease = nil, s.Lease
			if !unchanged {
				return nil // still PROMOTING; it can be settled or resumed later
			}
			cur.reopen()
			return m.event(cur, "promotion_settled", c.Principal, "Nothing of the promotion had landed; the session is open again", nil)
		})
		if err := errors.Join(err, uerr); err != nil {
			return nil, err
		}
		return out.view(), nil
	}
	return m.cleanup(s).view(), nil
}

// settle finds out what landed and signs the receipt for it. unchanged is true
// when nothing did. An error leaves the promotion as it was: where production
// cannot be read, nothing may be said about it.
func (p *promotion) settle(ctx context.Context) (unchanged bool, err error) {
	m, s, w := p.m, p.s, p.s.Witness
	if err := p.checkWitness(); err != nil {
		return false, p.unknown(err)
	}
	if err := p.checkDestinations(); err != nil {
		return false, p.unknown(err)
	}
	l := landed{settled: true}
	any, complete := false, true
	lacks := func(what string) {
		l.missing, complete = append(l.missing, what), false
	}
	if s.Surfaces.Database && len(s.Changes) > 0 {
		if l.database, err = p.settleDatabase(ctx, lacks); err != nil {
			return false, p.unknown(err)
		}
		l.schemaTx = len(l.missing) > 0
		any = l.database
	}
	if s.Surfaces.Code {
		if s.PlannedCommit != "" {
			if l.code, err = p.codeLanded(ctx); err != nil {
				return false, p.unknown(err)
			}
		}
		if !l.code {
			s.Commit = ""
			lacks("code: " + w.TargetRef + " does not have the verified commit")
		}
		any = any || l.code
	}
	results := []CallResult{}
	for _, in := range s.Intents {
		res := CallResult{Outcome: OutcomeNotSent}
		if s.Dispatching {
			if res, err = m.Outcome(ctx, s.CreatedBy, s.Tenant, in); err != nil {
				return false, p.unknown(fmt.Errorf("API call %d: %w", in.Seq, err))
			}
		}
		res.Seq, res.Target, res.Key = in.Seq, in.Target, in.Key
		if res.Operation, err = in.operation(); err != nil {
			return false, p.unknown(err)
		}
		any = any || res.RunID != ""
		complete = complete && res.Outcome == OutcomeSucceeded
		results = append(results, res)
	}
	if !any {
		return true, nil
	}
	s.Results = results
	return false, p.conclude(ctx, l, complete)
}

// settleDatabase reads whether the transaction landed, and which indexes of
// the second phase are missing.
func (p *promotion) settleDatabase(ctx context.Context, lacks func(string)) (bool, error) {
	s, w := p.s, p.s.Witness
	db, err := openDatabase(p.app.Database)
	if err != nil {
		return false, err
	}
	conn, err := db.promotion(ctx)
	if err != nil {
		return false, err
	}
	defer conn.close()
	// First make sure that no earlier attempt can still commit.
	if err := conn.begin(ctx); err != nil {
		return false, err
	}
	err = conn.holdSession(ctx, s.ID)
	conn.rollback()
	if err != nil {
		return false, err
	}
	done, err := conn.applied(ctx, s.ID, w.ChangesDigest)
	if err != nil {
		return false, err
	}
	if !done {
		lacks("database: no change was applied")
		return false, nil
	}
	if len(w.Online) == 0 {
		return true, nil
	}
	have, err := conn.indexes(ctx)
	if err != nil {
		return false, err
	}
	for _, o := range w.Online {
		pending, err := onlinePending(have, []OnlineIndex{o})
		if errors.Is(err, ErrIncomplete) {
			return false, err // it may become valid after the receipt says otherwise
		}
		if err == nil && len(pending) == 0 {
			continue
		}
		verb := "created"
		if o.Drop {
			verb = "dropped"
		}
		lacks("database: index " + o.Index + " was not " + verb)
	}
	return true, nil
}

// checkSettled ties the parts of a settled receipt to the session's surfaces.
func (r *Receipt) checkSettled(s *Session) error {
	if !r.Settled {
		if len(r.NotApplied) > 0 {
			return errors.New("shadow: the receipt lists missing parts, but nobody settled the promotion")
		}
		return nil
	}
	lacksCode := s.Surfaces.Code && r.Code == nil
	lacksDB := s.Surfaces.Database && len(s.Changes) > 0 && r.Database == nil
	if r.Complete && (lacksCode || lacksDB || len(r.NotApplied) > 0) || (lacksCode || lacksDB) && len(r.NotApplied) == 0 {
		return errors.New("shadow: the settled receipt contradicts itself")
	}
	return nil
}
