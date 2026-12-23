package shadow

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
)

// A promotion changes up to three systems that share no transaction. Until the
// first of them changes, any refusal leaves production untouched. After that it
// only moves forward. What already happened is always read back from the systems
// themselves (Git history, a marker row in the database, the kernel's runs),
// never from Seigo's own notes, so a crash at any point can be resumed.

// errCrashed stands for a server that died: nothing is recorded or released.
var errCrashed = errors.New("shadow: simulated crash")

func (m *Manager) crashAt(stage string) bool { return m.TestCrash != nil && m.TestCrash(stage) }

// steward decides from the server's authentication and configuration alone
// whether the caller may promote. No request field can influence it.
func steward(c Caller, app config.ShadowApp, s *Session) bool {
	return c.Enforced && c.Operator && c.Principal != "" &&
		c.Tenant == s.Tenant &&
		slices.Contains(app.Stewards, c.Principal) &&
		c.Principal != s.CreatedBy
}

// Promote applies exactly what the session's witness covers to production and
// returns the session with a signed receipt. Repeating it returns the same
// receipt, or resumes an unfinished promotion.
func (m *Manager) Promote(ctx context.Context, c Caller, id string) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	app, err := m.app(s.App, s.Tenant)
	if err != nil {
		return nil, err
	}
	isSteward := steward(c, app, s)
	if !isSteward {
		return nil, ErrStewardOnly
	}
	for _, p := range []string{c.Principal, s.CreatedBy} {
		if err := m.Admit(p); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
		}
	}
	if s.State == StatePromoted || s.State == StatePartial {
		return m.cleanup(s).view(), nil
	}
	s, nonce, err := m.claim(ctx, id, "promote", StatePromoting, promoteTimeout, StateVerified, StatePromoting)
	if err != nil {
		return nil, err
	}
	// A client that disconnects must not stop a promotion half way.
	ctx = context.WithoutCancel(ctx)
	work, cancel := context.WithTimeout(ctx, promoteTimeout)
	defer cancel()
	p := &promotion{m: m, app: app, s: s, nonce: nonce, steward: c.Principal, isSteward: isSteward}
	runErr := p.run(work)
	if errors.Is(runErr, errCrashed) {
		return nil, runErr
	}
	if runErr != nil {
		resumable := !errors.Is(runErr, ErrNotApplied)
		_, err := m.update(ctx, id, nonce, func(cur *Session) error {
			cur.Op = nil
			if resumable {
				return m.event(cur, "promotion_paused", c.Principal, "Promotion is not finished and can be resumed", nil)
			}
			cur.State = StateOpen
			cur.Witness = nil
			cur.Lease = s.Lease
			return m.event(cur, "promotion_refused", c.Principal, "Promotion refused; production is unchanged", nil)
		})
		return nil, errors.Join(runErr, err)
	}
	return m.cleanup(s).view(), nil
}

type promotion struct {
	m         *Manager
	app       config.ShadowApp
	s         *Session
	nonce     string
	steward   string
	isSteward bool
}

// refuse wraps an error raised while production is still unchanged.
func refuse(err error) error { return fmt.Errorf("%w: %w", ErrNotApplied, err) }

func (p *promotion) run(ctx context.Context) error {
	m, s, w := p.m, p.s, p.s.Witness
	if err := p.checkWitness(); err != nil {
		return refuse(err) // only a first attempt can get here with a bad witness
	}
	// What has already happened?
	codeDone, dbDone := false, false
	if s.Surfaces.Code {
		rec, err := reconcile.RecoverPromotion(ctx, p.app.Repository, w.TargetRef, w.CombinedTree, w.CandidateSHA)
		if err != nil {
			return p.unknown(err)
		}
		if codeDone = rec.AlreadyCommitted; codeDone {
			s.Commit = rec.MatchedCommitSHA
		}
	}
	var conn *dbConn
	hasDB := s.Surfaces.Database && len(s.Changes) > 0
	if hasDB {
		db, err := openDatabase(p.app.Database)
		if err == nil {
			conn, err = db.production(ctx)
		}
		if err != nil {
			return p.unknown(err)
		}
		defer conn.close()
		if dbDone, err = conn.applied(ctx, s.ID, w.ChangesDigest); err != nil {
			return p.unknown(err)
		}
	}
	started := codeDone || dbDone || s.Dispatching
	if !started {
		if err := p.checkCurrent(ctx); err != nil {
			return refuse(err)
		}
	}
	stop := func(err error) error {
		if started {
			return fmt.Errorf("%w: %w", ErrIncomplete, err)
		}
		return refuse(err)
	}

	// Keep the database change open while the ref moves: whichever fails
	// first, nothing has been committed yet.
	if hasDB && !dbDone {
		defer conn.rollback() // a no-op after the commit
		if err := p.applyToProduction(ctx, conn); err != nil {
			return stop(err)
		}
	}
	if s.Surfaces.Code && !codeDone {
		if err := p.promoteCode(ctx); err != nil {
			// Ask Git whether the ref moved in spite of the error.
			rec, rerr := reconcile.RecoverPromotion(ctx, p.app.Repository, w.TargetRef, w.CombinedTree, w.CandidateSHA)
			if rerr != nil {
				return p.unknown(errors.Join(err, rerr))
			}
			if !rec.AlreadyCommitted {
				return stop(err)
			}
			s.Commit = rec.MatchedCommitSHA
		}
		started = true
		if m.crashAt("after-code") {
			return errCrashed
		}
	}
	if hasDB && !dbDone {
		if err := conn.commit(ctx); err != nil {
			return p.unknown(err) // it may have committed: the marker row tells
		}
		if m.crashAt("after-database") {
			return errCrashed
		}
	}
	complete, err := p.dispatch(ctx)
	if err != nil {
		return err
	}
	return p.finish(ctx, complete)
}

// unknown is for errors that leave open whether production changed.
func (p *promotion) unknown(err error) error { return fmt.Errorf("%w: %w", ErrIncomplete, err) }

// checkWitness ties the stored session to the signed witness.
func (p *promotion) checkWitness() error {
	s, w := p.s, p.s.Witness
	if w == nil {
		return ErrWitness
	}
	if err := w.Verify(p.m.Identity.PublicKey); err != nil {
		return err
	}
	if w.SessionID != s.ID || w.App != s.App || w.Tenant != s.Tenant || w.CreatedBy != s.CreatedBy || w.Surfaces != s.Surfaces ||
		w.ChangesDigest != changesDigest(s.Changes) || w.IntentsDigest != intentsDigest(s.Intents) {
		return ErrWitness
	}
	if s.Surfaces.Code && (w.Build == nil || w.Repository != p.app.Repository || w.TargetRef != p.app.TargetRef) {
		return ErrWitness
	}
	return nil
}

// checkCurrent refuses a witness that was issued under other rules. It does
// not apply once production has changed: stopping half way would be worse.
func (p *promotion) checkCurrent(ctx context.Context) error {
	w := p.s.Witness
	if w.PolicyRev != p.m.policyRev(p.app) || w.AuthorityIncarnation != p.m.Identity.AuthorityIncarnation {
		return ErrWitness
	}
	for _, in := range p.s.Intents {
		if err := p.m.checkIntent(p.app, in); err != nil {
			return fmt.Errorf("API call %d: %w", in.Seq, err)
		}
	}
	if p.s.Surfaces.Code {
		return p.m.fence(ctx, p.s)
	}
	return nil
}

// applyToProduction applies the verified changes in an open transaction and
// repeats the checks on production's own rows, which may differ from the
// snapshot by now.
func (p *promotion) applyToProduction(ctx context.Context, conn *dbConn) error {
	w, cfg := p.s.Witness, p.app.Database
	if err := conn.begin(ctx); err != nil {
		return err
	}
	if err := conn.ensureMarker(ctx); err != nil {
		return err
	}
	before, err := conn.state(ctx, false)
	if err != nil {
		return err
	}
	if before.schemaDigest() != w.SchemaBefore {
		return errors.New("the production schema changed since the snapshot; create a new session")
	}
	deleted, err := conn.apply(ctx, p.s.Changes)
	if err != nil {
		return err
	}
	after, err := conn.state(ctx, false)
	if err != nil {
		return err
	}
	if after.schemaDigest() != w.SchemaAfter {
		return errors.New("the changes produced a different schema than in the shadow")
	}
	if d := diffStates(before, after, deleted, cfg.AllowDestructive); len(d.Destructive) > 0 {
		return fmt.Errorf("destructive database change: %s", d.Destructive[0])
	}
	failed, err := conn.checkInvariants(ctx, cfg.Invariants)
	if err != nil {
		return err
	}
	if len(failed) > 0 {
		return errors.New(failed[0])
	}
	return conn.mark(ctx, p.s.ID, w.ChangesDigest, p.m.timestamp())
}

func (p *promotion) promoteCode(ctx context.Context) error {
	s, w := p.s, p.s.Witness
	scopes, err := parseScopes(s.WriteScopes)
	if err != nil {
		return err
	}
	res, err := reconcile.Promote(ctx, reconcile.PromoteRequest{
		Repository: p.app.Repository, RepoName: s.App, TargetRef: w.TargetRef, Branch: w.CandidateSHA,
		StewardID: p.steward, IsSteward: p.isSteward,
		Witness: w.Build, TrustedKey: p.m.Identity.PublicKey, ExpectedCommand: p.app.VerifyCommand,
		MinAuthorityIncarnation: p.m.Identity.AuthorityIncarnation, DeclaredWriteScopes: scopes,
		CommitMessage: fmt.Sprintf("Promote shadow session %s", s.ID),
	})
	if err != nil {
		return err
	}
	s.Commit = res.PromotedCommit
	return nil
}

// dispatch sends the intents in order through the admission kernel, which
// makes a repeated send of the same intent harmless. It stops at the first
// call that did not succeed. complete is false when that failure is final.
func (p *promotion) dispatch(ctx context.Context) (complete bool, err error) {
	m, s := p.m, p.s
	var results []CallResult
	save := func() error {
		s.Results = results
		_, err := m.update(ctx, s.ID, p.nonce, func(cur *Session) error {
			cur.Results, cur.Commit, cur.Steward = results, s.Commit, p.steward
			cur.Dispatching = len(s.Intents) > 0
			return nil
		})
		return err
	}
	if err := save(); err != nil { // before the first call can have an effect
		return false, p.unknown(err)
	}
	for i, in := range s.Intents {
		res := m.Dispatch(ctx, s.CreatedBy, s.Tenant, in)
		res.Seq, res.Target, res.Key, res.Operation = in.Seq, in.Target, in.Key, in.operation()
		if m.crashAt(fmt.Sprintf("after-api-%d", in.Seq)) {
			return false, errCrashed
		}
		results = append(results, res)
		if res.Outcome == OutcomeFailed {
			for _, rest := range s.Intents[i+1:] {
				results = append(results, CallResult{Seq: rest.Seq, Target: rest.Target, Key: rest.Key, Operation: rest.operation(), Outcome: OutcomeNotSent})
			}
			return false, save()
		}
		if err := save(); err != nil {
			return false, p.unknown(err)
		}
		if res.Outcome != OutcomeSucceeded {
			return false, fmt.Errorf("%w: API call %d (%s): %s", ErrIncomplete, in.Seq, in.Target, res.Detail)
		}
	}
	return true, nil
}

func (p *promotion) finish(ctx context.Context, complete bool) error {
	m, s, w := p.m, p.s, p.s.Witness
	r := &Receipt{Schema: receiptSchema, SessionID: s.ID, App: s.App, Tenant: s.Tenant, CreatedBy: s.CreatedBy, Steward: p.steward,
		WitnessDigest: w.digest(), Complete: complete, API: s.Results, PromotedAt: m.timestamp(),
		AuthorityIncarnation: m.Identity.AuthorityIncarnation, KeyID: m.Identity.KeyID}
	if s.Surfaces.Code {
		r.Code = &CodeResult{TargetRef: w.TargetRef, BaseSHA: w.BaseSHA, CombinedTree: w.CombinedTree, Commit: s.Commit}
	}
	if s.Surfaces.Database && len(s.Changes) > 0 {
		r.Database = &DBResult{ChangesDigest: w.ChangesDigest, SchemaAfter: w.SchemaAfter}
		for _, ch := range s.Changes {
			r.Database.Changes = append(r.Database.Changes, ch.Name)
		}
	}
	r.Signature = sign(m.Identity, r.digest())
	_, err := m.update(ctx, s.ID, p.nonce, func(cur *Session) error {
		cur.State, cur.Op, cur.Receipt, cur.Steward = StatePromoted, nil, r, p.steward
		cur.Results, cur.Commit, cur.Lease = s.Results, s.Commit, s.Lease
		if !complete {
			cur.State = StatePartial
		}
		return m.event(cur, "promoted", p.steward, "Promoted to production", map[string]any{"receipt_digest": r.digest(), "complete": complete})
	})
	if err != nil {
		return p.unknown(err)
	}
	return nil
}
