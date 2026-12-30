package shadow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
)

// A promotion changes up to three systems that share no transaction, in this
// order: the database, the code, the API calls. Until the first of them changes,
// any refusal leaves production untouched. After that it only moves forward,
// unless a steward settles it as it stands. What already happened is always read
// back from the systems themselves (Git history, a marker row and the indexes in
// the database, the kernel's runs), never from Seigo's own notes, so a crash at
// any point can be resumed.
//
// The changes hold locks that stop production's queries. So nothing else
// happens between BEGIN and COMMIT: no step in Git, no write to Seigo's own
// store, no scan of a table to count its rows.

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
// returns the session with a signed receipt. The caller names the witness that
// they looked at. Repeating it returns the same receipt, or resumes an
// unfinished promotion.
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
	if err := m.Admit(ctx, c.Principal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if s.State == StatePromoted || s.State == StatePartial {
		return m.cleanup(ctx, s).view(), nil
	}
	if err := m.checkCreator(ctx, s); err != nil {
		return nil, err
	}
	if s.State == StateVerified && s.Witness != nil {
		// Asked here too, because a refusal below costs the witness, and the
		// engines would have to start over.
		if err := m.checkEvidence(app, s); err != nil {
			return nil, err
		}
		d, err := s.Witness.Digest()
		if err != nil {
			return nil, err
		}
		if err := m.checkHistory(ctx, s, d); err != nil {
			return nil, err
		}
	}
	limit := promoteTimeout
	if m.TestLimit > 0 {
		limit = m.TestLimit
	}
	// Checked in the claim itself, so that a crash cannot leave a promotion that
	// looks started and that nobody checked. One that is started keeps its
	// witness, so continuing it needs no second look.
	s, nonce, err := m.claimIf(ctx, id, "promote", StatePromoting, limit, func(s *Session) error {
		switch seen := strings.TrimSpace(c.SeenWitness); {
		case seen == "" && s.State == StateVerified && s.Witness != nil:
			return ErrUnseen
		case seen != "" && (s.Witness == nil || s.Witness.Signature != seen):
			return ErrChanged
		}
		return nil
	}, StateVerified, StatePromoting)
	if err != nil {
		return nil, err
	}
	// A client that disconnects must not stop a promotion half way.
	ctx = context.WithoutCancel(ctx)
	work, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	p := &promotion{m: m, app: app, s: s, nonce: nonce, steward: c.Principal, isSteward: isSteward, limit: limit}
	// Not a deadline, because index builds stop this clock.
	p.clock = time.AfterFunc(limit, func() { cancel(context.DeadlineExceeded) })
	defer p.clock.Stop()
	runErr := p.run(work)
	ctx, done := context.WithTimeout(ctx, cleanupTimeout) // what is left is short
	defer done()
	if errors.Is(runErr, errCrashed) {
		return nil, runErr
	}
	if runErr != nil {
		resumable := !errors.Is(runErr, ErrNotApplied)
		if !resumable && s.Lease != nil { // others need not wait until it expires
			if err := m.Fence.Release(ctx, s.Lease); err == nil {
				s.Lease = nil
			}
		}
		err := m.change(ctx, id, nonce, func(cur *Session) error {
			cur.Op, cur.Lease = nil, s.Lease
			if resumable {
				return m.event(cur, "promotion_paused", c.Principal, "Promotion is not finished and can be resumed", nil)
			}
			witness := cur.Witness
			cur.reopen()
			if errors.Is(runErr, ErrConflict) || errors.Is(runErr, ErrDatabaseBusy) { // it only had to wait: the candidate was not judged
				cur.State, cur.Witness = StateVerified, witness
			}
			return m.event(cur, "promotion_refused", c.Principal, "Promotion refused; production is unchanged", nil)
		})
		return nil, errors.Join(runErr, err)
	}
	return m.cleanup(ctx, s).view(), nil
}

// reopen forgets a promotion that changed nothing.
func (s *Session) reopen() {
	s.State, s.Witness = StateOpen, nil
	s.PlannedCommit, s.Committing, s.Dispatching = "", false, false
	s.Results, s.Steward = nil, ""
}

type promotion struct {
	m         *Manager
	app       config.ShadowApp
	s         *Session
	nonce     string
	steward   string
	isSteward bool
	// witness is the digest of the session's witness, once that is checked.
	witness string
	// started is true once production has changed.
	started bool
	// limit is the time for everything but index builds, and clock ends the work
	// when it is over.
	limit time.Duration
	clock *time.Timer
}

// refuse wraps an error raised while production is still unchanged.
func refuse(err error) error { return fmt.Errorf("%w: %w", ErrNotApplied, err) }

func (p *promotion) run(ctx context.Context) error {
	m, s, w := p.m, p.s, p.s.Witness
	// An earlier attempt may have changed production, whatever it recorded last.
	attempted := s.PlannedCommit != "" || s.Committing || s.Dispatching
	early := func(err error) error {
		if attempted {
			return unknown(err)
		}
		return refuse(err)
	}
	if err := p.checkWitness(); err != nil {
		return early(err)
	}
	// Never look for, or continue, a promotion at another address.
	if err := p.checkDestinations(); err != nil {
		if changed, qerr := p.maybeChanged(ctx); changed || qerr != nil {
			return unknown(errors.Join(err, qerr))
		}
		return refuse(err)
	}
	// What has already happened?
	codeDone, dbDone := false, false
	if s.PlannedCommit != "" {
		var err error
		if codeDone, err = p.codeLanded(ctx); err != nil {
			return unknown(err)
		}
	}
	var db SurfacePromotion
	hasDB := s.Surfaces.Database && len(s.Changes) > 0
	if hasDB {
		sf, err := m.surface(p.app, s)
		if err == nil {
			db, err = sf.Promote(ctx, s.ID)
		}
		if err != nil {
			if errors.Is(err, ErrIncomplete) { // an earlier attempt is still at work
				return err
			}
			return early(err)
		}
		defer db.Close()
		if dbDone, err = db.Applied(ctx, w.ChangesDigest); err != nil {
			return unknown(err)
		}
	}
	p.started = codeDone || dbDone
	if !p.started && s.Dispatching {
		// The flag is stored before the first call. Whether that call was ever
		// admitted, only the kernel knows.
		for _, in := range s.Intents {
			_, ok, err := m.Started(ctx, s.CreatedBy, s.Tenant, in)
			if err != nil {
				return unknown(err)
			}
			p.started = p.started || ok
		}
	}
	if !p.started {
		if err := p.checkCurrent(ctx); err != nil {
			return refuse(err)
		}
	}
	stop := func(err error) error {
		if errors.Is(err, errCrashed) || errors.Is(err, ErrIncomplete) {
			return err
		}
		if p.started {
			return unknown(err)
		}
		return refuse(err)
	}
	database := func(ctx context.Context) error {
		if !hasDB {
			return nil
		}
		return p.promoteDatabase(ctx, db, dbDone)
	}
	if s.Surfaces.Code && !codeDone {
		// The database goes first, so that code never runs before the columns that
		// it reads. It goes when all that Git can check is done and only the move
		// of the ref is left.
		if err := p.promoteCode(ctx, database); err != nil {
			if errors.Is(err, errCrashed) {
				return err
			}
			// Ask Git whether the ref moved in spite of the error.
			landed, rerr := false, error(nil)
			if s.PlannedCommit != "" {
				landed, rerr = p.codeLanded(ctx)
			}
			if rerr != nil {
				return unknown(errors.Join(err, rerr))
			}
			if !landed {
				return stop(err)
			}
		}
		p.started = true
		if m.crashAt("after-code") {
			return errCrashed
		}
	} else if err := database(ctx); err != nil {
		return stop(err)
	}
	complete, err := p.dispatch(ctx)
	if err != nil {
		return err
	}
	return p.finish(ctx, complete)
}

// maybeChanged reports whether an earlier attempt may have changed production,
// when the configuration names other addresses now. The old database cannot be
// asked, so an intended commit counts as done. The old address is unknown too,
// so any run under a call's key counts as that call.
func (p *promotion) maybeChanged(ctx context.Context) (bool, error) {
	s := p.s
	if s.Committing {
		return true, nil
	}
	if s.PlannedCommit != "" {
		if landed, err := p.codeLanded(ctx); landed || err != nil {
			return true, err
		}
	}
	if s.Dispatching {
		for _, in := range s.Intents {
			if used, _, err := p.m.Started(ctx, s.CreatedBy, s.Tenant, in); used || err != nil {
				return true, err
			}
		}
	}
	return false, nil
}

// unknown is for errors that leave open whether production changed.
func unknown(err error) error { return fmt.Errorf("%w: %w", ErrIncomplete, err) }

// record saves progress that recovery depends on, before the step it is about.
func (p *promotion) record(ctx context.Context, fn func(*Session)) error {
	err := p.m.change(ctx, p.s.ID, p.nonce, func(cur *Session) error { fn(cur); return nil })
	return err
}

func (p *promotion) commitMessage() string {
	return "Promote shadow session " + p.s.ID + "\n\nSeigo-Witness: " + p.witness
}

// codeLanded asks Git whether the recorded commit, and no other, is on the
// target ref.
func (p *promotion) codeLanded(ctx context.Context) (bool, error) {
	s, w := p.s, p.s.Witness
	ok, err := reconcile.CommitLanded(ctx, p.app.Repository, w.TargetRef, s.PlannedCommit, w.BaseSHA, w.CandidateSHA, w.CombinedTree, p.commitMessage())
	if ok {
		s.Commit = s.PlannedCommit
	}
	return ok, err
}

// checkDestinations refuses to write anywhere but where the witness says. It
// also applies when a promotion resumes: finishing at another address would
// split one change over two productions.
func (p *promotion) checkDestinations() error {
	now, err := p.m.destinations(p.app, p.s.Surfaces)
	if err != nil {
		return err
	}
	if !maps.Equal(now, p.s.Witness.Destinations) {
		return fmt.Errorf("%w: production is configured at another address", ErrWitness)
	}
	return nil
}

// checkWitness ties the stored session to the signed witness.
func (p *promotion) checkWitness() error {
	s, w := p.s, p.s.Witness
	if w == nil {
		return ErrWitness
	}
	if err := w.Verify(p.m.Identity.PublicKey); err != nil {
		return err
	}
	var err error
	if p.witness, err = w.Digest(); err != nil {
		return err
	}
	if w.SessionID != s.ID || w.App != s.App || w.Tenant != s.Tenant || w.CreatedBy != s.CreatedBy || w.CreatorEnrollment != s.CreatorEnrollment || w.Surfaces != s.Surfaces ||
		!isChanges(w.ChangesDigest, s.Changes) || !isIntents(w.IntentsDigest, s.Intents) {
		return ErrWitness
	}
	if w.DatabaseSkipped != "" && len(s.Changes) > 0 { // changes that no copy has seen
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
	rev, err := p.m.policyRev(p.app)
	if err != nil {
		return err
	}
	if w.PolicyRev != rev || w.AuthorityIncarnation != p.m.Identity.AuthorityIncarnation {
		return ErrWitness
	}
	// A rule or fixture added since verification was never checked here.
	if _, now, err := p.m.rulesInForce(ctx, p.app, p.s.Tenant, p.s.App); err != nil {
		return err
	} else if now != w.RulesDigest {
		return fmt.Errorf("%w: the disengagement rules or fixtures changed since verification", ErrWitness)
	}
	if err := p.m.checkEvidence(p.app, p.s); err != nil {
		return err
	}
	for _, in := range p.s.Intents {
		if err := p.m.checkIntent(p.app, in); err != nil {
			return fmt.Errorf("API call %d: %w", in.Seq, err)
		}
	}
	if w.Worker != nil { // revoked or enrolled again: its word no longer counts
		if err := p.m.checkWorker(ctx, w.Worker.ID, w.Worker.Incarnation, w.Worker.Thumbprint); err != nil {
			return fmt.Errorf("%w: %w", ErrWitness, err)
		}
		if err := p.m.checkFork(ctx, w.Worker.ID, w.Worker.Incarnation); err != nil {
			return fmt.Errorf("%w: worker %s: %w", ErrWitness, w.Worker.ID, err)
		}
		if err := p.m.checkHistory(ctx, p.s, p.witness); err != nil {
			return err
		}
	}
	if p.s.Surfaces.Code {
		return p.m.fence(ctx, p.s)
	}
	return p.checkBase(ctx)
}

// checkBase refuses to start when the target branch no longer holds the code
// that was verified. Moving the ref checks that again.
func (p *promotion) checkBase(ctx context.Context) error {
	w := p.s.Witness
	if w.BaseSHA == "" {
		return nil
	}
	now, err := reconcile.ResolveCommit(ctx, p.app.Repository, w.TargetRef)
	if err != nil {
		return err
	}
	if now != w.BaseSHA {
		return fmt.Errorf("%w: %s moved since the verification; verify again", reconcile.ErrBaseDrift, w.TargetRef)
	}
	return nil
}

// promoteDatabase has the surface apply exactly the changes that the witness
// covers. done says that production holds them already; a surface may still have
// work left that follows its commit.
func (p *promotion) promoteDatabase(ctx context.Context, db SurfacePromotion, done bool) error {
	m, s, w := p.m, p.s, p.s.Witness
	if !done {
		if !p.started { // otherwise the branch moved because the code landed
			if err := p.checkBase(ctx); err != nil {
				return err
			}
		}
		// Before the transaction, not in it. A crash from here on leaves the
		// question open, and the marker row answers it.
		if err := p.record(ctx, func(cur *Session) { cur.Committing = true }); err != nil {
			return err
		}
	}
	err := db.Apply(ctx, Candidate{Session: s.ID, Changes: s.Changes, ChangesDigest: w.ChangesDigest, Slow: p.unlimited,
		Check: func(before, after string) error {
			if before != w.SchemaBefore {
				return errors.New("production changed since the copy was made; create a new session")
			}
			if after != w.SchemaAfter {
				return errors.New("the changes had another effect than on the copy")
			}
			return nil
		}})
	if err != nil {
		if errors.Is(err, errCrashed) || errors.Is(err, ErrIncomplete) {
			return err
		}
		// Ask production whether the changes landed in spite of the error.
		landed, aerr := db.Applied(ctx, w.ChangesDigest)
		if aerr != nil {
			return unknown(errors.Join(err, aerr))
		}
		p.started = p.started || landed
		return err
	}
	p.started = true
	if m.crashAt("after-database") {
		return errCrashed
	}
	return nil
}

// unlimited runs the index builds. One on a large table takes hours, and if it
// is stopped it has to start over, so the time of the promotion does not apply.
// It ends when this server can no longer renew its claim on the session.
func (p *promotion) unlimited(ctx context.Context, builds func(context.Context) error) error {
	// Whoever took the claim over may have settled the session meanwhile.
	if err := p.renew(ctx); err != nil {
		return unknown(err)
	}
	if !p.clock.Stop() {
		return unknown(context.DeadlineExceeded)
	}
	build, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	stop, stopped := make(chan struct{}), make(chan struct{})
	beat := claimBeat
	if p.m.TestBeat > 0 {
		beat = p.m.TestBeat
	}
	go func() {
		defer close(stopped)
		tick := time.NewTicker(beat)
		defer tick.Stop()
		for last := time.Now(); ; {
			select {
			case <-stop:
				return
			case <-tick.C:
			}
			// A store that is away for a moment does not cost the build.
			if err := p.renew(build); err == nil {
				last = time.Now()
			} else if errors.Is(err, ErrBusy) || time.Since(last) >= p.limit/2 {
				cancel(err)
				return
			}
		}
	}()
	err := builds(build)
	close(stop)
	<-stopped
	if lost := context.Cause(build); lost != nil {
		err = errors.Join(err, fmt.Errorf("the session's claim could not be renewed: %w", lost))
	}
	cancel(nil)
	if err == nil {
		err = p.renew(ctx) // what follows has the full time again
	}
	p.clock.Reset(p.limit)
	if err != nil {
		return unknown(err)
	}
	return nil
}

// renew extends the claim, and the lease on the session's part of the code.
func (p *promotion) renew(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if p.s.Surfaces.Code {
		// Without it, another session may move the branch first. The update of the
		// branch notices that.
		_ = p.m.fence(ctx, p.s)
	}
	return p.record(ctx, func(cur *Session) {
		cur.Op.Expires, cur.Lease = p.m.Now().Add(p.limit+claimMargin), p.s.Lease
	})
}

// transact commits the first phase together with its marker row, or nothing.
func (p *sqlPromotion) transact(ctx context.Context, conn *dbConn, steps []step) error {
	applyErr := p.applyToProduction(ctx, conn, steps)
	if applyErr == nil {
		if err := conn.commit(ctx); err != nil {
			return unknown(err) // it may have committed: the marker row tells
		}
		return nil
	}
	conn.rollback()
	// The error can come from an earlier attempt that committed only now.
	done, err := conn.applied(ctx, p.s.ID, p.s.Witness.ChangesDigest)
	switch {
	case err != nil:
		return unknown(errors.Join(applyErr, err))
	case done:
		return nil
	}
	p.refused = true
	return databaseBusy(applyErr)
}

// databaseBusy marks an error that waiting can cure: a lock that did not come
// in time, a deadlock, or a concurrent change of the same rows.
func databaseBusy(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && slices.Contains([]string{"55P03", "40P01", "40001"}, pg.Code) {
		return fmt.Errorf("%w: %w", ErrDatabaseBusy, err)
	}
	return err
}

// applyToProduction applies the verified changes in an open transaction and
// repeats the checks on production's own rows, which may differ from the
// snapshot by now.
func (p *sqlPromotion) applyToProduction(ctx context.Context, conn *dbConn, steps []step) error {
	w, cfg := p.s.Witness, p.app.Database
	if err := conn.begin(ctx); err != nil {
		return err
	}
	if conn.dialect == "postgres" {
		// While a statement waits for its lock, all later queries on that table
		// wait behind it. Give way soon instead.
		if err := conn.exec(ctx, "SET LOCAL lock_timeout='2s'"); err != nil {
			return err
		}
	}
	if err := conn.ensureMarker(ctx); err != nil {
		return err
	}
	before, err := conn.state(ctx, false)
	if err != nil {
		return err
	}
	if d, err := before.schemaDigest(); err != nil {
		return err
	} else if d != w.SchemaBefore {
		return errors.New("the production schema changed since the snapshot; create a new session")
	}
	if owners, err := conn.owners(ctx); err != nil {
		return err
	} else if owners != w.OwnersBefore {
		return errors.New("the owner of a production routine or table changed since the snapshot; create a new session")
	}
	var base map[string]int64
	if conn.dialect == "postgres" {
		if base, err = conn.netRows(ctx); err != nil {
			return err
		}
	}
	did, err := conn.apply(ctx, steps)
	if err != nil {
		return err
	}
	after, err := conn.state(ctx, false)
	if err != nil {
		return err
	}
	want := w.SchemaAfter
	if len(w.Online) > 0 {
		want = w.SchemaTx
	}
	if d, err := after.schemaDigest(); err != nil {
		return err
	} else if d != want {
		return errors.New("the changes produced a different schema than in the shadow")
	}
	if conn.dialect == "postgres" { // the rows before count as 0
		net, err := conn.netRows(ctx)
		if err != nil {
			return err
		}
		for name, ts := range after.Tables {
			ts.Rows = net[name] - base[name]
			after.Tables[name] = ts
		}
	}
	if d := diffStates(before, after, did, cfg.AllowDestructive); len(d.Destructive) > 0 {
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

// promoteCode puts the verified tree on the target ref. first runs when that is
// the only step left.
func (p *promotion) promoteCode(ctx context.Context, first func(context.Context) error) error {
	s, w := p.s, p.s.Witness
	scopes, err := parseScopes(s.WriteScopes)
	if err != nil {
		return err
	}
	res, err := reconcile.Promote(ctx, reconcile.PromoteRequest{
		Repository: p.app.Repository, RepoName: s.App, TargetRef: w.TargetRef, Branch: w.CandidateSHA,
		StewardID: p.steward, IsSteward: p.isSteward,
		Witness: w.Build, TrustedKey: p.m.Identity.PublicKey, ExpectedCommand: p.app.VerifyCommand,
		DeclaredWriteScopes: scopes,
		CommitMessage:       p.commitMessage(),
		BeforeUpdate: func(ctx context.Context, commit string) error {
			if err := p.record(ctx, func(cur *Session) { cur.PlannedCommit, cur.Lease = commit, s.Lease }); err != nil {
				return err
			}
			s.PlannedCommit = commit
			if p.m.crashAt("before-code") {
				return errCrashed
			}
			return first(ctx)
		},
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
		err := m.change(ctx, s.ID, p.nonce, func(cur *Session) error {
			cur.Results, cur.Commit, cur.Steward = results, s.Commit, p.steward
			cur.Dispatching = len(s.Intents) > 0
			return nil
		})
		return err
	}
	if err := save(); err != nil { // before the first call can have an effect
		return false, unknown(err)
	}
	if m.crashAt("before-api") {
		return false, errCrashed
	}
	ops := make([]string, len(s.Intents))
	for i, in := range s.Intents {
		if ops[i], err = in.operation(); err != nil {
			return false, unknown(err)
		}
	}
	for i, in := range s.Intents {
		// The rules may have changed since the promotion started.
		err := p.checkDestinations()
		if err == nil {
			err = m.checkIntent(p.app, in)
		}
		if err == nil {
			err = m.checkIntentRules(ctx, p.app, s, in)
		}
		if err != nil {
			return false, unknown(fmt.Errorf("API call %d: %w", in.Seq, err))
		}
		res := m.Dispatch(WithOrigin(ctx, Origin{Session: s.ID}), s.CreatedBy, s.Tenant, s.CreatorEnrollment, in)
		res.Seq, res.Target, res.Key, res.Operation = in.Seq, in.Target, in.Key, ops[i]
		if m.crashAt(fmt.Sprintf("after-api-%d", in.Seq)) {
			return false, errCrashed
		}
		results = append(results, res)
		if res.Outcome == OutcomeFailed {
			for j, rest := range s.Intents[i+1:] {
				results = append(results, CallResult{Seq: rest.Seq, Target: rest.Target, Key: rest.Key, Operation: ops[i+1+j], Outcome: OutcomeNotSent})
			}
			return false, save()
		}
		if err := save(); err != nil {
			return false, unknown(err)
		}
		if res.Outcome != OutcomeSucceeded {
			return false, fmt.Errorf("%w: API call %d (%s): %s", ErrIncomplete, in.Seq, in.Target, res.Detail)
		}
	}
	return true, nil
}

func (p *promotion) finish(ctx context.Context, complete bool) error {
	return p.conclude(ctx, landed{code: true, database: true}, complete)
}

// landed is what production holds of a promotion.
type landed struct {
	code, database bool     // of the surfaces that the session changes
	missing        []string // for a settled promotion
	settled        bool
	schemaTx       bool // some of the index statements did not land
}

// conclude signs the receipt and ends the session.
func (p *promotion) conclude(ctx context.Context, l landed, complete bool) error {
	m, s, w := p.m, p.s, p.s.Witness
	r := &Receipt{Schema: ReceiptSchema, SessionID: s.ID, App: s.App, Tenant: s.Tenant, CreatedBy: s.CreatedBy, Steward: p.steward,
		WitnessDigest: p.witness, Complete: complete, Settled: l.settled, NotApplied: l.missing, API: s.Results, PromotedAt: m.timestamp(),
		AuthorityIncarnation: m.Identity.AuthorityIncarnation, KeyID: m.Identity.KeyID}
	if s.Surfaces.Code && l.code {
		r.Code = &CodeResult{TargetRef: w.TargetRef, BaseSHA: w.BaseSHA, CombinedTree: w.CombinedTree, Commit: s.Commit}
	}
	if s.Surfaces.Database && len(s.Changes) > 0 && l.database {
		r.Database = &DBResult{ChangesDigest: w.ChangesDigest, SchemaAfter: w.SchemaAfter}
		if l.schemaTx {
			r.Database.SchemaAfter = w.SchemaTx
		}
		for _, ch := range s.Changes {
			r.Database.Changes = append(r.Database.Changes, ch.Name)
		}
	}
	for _, e := range p.app.Evidence {
		b, ok := s.Evidence[e.Name]
		if d, err := b.Digest(); ok && err == nil && b.Subject == r.WitnessDigest {
			if r.Evidence == nil {
				r.Evidence = map[string]string{}
			}
			r.Evidence[e.Name] = d
		}
	}
	d, err := r.Digest()
	if err == nil {
		r.Signature, err = signWith(m.Identity.Key(), d, nil)
	}
	if err != nil {
		return unknown(err)
	}
	err = m.change(ctx, s.ID, p.nonce, func(cur *Session) error {
		cur.State, cur.Op, cur.Receipt, cur.Steward = StatePromoted, nil, r, p.steward
		cur.Results, cur.Commit, cur.Lease = s.Results, s.Commit, s.Lease
		if !complete {
			cur.State = StatePartial
		}
		kind, text, details := "promoted", "Promoted to production", map[string]any{"receipt_digest": d, "complete": complete}
		if l.settled {
			kind, text, details["not_applied"] = "promotion_settled", "Promotion ended as it stands", l.missing
		}
		return m.event(cur, kind, p.steward, text, details)
	})
	if err != nil {
		return unknown(err)
	}
	return nil
}
