package shadow

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
)

// Verify applies the session's changes to a fresh copy of the database, checks
// it, runs the verification command on the combined code tree, and signs a
// witness. On failure it returns the session with its report and ErrRejected.
func (m *Manager) Verify(ctx context.Context, c Caller, id string) (*Session, error) {
	return m.verify(ctx, c, id, false)
}

// Replay does what Verify does up to and including the replay of recorded
// traffic, without the verification command, and signs nothing. A verified
// session keeps its witness when the replay passes and loses it otherwise.
func (m *Manager) Replay(ctx context.Context, c Caller, id string) (*Session, error) {
	return m.verify(ctx, c, id, true)
}

func (m *Manager) verify(ctx context.Context, c Caller, id string, replayOnly bool) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if err := m.Admit(ctx, c.Principal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if err := m.checkCreator(ctx, s); err != nil {
		return nil, err
	}
	app, err := m.app(s.App, s.Tenant)
	if err != nil {
		return nil, err
	}
	if replayOnly && (app.Replay == nil || !replayApplies(s)) {
		return nil, errNoReplay
	}
	// With an external verifier nothing of the candidate runs here, whatever
	// the server allows, so the author may ask for it too.
	if app.VerifierURL == "" && (len(app.VerifyCommand) > 0 || app.Replay != nil && replayApplies(s)) {
		// The command can run the author's code as the server's OS user.
		if !m.AllowLocalVerify {
			return nil, ErrLocalVerify
		}
		if !c.Enforced || !c.Operator {
			return nil, ErrVerifyRole
		}
	}
	limit, err := app.VerifyTimeoutDuration()
	if err != nil {
		return nil, err
	}
	limit += createTimeout // for restoring the database copy
	if s.Copies != nil && !s.Copies.Ready {
		limit += createTimeout // for the snapshot
	}
	if app.Replay != nil {
		limit += replayTimeout
	}
	if app.VerifierURL != "" {
		limit += createTimeout // for the transfer, and a worker that is busy
	}
	name := "verify"
	if replayOnly {
		name = "replay"
	}
	s, nonce, err := m.claim(ctx, id, name, StateVerifying, limit, StateOpen, StateVerified, StateVerifying)
	if err != nil {
		return nil, err
	}
	work, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	report, witness, changes, runErr := m.runVerification(work, app, s, replayOnly)

	// The claim must be released even if the caller has gone away.
	passed := report != nil && report.Passed
	write, done := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer done()
	out, err := m.update(write, id, nonce, func(cur *Session) error {
		copies := cur.Copies
		cur.Owners, cur.Copies, cur.Unsure = s.Owners, s.Copies, s.Unsure // the first copy may have fixed them
		if replayOnly && passed {
			// The witness stays only if this was the candidate it is about.
			if old := cur.replayReport(); cur.Op.From == StateVerified && old != nil && old.Candidate == report.Replay.Candidate {
				cur.State, cur.Copies = StateVerified, copies // what the witness is about
			} else {
				cur.State, cur.Witness = StateOpen, nil
			}
			cur.Op, cur.Replay = nil, report.Replay
			return m.event(cur, "replayed", "seigo", "Replay of recorded traffic passed", map[string]any{"replay_digest": report.Replay.Digest})
		}
		cur.State, cur.Op, cur.Witness = StateOpen, nil, nil
		if runErr != nil {
			return m.event(cur, "verify_error", "seigo", "Verification could not run", nil)
		}
		cur.Report, cur.Changes = report, changes
		if replayOnly {
			cur.Replay = report.Replay
		}
		if witness == nil {
			return m.event(cur, "rejected", "seigo", "Verification failed; production is unchanged", report.observed(map[string]any{"failures": len(report.Failures)}))
		}
		d, err := witness.Digest()
		if err != nil {
			return err
		}
		cur.State, cur.Witness = StateVerified, witness
		return m.event(cur, "verified", "seigo", "Verification passed", report.observed(map[string]any{"witness_digest": d}))
	})
	if err = errors.Join(runErr, err); err != nil {
		return nil, err
	}
	if !passed {
		return out.view(), ErrRejected
	}
	if out.State == StateVerified && out.Witness.Worker != nil {
		if out, err = m.witnessHead(ctx, app, out); err != nil {
			return nil, err
		}
	}
	return out.view(), nil
}

// witnessHead has the worker sign the head of the session's events, with the
// verification that it just carried out. Promotion asks for that signature. If
// there is none, the session is open again.
func (m *Manager) witnessHead(ctx context.Context, app config.ShadowApp, s *Session) (*Session, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cosignTimeout+cleanupTimeout)
	defer cancel()
	head, refusal := m.cosign(ctx, app, s, s.Witness.Worker)
	out, err := m.update(ctx, s.ID, "", func(cur *Session) error {
		if cur.Witness == nil || cur.Witness.Signature != s.Witness.Signature || cur.State != StateVerified {
			return ErrBusy // somebody changed the session meanwhile
		}
		if refusal == nil {
			cur.Head = head
			return nil
		}
		cur.State, cur.Witness = StateOpen, nil
		return m.event(cur, "head_refused", "seigo", "The verifier did not sign the head of the session's events", nil)
	})
	if refusal != nil {
		return nil, fmt.Errorf("%w: %w", ErrVerifier, errors.Join(refusal, err))
	}
	return out, err
}

// runVerification collects failures the agent can fix in the report. It
// returns an error only when verification itself could not run. The witness is
// nil unless every check passed.
func (m *Manager) runVerification(ctx context.Context, app config.ShadowApp, s *Session, replayOnly bool) (*Report, *Witness, []Change, error) {
	r := &Report{At: m.timestamp(), API: s.Intents}
	w := &Witness{Schema: witnessSchema, SessionID: s.ID, App: s.App, Tenant: s.Tenant, CreatedBy: s.CreatedBy, Surfaces: s.Surfaces,
		CreatorEnrollment: s.CreatorEnrollment, AuthorityIncarnation: m.Identity.AuthorityIncarnation, KeyID: m.Identity.KeyID}
	var err error
	if w.PolicyRev, err = m.policyRev(app); err != nil {
		return nil, nil, nil, err
	}
	if w.Destinations, err = m.destinations(app, s.Surfaces); err != nil {
		return nil, nil, nil, err
	}
	if !maps.Equal(w.Destinations, s.Destinations) {
		r.fail("production is configured at another address than when the session was created; create a new session")
		return r, nil, s.Changes, nil
	}
	if s.Surfaces.Database {
		if why, err := s.wrongMasking(app.Database); err != nil {
			return nil, nil, nil, err
		} else if why != "" {
			r.fail(why)
			return r, nil, s.Changes, nil
		}
		w.AgentMasking = s.Masking
		w.AgentOpenDatabases = s.OpenDatabases
	}
	// Read once, before the long steps: a rule added meanwhile makes the
	// digest stale, and promotion then refuses.
	rules, rulesDigest, err := m.rulesInForce(ctx, app, s.Tenant, s.App)
	if err != nil {
		return nil, nil, nil, err
	}
	w.RulesDigest = rulesDigest
	changes := s.Changes
	for _, v := range s.Violations {
		r.fail("API rehearsal: " + v)
	}
	for _, in := range s.Intents {
		if err := m.checkIntent(app, in); err != nil {
			r.fail(fmt.Sprintf("API call %d: %v", in.Seq, err))
		}
	}

	if s.Surfaces.Code {
		if err := m.combine(ctx, app, s, r, w); err != nil {
			return nil, nil, nil, err
		}
		if w.CombinedTree == "" {
			return r, nil, changes, nil // nothing to test
		}
		if err := protectTests(ctx, app, r, w); err != nil {
			return nil, nil, nil, err
		}
		if changesFromCode(s, app) {
			files, err := reconcile.NewMigrations(ctx, app.Repository, w.BaseSHA, w.CombinedTree, app.MigrationsDir)
			if err != nil {
				r.fail(err.Error())
				return r, nil, changes, nil
			}
			changes = nil
			for _, f := range files {
				changes = append(changes, Change{Name: f.Name, SQL: f.SQL})
			}
			if len(changes) > 0 && !s.Surfaces.Database {
				r.fail("the candidate adds migrations, but this session has no database surface")
			}
		}
	}
	if !s.Surfaces.Code && replayApplies(s) && app.Replay != nil && app.Repository != "" {
		// The replay runs the changes under the target's current code, so that
		// code is a part of the candidate.
		if w.BaseSHA, err = reconcile.ResolveCommit(ctx, app.Repository, app.TargetRef); err != nil {
			return nil, nil, nil, err
		}
		if w.CombinedTree, err = reconcile.ResolveTree(ctx, app.Repository, w.BaseSHA); err != nil {
			return nil, nil, nil, err
		}
		w.Repository, w.TargetRef, r.BaseSHA = app.Repository, app.TargetRef, w.BaseSHA
	}
	if !s.Surfaces.Code && len(changes) == 0 && len(s.Intents) == 0 {
		r.fail("nothing to promote: no database change and no API call was recorded")
	}

	if w.ChangesDigest, err = changesDigest(changes); err != nil {
		r.fail("the database changes cannot be signed: a file is not valid UTF-8")
		return r, nil, nil, nil
	}
	var env []string
	var sf Surface
	var copied *Copy
	if s.Surfaces.Database {
		if w.DatabaseSkipped, err = m.noDatabaseWork(ctx, app, s, changes, w); err != nil {
			return nil, nil, nil, err
		}
		r.DatabaseCopy = &DatabaseCopy{Skipped: w.DatabaseSkipped}
	} else if app.Database != nil && len(changes) == 0 {
		r.DatabaseCopy = &DatabaseCopy{Skipped: "the session does not cover the database"}
	}
	if s.Surfaces.Database && w.DatabaseSkipped == "" {
		name := m.dbName(app, s.ID, "verify")
		if sf, err = m.copies(app, s); err != nil {
			return nil, nil, nil, err
		}
		if err := sf.Cleanup(ctx, name); err != nil { // left by a crash
			return nil, nil, nil, err
		}
		if copied, err = sf.Clone(ctx, name); err != nil {
			return nil, nil, nil, err
		}
		defer func() { // discarding and promoting try again
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
			_ = sf.Cleanup(ctx, name)
		}()
		if s.Copies != nil {
			s.Copies.Ready = true
		}
		base := s.base()
		r.DatabaseCopy = &DatabaseCopy{Made: true, Base: &base, Masking: copied.masking}
		w.Masking, w.DatabaseIsolation = copied.masking, base.Isolation
		w.OpenDatabases = base.OpenDatabases
		got, err := sf.Verify(ctx, copied, changes)
		if err != nil {
			return nil, nil, nil, err
		}
		r.Failures = append(r.Failures, got.Failures...)
		r.Database, r.Migration = got.Diff, got.migration
		w.SchemaBefore, w.SchemaAfter, w.ShadowDBDigest = got.Before, got.After, got.Content
		w.SchemaTx, w.Online = got.schemaTx, got.online
		env = copied.access().env()
	}
	w.OwnersBefore = s.Owners
	matched, err := checkRules(rules, app, changes, s.Intents, r)
	if err != nil {
		return nil, nil, nil, err
	}
	m.caught(s, matched)
	if len(r.Failures) > 0 { // do not run candidate code for a rejected change
		return r, nil, changes, nil
	}
	job, err := m.replayJob(ctx, app, s, rules, changes, r, w)
	if err != nil {
		return nil, nil, nil, err
	}
	if app.VerifierURL != "" {
		var copyDB dbAccess
		if copied != nil {
			copyDB = copied.access()
		}
		if err := m.runOnWorker(ctx, app, s, job, !replayOnly, changes, copyDB, r, w); err != nil {
			return nil, nil, nil, err
		}
	} else {
		if !replayOnly {
			if err := m.runCommand(ctx, app, s, env, r, w); err != nil {
				return nil, nil, nil, err
			}
			if copied != nil && len(app.VerifyCommand) > 0 {
				if err := checkUntouched(ctx, sf, copied, r, w.ShadowDBDigest); err != nil {
					return nil, nil, nil, err
				}
			}
		}
		// Last, because the candidate may write to the database copy.
		if job != nil {
			if err := job.local(ctx, app, env, r, w); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	m.caught(s, caughtByReplay(rules, r))
	if len(r.Failures) > 0 {
		return r, nil, changes, nil
	}
	r.Passed = true
	if replayOnly {
		return r, nil, changes, nil
	}
	w.IssuedAt = m.timestamp()
	if w.IntentsDigest, err = intentsDigest(s.Intents); err == nil {
		d, derr := w.Digest()
		w.Signature, err = signWith(m.Identity.Key(), d, derr)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return r, w, changes, nil
}

func (m *Manager) checkIntent(app config.ShadowApp, in Intent) error {
	if err := checkPlaceholders(app.API, in); err != nil {
		return err
	}
	for _, a := range app.API {
		if a.Target == in.Target && a.Allows(in.Method, in.Path) {
			return m.CheckCall(in)
		}
	}
	return errors.New("the app does not allow this call")
}

// combine imports the candidate and merges it with the current target ref.
func (m *Manager) combine(ctx context.Context, app config.ShadowApp, s *Session, r *Report, w *Witness) error {
	repo := app.Repository
	base, err := reconcile.ResolveCommit(ctx, repo, app.TargetRef)
	if err != nil {
		return err
	}
	r.BaseSHA = base
	source, err := m.candidateRepo(ctx, s)
	if err != nil {
		r.fail(err.Error())
		return nil
	}
	candidate, err := reconcile.ImportCandidate(ctx, repo, source, s.Branch, s.ID)
	if err != nil {
		r.fail(err.Error())
		return nil
	}
	if s.GitRemote && candidate != s.Candidate {
		return errors.New("shadow: the quarantine holds another commit than was pushed")
	}
	r.Candidate = candidate
	if candidate == s.BaseSHA || candidate == base {
		r.fail("the candidate branch has no new commit")
		return nil
	}
	tree, err := reconcile.MergeTree(ctx, repo, base, candidate)
	if errors.Is(err, reconcile.ErrMergeConflict) {
		r.fail("the candidate does not merge cleanly into " + app.TargetRef)
		return nil
	}
	if err != nil {
		return err
	}
	r.CombinedTree = tree
	scopes, err := parseScopes(s.WriteScopes)
	if err != nil {
		return err
	}
	if err := reconcile.CheckScopes(ctx, repo, s.App, base, tree, scopes); err != nil {
		r.fail(err.Error())
	}
	w.Repository, w.TargetRef, w.BaseSHA, w.CandidateSHA, w.CombinedTree = repo, app.TargetRef, base, candidate, tree
	return nil
}

// applyToShadow applies the changes to the verification copy and compares it
// with the snapshot. SQL errors are the agent's; other errors are ours.
func applyToShadow(ctx context.Context, cfg *config.ShadowDatabase, access dbAccess, changes []Change, r *Report, w *Witness) error {
	conn, err := access.open(ctx)
	if err != nil {
		return err
	}
	defer conn.close()
	sqlFailed := func(err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.fail("database change " + err.Error())
		return nil
	}
	plan, err := planChanges(conn.dialect, changes)
	if err != nil {
		return sqlFailed(err)
	}
	if err := conn.begin(ctx); err != nil {
		return err
	}
	defer conn.rollback() // a no-op after the commit
	before, err := conn.state(ctx, true)
	if err != nil {
		return err
	}
	watch := conn.watch(ctx, changes)
	did, err := conn.apply(ctx, plan.tx)
	if err != nil {
		return sqlFailed(err)
	}
	r.Migration = watch.done(ctx, len(plan.online))
	if len(plan.online) > 0 { // the same two phases as in production
		mid, err := conn.state(ctx, false)
		if err != nil {
			return err
		}
		if w.SchemaTx, err = mid.schemaDigest(); err != nil {
			return err
		}
		if err := conn.commit(ctx); err != nil {
			return err
		}
		if w.Online, err = conn.rehearseOnline(ctx, plan.online); err != nil {
			return sqlFailed(err)
		}
		if err := conn.begin(ctx); err != nil {
			return err
		}
	}
	after, err := conn.state(ctx, true)
	if err != nil {
		return err
	}
	failed, err := conn.checkInvariants(ctx, cfg.Invariants)
	if err != nil {
		failed = []string{err.Error()} // for example, the change dropped its table
	}
	for _, f := range failed {
		r.fail(f)
	}
	r.Database = diffStates(before, after, did, cfg.AllowDestructive)
	for _, d := range r.Database.Destructive {
		r.fail("destructive database change: " + d)
	}
	var err1, err2, err3 error
	w.SchemaBefore, err1 = before.schemaDigest()
	w.SchemaAfter, err2 = after.schemaDigest()
	w.ShadowDBDigest, err3 = after.digest()
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	return conn.commit(ctx)
}

// checkUntouched fails verification when the command changed the database copy:
// it then tested something that the recorded changes alone do not produce.
func checkUntouched(ctx context.Context, sf Surface, c *Copy, r *Report, want string) error {
	got, err := sf.Digest(ctx, c)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		r.fail("the database copy cannot be read after the verification command")
	} else if got != want {
		r.fail("the verification command changed the database copy; it must only read it, or roll back")
	}
	return nil
}

// tail keeps the end of a command's output.
type tail struct{ b []byte }

// text is the output as it is shown and signed. The cut, or the command, may
// have left bytes that are no text.
func (t *tail) text() string {
	return proof.RedactTextSecrets(strings.ToValidUTF8(string(t.b), "\ufffd"))
}

func (t *tail) Write(p []byte) (int, error) {
	const keep = 8 << 10
	t.b = append(t.b, p...)
	if len(t.b) > keep {
		t.b = append([]byte(nil), t.b[len(t.b)-keep:]...)
	}
	return len(p), nil
}

// runCommand runs the operator's verification command: with code, on the
// combined tree, and it also mints the build witness.
func (m *Manager) runCommand(ctx context.Context, app config.ShadowApp, s *Session, env []string, r *Report, w *Witness) error {
	if len(app.VerifyCommand) == 0 {
		return nil
	}
	limit, err := app.VerifyTimeoutDuration()
	if err != nil {
		return err
	}
	out := &tail{}
	var code int
	if s.Surfaces.Code {
		d := &reconcile.GitDriver{Repository: app.Repository, BaseRef: app.TargetRef, BaseSHA: w.BaseSHA, Branch: w.CandidateSHA,
			Command: app.VerifyCommand, SigningKey: m.Identity.Key(), AuthorityIncarnation: m.Identity.AuthorityIncarnation,
			Timeout: limit, Env: env, Output: out}
		if len(app.ProtectedPaths()) > 0 {
			d.Run = func(ctx context.Context, work string) (int, error) {
				if err := sameTests(ctx, app, w.BaseSHA, work, r); err != nil {
					return 0, err
				}
				return withFrozenTests(app.ProtectedPaths(), work, env, r, func(env []string) (int, error) {
					return reconcile.RunVerification(ctx, app.VerifyCommand, work, env, out)
				})
			}
		}
		w.Build, err = d.Check(ctx)
		if errors.Is(err, reconcile.ErrBaseDrift) {
			r.fail(app.TargetRef + " moved during verification; verify again")
			return nil
		}
		if err == nil {
			if w.Build.MergedTreeSHA != w.CombinedTree {
				return errors.New("shadow: the verified tree changed")
			}
			code = w.Build.ExitCode
		}
	} else {
		var dir string
		if dir, err = os.MkdirTemp("", "seigo-shadow-*"); err != nil {
			return err
		}
		defer os.RemoveAll(dir)
		work, matErr := materialize(ctx, app, w.CombinedTree, dir)
		if matErr != nil {
			return matErr
		}
		cmdCtx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		code, err = reconcile.RunVerification(cmdCtx, app.VerifyCommand, work, env, out)
	}
	r.Output = out.text()
	if errors.Is(err, errTestFiles) {
		return nil // the report says why
	}
	if err != nil { // did not start, or ran out of time
		r.fail("the verification command did not finish")
		return nil
	}
	r.ExitCode = &code
	if code != 0 {
		r.fail(fmt.Sprintf("the verification command exited with status %d", code))
	}
	return nil
}
