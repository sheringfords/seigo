package shadow

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

// The quarantine remote. An agent on any machine clones an app from Seigo and
// pushes a branch back. The push becomes the candidate of a shadow session of
// that agent: it lands in a repository of its own that only the server writes,
// and reaches the target branch only like any other candidate, through verify,
// the witness and a steward's promotion.

// PushTimeout bounds the transfer of one push.
const PushTimeout = 15 * time.Minute

// maxQuarantine bounds what the pushes of one session take on disk.
const maxQuarantine = 1 << 30

const branchPrefix = "refs/heads/"

// sessionBranch starts the branches that Seigo names itself.
const sessionBranch = "seigo/shadow/"

var (
	errProtectedRef = fmt.Errorf("%w: this branch moves only by promotion; push another branch name", ErrForbidden)
	errQuarantine   = fmt.Errorf("%w: the session's quarantine is full; push less, or discard the session", ErrState)
	errStalePush    = fmt.Errorf("%w: the branch changed since you fetched it; try again", ErrState)
)

// Remote is what the quarantine remote shows a caller.
type Remote struct {
	Repository string
	Format     string // sha1 or sha256
	TargetRef  string
	Head       string // the commit of TargetRef
	// Branches are the caller's own candidates, by full ref name.
	Branches map[string]string
}

func (m *Manager) remoteApp(name, tenant string) (config.ShadowApp, error) {
	app, err := m.app(name, tenant)
	if err == nil && !app.GitRemote {
		err = ErrNotFound
	}
	return app, err
}

// GitRemote returns what c may fetch from, and push to, the remote of an app.
func (m *Manager) GitRemote(ctx context.Context, c Caller, name string) (*Remote, error) {
	app, err := m.remoteApp(name, c.Tenant)
	if err != nil {
		return nil, err
	}
	if err := m.Admit(ctx, c.Principal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if err := m.granted(c.Principal, name, nil); err != nil {
		return nil, err
	}
	r := &Remote{Repository: app.Repository, TargetRef: app.TargetRef, Branches: map[string]string{}}
	if r.Format, err = reconcile.ObjectFormat(ctx, app.Repository); err != nil {
		return nil, err
	}
	if r.Head, err = reconcile.ResolveCommit(ctx, app.Repository, app.TargetRef); err != nil {
		return nil, err
	}
	own, err := m.pushed(ctx, c, name)
	if err != nil {
		return nil, err
	}
	for branch, s := range own {
		if s.Candidate != "" {
			r.Branches[branchPrefix+branch] = s.Candidate
		}
	}
	return r, nil
}

// pushed returns the caller's unfinished sessions of an app that take pushes,
// by branch.
func (m *Manager) pushed(ctx context.Context, c Caller, app string) (map[string]*Session, error) {
	all, err := listSessions(ctx, m.Store, store.ShadowSessionFilter{Tenant: &c.Tenant, CreatedBy: &c.Principal, App: app, Pushed: true})
	if err != nil {
		return nil, err
	}
	out := map[string]*Session{}
	for _, s := range all {
		out[s.Branch] = s
	}
	return out, nil
}

func (s *Session) finished() bool {
	return slices.Contains([]string{StatePromoted, StatePartial, StateDiscarded}, s.State)
}

// PushCommand is the one ref update of a push. Old and New are full object
// IDs; Old is empty for a new branch.
type PushCommand struct{ Ref, Old, New string }

// Push takes a candidate commit into quarantine. A branch that is new to the
// remote starts a session; pushing it again adds to the same session and voids
// its witness. receive transfers the objects, at most room bytes of them, into
// the bare repository that it is given and updates cmd.Ref there. If it fails,
// what it stored is removed. No ref of production changes here.
func (m *Manager) Push(ctx context.Context, c Caller, name string, cmd PushCommand, receive func(ctx context.Context, dir string, room int64) error) (*Session, error) {
	app, err := m.remoteApp(name, c.Tenant)
	if err != nil {
		return nil, err
	}
	if err := m.Admit(ctx, c.Principal); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	branch, isBranch := strings.CutPrefix(cmd.Ref, branchPrefix)
	switch {
	case !isBranch || !reconcile.ValidBranch(ctx, app.Repository, branch):
		return nil, fmt.Errorf("%w: only branches (refs/heads/<name>) can be pushed", ErrForbidden)
	case cmd.New == "":
		return nil, fmt.Errorf("%w: a branch cannot be deleted; discard its session instead", ErrForbidden)
	case strings.EqualFold(cmd.Ref, app.TargetRef): // some file systems see no difference
		return nil, errProtectedRef
	}
	if exists, err := reconcile.BranchExists(ctx, app.Repository, cmd.Ref); err != nil {
		return nil, errors.New("shadow: cannot read the repository's branches")
	} else if exists {
		return nil, errProtectedRef
	}
	own, err := m.pushed(ctx, c, name)
	if err != nil {
		return nil, err
	}
	s, started := own[branch], false
	if s == nil {
		if strings.HasPrefix(branch, sessionBranch) {
			return nil, fmt.Errorf("%w: no open session of yours has this branch", ErrForbidden)
		}
		if cmd.Old != "" {
			return nil, errStalePush
		}
		// Migrations are part of the code, so they need the database with it.
		want := &Surfaces{Code: true, Database: app.Database != nil && app.MigrationsDir != ""}
		if s, _, err = m.create(ctx, c, CreateRequest{App: name, Surfaces: want, GitRemote: true}, branch); err != nil {
			return nil, err
		}
		started = true
	}
	out, err := m.receive(ctx, c, app, s.ID, cmd, receive)
	if err != nil {
		if started { // nothing arrived, so the session would only take a place
			tidy, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
			_, _ = m.Discard(tidy, c, s.ID)
		}
		return nil, err
	}
	return out.view(), nil
}

func (m *Manager) receive(ctx context.Context, c Caller, app config.ShadowApp, id string, cmd PushCommand, receive func(context.Context, string, int64) error) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if s.CreatedBy != c.Principal {
		return nil, fmt.Errorf("%w: only the agent that created the session may change it", ErrForbidden)
	}
	if err := m.checkCreator(ctx, s); err != nil {
		return nil, err
	}
	s, nonce, err := m.claim(ctx, id, "push", StateOpen, PushTimeout, StateOpen, StateVerified)
	if err != nil {
		return nil, err
	}
	work, cancel := context.WithTimeout(ctx, PushTimeout)
	defer cancel()
	err = func() (err error) {
		if s.chain.n >= maxEvents {
			return fmt.Errorf("%w: too many operations; discard it and start again", ErrState)
		}
		if s.Candidate != cmd.Old {
			return errStalePush
		}
		dir := m.quarantine(id)
		head, err := reconcile.ResolveCommit(work, app.Repository, app.TargetRef)
		if err != nil {
			return err
		}
		if err := reconcile.AlignQuarantine(work, dir, s.Branch, s.Candidate, head); err != nil {
			return err
		}
		before, err := reconcile.ListQuarantine(dir)
		if err != nil {
			return err
		}
		limit := m.QuarantineBytes
		if limit == 0 {
			limit = maxQuarantine
		}
		if before.Bytes >= limit {
			return errQuarantine
		}
		defer func() {
			if err != nil { // the claim still holds, so nobody else writes here
				tidy, cancel := context.WithTimeout(context.WithoutCancel(ctx), claimMargin/2)
				defer cancel()
				left := reconcile.AlignQuarantine(tidy, dir, s.Branch, s.Candidate, "")
				if left == nil { // no ref needs the new objects any more
					left = reconcile.RestoreQuarantine(dir, before)
				}
				err = errors.Join(err, left)
			}
		}()
		if err := receive(work, dir, limit-before.Bytes); err != nil {
			return err
		}
		// Git adds the bases that a thin pack lacks, so it can be larger here.
		if after, err := reconcile.ListQuarantine(dir); err != nil {
			return err
		} else if after.Bytes > limit {
			return errQuarantine
		}
		got, err := reconcile.ResolveCommit(work, dir, cmd.Ref)
		if err != nil || got != cmd.New {
			return errors.New("shadow: the pushed commit did not arrive")
		}
		return nil
	}()
	write, done := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer done()
	out, uerr := m.update(write, id, nonce, func(cur *Session) error {
		if err != nil { // the session is what it was before
			cur.State, cur.Op = cur.Op.From, nil
			return nil
		}
		cur.State, cur.Op, cur.Witness = StateOpen, nil, nil
		cur.Candidate = cmd.New
		return m.event(cur, "candidate_pushed", c.Principal, "Candidate commit received in quarantine", map[string]any{"commit": cmd.New, "previous": cmd.Old})
	})
	return out, errors.Join(err, uerr)
}

func (m *Manager) quarantine(id string) string {
	return filepath.Join(m.dir(id), "server", "quarantine.git")
}

// candidateRepo returns the repository that holds the session's candidate. An
// agent writes the clone; only the server writes the quarantine.
func (m *Manager) candidateRepo(ctx context.Context, s *Session) (string, error) {
	if !s.GitRemote {
		return filepath.Join(m.dir(s.ID), "agent", "repo"), nil
	}
	if s.Candidate == "" {
		return "", fmt.Errorf("nothing was pushed yet; push to %s", s.Branch)
	}
	dir := m.quarantine(s.ID)
	return dir, reconcile.AlignQuarantine(ctx, dir, s.Branch, s.Candidate, "")
}
