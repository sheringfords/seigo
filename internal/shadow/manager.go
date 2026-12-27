package shadow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	kvNamespace    = "shadow_sessions"
	maxEvents      = 500 // for the agent; promotion and discard still append
	maxChanges     = 100
	fenceTTL       = 5 * time.Minute // the most gitfence allows
	createTimeout  = 15 * time.Minute
	promoteTimeout = 15 * time.Minute
	cleanupTimeout = 2 * time.Minute
	// claimMargin keeps a claim alive after its work was cancelled.
	claimMargin = time.Minute
	// claimBeat is how often an index build renews the claim of its promotion.
	claimBeat = time.Minute
)

// KV is the part of the store that sessions need.
type KV interface {
	GetKV(ctx context.Context, namespace, key string) ([]byte, bool, error)
	ListKV(ctx context.Context, namespace string) (map[string][]byte, error)
	UpdateKV(ctx context.Context, namespace, key string, fn func(current []byte, exists bool) ([]byte, error)) error
}

// Options wires a Manager into the server.
type Options struct {
	Store KV
	// Guards holds recorded traffic, disengagements and rules.
	Guards   store.ShadowStore
	Identity *proof.Identity
	Fence    *gitfence.Controller
	Dir      string // holds the shadow copies
	Config   *config.ShadowConfig
	Now      func() time.Time
	// QuarantineBytes bounds what the pushes of one session take on disk; 0 is
	// the default of 1 GiB.
	QuarantineBytes int64
	// PolicyRevision describes the current policy of an API target.
	PolicyRevision func(target string) string
	// Admit refuses quarantined principals.
	Admit func(principal string) error
	// Granted refuses a principal that the configuration grants neither the app
	// nor every target of intents. Nil grants everything.
	Granted func(principal, app string, intents []Intent) error
	// CheckCall re-checks an intent against the target's content policy.
	CheckCall func(Intent) error
	// Dispatch sends an intent through the admission kernel as creator.
	// Repeating it with the same intent must not repeat the effect.
	// It must refuse when creator no longer has the given enrollment.
	Dispatch func(ctx context.Context, creator, tenant, enrollment string, in Intent) CallResult
	// Started asks the kernel whether a run holds the intent's idempotency key,
	// whatever became of it, and whether that run is this very call at the
	// target's current address.
	Started func(ctx context.Context, creator, tenant string, in Intent) (keyUsed, same bool, err error)
	// Outcome reads from the kernel what became of an intent. It sends nothing.
	Outcome func(ctx context.Context, creator, tenant string, in Intent) (CallResult, error)
	// Enrollment returns the current device enrollment of a principal, "" when
	// it has none, and an error when it was revoked.
	Enrollment func(principal string) (string, error)
	// TargetURL returns the base URL that an API target leads to.
	TargetURL func(target string) string
	// Settle waits a moment for reads that are answered but not yet recorded.
	Settle func(context.Context)
	// Caught counts what rules matched. It must not block. Nil counts nothing.
	Caught func([]store.RuleCatch)
	// Worker returns the current enrollment of an external verifier, and an
	// error when it has none, or it was revoked or quarantined.
	Worker func(id string) (incarnation uint64, thumbprint string, err error)
	// AllowLocalVerify permits the unsandboxed verification command.
	AllowLocalVerify bool
}

// Manager runs shadow sessions.
type Manager struct {
	Options
	// TestLimit and TestBeat replace promoteTimeout and claimBeat in tests.
	TestLimit, TestBeat time.Duration
	// TestCrash is nil outside tests. When it returns true, the promotion stops
	// at that stage as if the server had died.
	TestCrash func(stage string) bool
}

func NewManager(o Options) *Manager { return &Manager{Options: o} }

func (m *Manager) app(name, tenant string) (config.ShadowApp, error) {
	if m.Config != nil {
		if a, ok := m.Config.Apps[name]; ok && a.TenantID() == tenant {
			return a, nil
		}
	}
	return config.ShadowApp{}, ErrNotFound
}

func (m *Manager) dir(id string) string      { return filepath.Join(m.Dir, id) }
func (m *Manager) snapshot(id string) string { return filepath.Join(m.dir(id), "server", "snapshot") }

// dbName is the name of a session's clone for the agent or for verification.
func (m *Manager) dbName(app config.ShadowApp, id, use string) string {
	if app.Database.Driver == "postgres" {
		return "seigo_" + use + "_" + id
	}
	return filepath.Join(m.dir(id), map[string]string{"shadow": "agent", "verify": "server"}[use], use+".db")
}

// randomHex reads rand.Reader itself: rand.Read ends the whole process when the
// source fails, and with it every other operation of the server.
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("shadow: no random numbers: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func (m *Manager) read(ctx context.Context, id string) (*Session, error) {
	raw, ok, err := m.Store.GetKV(ctx, kvNamespace, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	s := &Session{}
	return s, json.Unmarshal(raw, s)
}

// load returns a session the caller may see: its creator, or an operator of
// its tenant. Anyone else learns nothing, not even that it exists.
func (m *Manager) load(ctx context.Context, c Caller, id string) (*Session, error) {
	s, err := m.read(ctx, id)
	if err != nil {
		return nil, err
	}
	if s.Tenant != c.Tenant && !(c.Operator && c.Global) {
		return nil, ErrNotFound
	}
	if !c.Operator && s.CreatedBy != c.Principal {
		return nil, ErrNotFound
	}
	return s, nil
}

// update changes the stored session atomically. With a nonce it also checks
// that the caller's operation still owns the session.
func (m *Manager) update(ctx context.Context, id, nonce string, fn func(*Session) error) (*Session, error) {
	var out *Session
	err := m.Store.UpdateKV(ctx, kvNamespace, id, func(cur []byte, exists bool) ([]byte, error) {
		if !exists {
			return nil, ErrNotFound
		}
		s := &Session{}
		if err := json.Unmarshal(cur, s); err != nil {
			return nil, err
		}
		if nonce != "" && (s.Op == nil || s.Op.Nonce != nonce) {
			return nil, ErrBusy
		}
		if err := fn(s); err != nil {
			return nil, err
		}
		s.UpdatedAt = m.timestamp()
		out = s
		return json.Marshal(s)
	})
	return out, err
}

func (m *Manager) timestamp() string { return m.Now().UTC().Format(time.RFC3339Nano) }

// event appends to the session's signed hash chain.
func (m *Manager) event(s *Session, kind, actor, summary string, details map[string]any) error {
	ev := proof.Event{Seq: len(s.Events) + 1, RunID: s.ID, ActionName: "shadow:" + s.App, IdempotencyKey: s.ID,
		EventType: "shadow." + kind, TimestampUTC: m.timestamp(), Actor: actor, Summary: summary, Details: details}
	if n := len(s.Events); n > 0 {
		ev.PreviousEventHash = s.Events[n-1].EventHash
	}
	ev, err := m.Identity.SignEvent(ev)
	if err == nil {
		s.Events = append(s.Events, ev)
	}
	return err
}

func (m *Manager) busy(s *Session) bool { return s.Op != nil && m.Now().Before(s.Op.Expires) }

// claim starts a long operation. A session left in a transient state by a
// crash can be claimed again when the old claim has expired.
func (m *Manager) claim(ctx context.Context, id, name, state string, limit time.Duration, from ...string) (*Session, string, error) {
	return m.claimIf(ctx, id, name, state, limit, func(*Session) error { return nil }, from...)
}

// claimIf is claim with one more condition, asked in the same transaction.
func (m *Manager) claimIf(ctx context.Context, id, name, state string, limit time.Duration, may func(*Session) error, from ...string) (*Session, string, error) {
	nonce, err := randomHex(8)
	if err != nil {
		return nil, "", err
	}
	s, err := m.update(ctx, id, "", func(s *Session) error {
		if m.busy(s) {
			return ErrBusy
		}
		if !slices.Contains(from, s.State) {
			return fmt.Errorf("%w (it is %s)", ErrState, s.State)
		}
		if err := may(s); err != nil {
			return err
		}
		s.Op = &operation{Name: name, From: s.State, Nonce: nonce, Expires: m.Now().Add(limit + claimMargin)}
		s.State = state
		return nil
	})
	return s, nonce, err
}

// CreateRequest selects what a session shadows. Surfaces nil means all that
// the app configures.
type CreateRequest struct {
	App         string    `json:"app"`
	Surfaces    *Surfaces `json:"surfaces,omitempty"`
	WriteScopes []string  `json:"write_scopes,omitempty"`
	// GitRemote makes a session whose code arrives by git push instead of in a
	// clone on this host.
	GitRemote bool `json:"git_remote,omitempty"`
}

// Create prepares the shadow copies and returns how the agent reaches them.
func (m *Manager) Create(ctx context.Context, c Caller, req CreateRequest) (*Session, *Access, error) {
	return m.create(ctx, c, req, "")
}

// create is Create. branch names the branch that a push brings; by default
// Seigo names it.
func (m *Manager) create(ctx context.Context, c Caller, req CreateRequest, branch string) (*Session, *Access, error) {
	app, err := m.app(req.App, c.Tenant)
	if err != nil {
		return nil, nil, err
	}
	if err := m.Admit(c.Principal); err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if err := m.granted(c.Principal, req.App, nil); err != nil {
		return nil, nil, err
	}
	have := Surfaces{Code: app.Repository != "", Database: app.Database != nil, API: len(app.API) > 0}
	want := have
	if req.Surfaces != nil {
		want = *req.Surfaces
	}
	if want == (Surfaces{}) || want.Code && !have.Code || want.Database && !have.Database || want.API && !have.API {
		return nil, nil, fmt.Errorf("%w: choose at least one surface that the app configures", ErrInvalid)
	}
	if req.GitRemote && (!app.GitRemote || !want.Code) {
		return nil, nil, fmt.Errorf("%w: git_remote needs the code surface, and git_remote in the app's configuration", ErrInvalid)
	}
	scopes := req.WriteScopes
	if want.Code {
		allowed := app.WriteScopes
		if len(allowed) == 0 {
			allowed = []string{"repo:" + req.App}
		}
		if len(scopes) == 0 {
			scopes = allowed
		}
		declared, err := parseScopes(allowed)
		if err != nil {
			return nil, nil, err
		}
		asked, err := parseScopes(scopes)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if err := gitfence.CheckDeclaredScopes(declared, asked); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrForbidden, err)
		}
	} else if len(scopes) > 0 {
		return nil, nil, fmt.Errorf("%w: write_scopes needs the code surface", ErrInvalid)
	}
	nonce, err := randomHex(8)
	if err != nil {
		return nil, nil, err
	}
	sessionID, err := randomHex(8)
	if err != nil {
		return nil, nil, err
	}
	s := &Session{ID: sessionID, App: req.App, Tenant: c.Tenant, CreatedBy: c.Principal, State: StateCreating,
		Surfaces: want, WriteScopes: scopes, GitRemote: req.GitRemote, CreatorEnrollment: c.Enrollment, CreatedAt: m.timestamp(), UpdatedAt: m.timestamp(),
		Op: &operation{Name: "create", Nonce: nonce, Expires: m.Now().Add(createTimeout + claimMargin)}}
	if want.Code {
		if s.Branch = branch; branch == "" {
			s.Branch = sessionBranch + s.ID
		}
	}
	if err := m.event(s, "created", c.Principal, "Shadow session requested", map[string]any{"app": s.App, "code": want.Code, "database": want.Database, "api": want.API}); err != nil {
		return nil, nil, err
	}
	// Where production is now: cleanup needs it even if creation crashes.
	if s.Destinations, err = m.destinations(app, want); err != nil {
		return nil, nil, err
	}
	if want.Database {
		s.DatabaseDriver = app.Database.Driver
		p, err := openBranches(app.Database, m.snapshot(s.ID))
		if err != nil {
			return nil, nil, err
		}
		s.Copies = &BranchBase{Provider: p.Kind()}
		if s.Copies.Place, err = p.Place(); err != nil {
			return nil, nil, err
		}
	}
	if err := m.reserve(ctx, s); err != nil {
		return nil, nil, err
	}
	// Record before creating anything, so that a crash leaves something to discard.
	if err := m.Store.UpdateKV(ctx, kvNamespace, s.ID, func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, errors.New("shadow: session ID collision")
		}
		return json.Marshal(s)
	}); err != nil {
		return nil, nil, err
	}
	work, cancel := context.WithTimeout(ctx, createTimeout)
	defer cancel()
	// Nobody gets the login of a pushed session's copy, so none is made here. A
	// verification makes its own, if the candidate needs one.
	access, err := m.build(work, app, s, branch == "")
	var opened *Session // never overwrite s: cleanup needs it when the store fails
	if err == nil {
		opened, err = m.update(ctx, s.ID, nonce, func(cur *Session) error {
			cur.Owners, cur.Copies, cur.Unsure = s.Owners, s.Copies, s.Unsure
			cur.State, cur.Op = StateOpen, nil
			cur.TargetRef, cur.BaseSHA = s.TargetRef, s.BaseSHA
			return m.event(cur, "opened", "seigo", "Shadow copies are ready", map[string]any{"base_sha": cur.BaseSHA})
		})
	}
	if err != nil {
		m.abandon(app, s, nonce, "creation failed")
		return nil, nil, err
	}
	return opened.view(), access, nil
}

// abandon marks a session that could not be created as discarded and cleans up.
func (m *Manager) abandon(app config.ShadowApp, s *Session, nonce, why string) {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	cleanErr := m.removeResources(ctx, app, s)
	_, _ = m.update(ctx, s.ID, nonce, func(cur *Session) error {
		cur.State, cur.Op, cur.CleanedUp, cur.Unsure = StateDiscarded, nil, cleanErr == nil, s.Unsure
		return m.event(cur, "discarded", "seigo", why, nil)
	})
}

func parseScopes(raw []string) ([]gitfence.Scope, error) {
	out := make([]gitfence.Scope, 0, len(raw))
	for _, r := range raw {
		sc, err := gitfence.Parse(r)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, nil
}

func (m *Manager) build(ctx context.Context, app config.ShadowApp, s *Session, copyDB bool) (*Access, error) {
	access := &Access{}
	for _, d := range []string{"agent", "server"} {
		if err := os.MkdirAll(filepath.Join(m.dir(s.ID), d), 0o700); err != nil {
			return nil, errors.New("shadow: cannot create the session directory")
		}
	}
	if s.Surfaces.Code {
		base, err := reconcile.ResolveCommit(ctx, app.Repository, app.TargetRef)
		if err != nil {
			return nil, err
		}
		s.TargetRef, s.BaseSHA = app.TargetRef, base
		if s.GitRemote {
			if err := reconcile.InitQuarantine(ctx, app.Repository, m.quarantine(s.ID)); err != nil {
				return nil, err
			}
		} else {
			access.Repository = filepath.Join(m.dir(s.ID), "agent", "repo")
			if err := reconcile.CloneShadow(ctx, app.Repository, access.Repository, app.TargetRef, s.Branch, base); err != nil {
				return nil, err
			}
		}
	}
	if s.Surfaces.Database {
		db, err := openDatabase(app.Database)
		if err != nil {
			return nil, err
		}
		// Learn now, not at promotion, that the promotion role is unusable.
		conn, err := db.promotion(ctx)
		if err != nil {
			return nil, err
		}
		conn.close()
		if copyDB {
			b, err := m.copyDatabase(ctx, app, s, "shadow")
			if err != nil {
				return nil, err
			}
			access.Driver, access.Database = b.Access.Driver, b.Access.Database
		}
	}
	return access, nil
}

// destinations describes where production is, by digest: addresses only, no
// credentials, so rotating a password changes nothing.
func (m *Manager) destinations(app config.ShadowApp, on Surfaces) (map[string]string, error) {
	out := map[string]string{}
	if on.Database {
		db, err := openDatabase(app.Database)
		if err == nil {
			out["database"], err = db.identity()
		}
		if err != nil {
			return nil, err
		}
	}
	if on.API {
		for _, a := range app.API {
			var err error
			if out["api:"+a.Target], err = digest("seigo.shadow-destination.v1", []any{"api", m.TargetURL(a.Target)}); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func (m *Manager) granted(principal, app string, intents []Intent) error {
	if m.Granted == nil {
		return nil
	}
	if err := m.Granted(principal, app, intents); err != nil {
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	return nil
}

// checkCreator refuses work of an author who was quarantined, revoked or
// enrolled again since the session was created.
func (m *Manager) checkCreator(s *Session) error {
	if err := m.granted(s.CreatedBy, s.App, s.Intents); err != nil {
		return err
	}
	if err := m.Admit(s.CreatedBy); err != nil {
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	now, err := m.Enrollment(s.CreatedBy)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrForbidden, err)
	}
	if now != s.CreatorEnrollment {
		return fmt.Errorf("%w: the author's workload was enrolled again since the session was created", ErrForbidden)
	}
	return nil
}

// fence takes the session's write scopes for a promotion. Sessions do not hold
// them before: agents may rehearse and verify overlapping work at the same
// time, and the scope check, the merge and the compare-and-swap of the ref
// decide what may land. The lease keeps two promotions from doing that work
// for nothing. Agents that want an earlier warning take a lease of their own
// (POST /v1/gitfence/acquire).
func (m *Manager) fence(ctx context.Context, s *Session) error {
	if s.Lease != nil {
		if err := m.Fence.Release(ctx, s.Lease); err != nil {
			return err
		}
		s.Lease = nil
	}
	l, err := m.Fence.ForTenant(s.Tenant).Acquire(ctx, s.WriteScopes, s.ID, s.CreatedBy, fenceTTL)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrConflict, err)
	}
	s.Lease = l
	return nil
}

// removeResources deletes every shadow copy. It is safe to repeat.
func (m *Manager) removeResources(ctx context.Context, app config.ShadowApp, s *Session) error {
	var errs []error
	if s.Lease != nil {
		errs = append(errs, m.Fence.Release(ctx, s.Lease))
	}
	if s.Surfaces.Code && app.Repository != "" {
		errs = append(errs, reconcile.DropCandidate(ctx, app.Repository, s.ID))
	}
	if s.DatabaseDriver == "postgres" { // a SQLite copy is in the session directory
		errs = append(errs, m.dropClones(ctx, app, s))
	}
	if err := os.RemoveAll(m.dir(s.ID)); err != nil {
		errs = append(errs, errors.New("shadow: cannot remove the session directory"))
	}
	return errors.Join(errs...)
}

// dropClones removes the PostgreSQL clones from the place that holds them.
func (m *Manager) dropClones(ctx context.Context, app config.ShadowApp, s *Session) error {
	p, err := m.branches(app, s)
	if err != nil {
		return err
	}
	return errors.Join(m.dropCopy(ctx, p, s, m.dbName(app, s.ID, "shadow")), m.dropCopy(ctx, p, s, m.dbName(app, s.ID, "verify")))
}

var errMovedDatabase = errors.New("shadow: the database, or the provider of its copies, is configured at another address than when the session was created; the copies there are neither used nor removed")

// cleanup removes the copies of a finished session. A failure is recorded in
// the session (cleaned_up false); promoting or discarding again retries it.
func (m *Manager) cleanup(s *Session) *Session {
	ctx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()
	if cur, err := m.read(ctx, s.ID); err != nil {
		return s
	} else if s = cur; s.CleanedUp {
		return s
	}
	app, err := m.app(s.App, s.Tenant)
	if err == nil {
		err = m.removeResources(ctx, app, s)
	}
	out, uerr := m.update(ctx, s.ID, "", func(cur *Session) error {
		cur.CleanedUp, cur.Unsure = err == nil, s.Unsure
		if err != nil {
			return m.event(cur, "cleanup_failed", "seigo", "Some shadow copies could not be removed", map[string]any{"wrong_database": errors.Is(err, errMovedDatabase), "unsure_copies": len(cur.Unsure)})
		}
		cur.Lease = nil
		return m.event(cur, "cleaned_up", "seigo", "Shadow copies removed", nil)
	})
	if uerr != nil {
		return s
	}
	return out
}

// Get returns a session the caller may see.
func (m *Manager) Get(ctx context.Context, c Caller, id string) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	return s.view(), nil
}

// List returns the sessions the caller may see, newest first.
func (m *Manager) List(ctx context.Context, c Caller) ([]*Session, error) {
	all, err := m.Store.ListKV(ctx, kvNamespace)
	if err != nil {
		return nil, err
	}
	out := []*Session{}
	for id := range all {
		s, err := m.load(ctx, c, id)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		s.Events, s.Changes, s.Report, s.Replay = nil, nil, nil, nil
		out = append(out, s.view())
	}
	slices.SortFunc(out, func(a, b *Session) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	return out, nil
}

// Discard ends a session without touching production. A promotion that has
// started can only go forward, so it cannot be discarded.
func (m *Manager) Discard(ctx context.Context, c Caller, id string) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if !s.finished() {
		if _, err := m.update(ctx, id, "", func(cur *Session) error {
			if m.busy(cur) {
				return ErrBusy
			}
			if cur.State == StatePromoting || cur.State == StatePromoted || cur.State == StatePartial {
				return fmt.Errorf("%w (it is %s)", ErrState, cur.State)
			}
			cur.State, cur.Op, cur.Witness = StateDiscarded, nil, nil
			return m.event(cur, "discarded", c.Principal, "Session discarded; production is unchanged", nil)
		}); err != nil {
			return nil, err
		}
	}
	return m.cleanup(s).view(), nil
}

// mutate runs an agent's change to its own open session and voids the witness.
func (m *Manager) mutate(ctx context.Context, c Caller, id string, fn func(*Session, config.ShadowApp) error) (*Session, error) {
	s, err := m.load(ctx, c, id)
	if err != nil {
		return nil, err
	}
	if s.CreatedBy != c.Principal {
		return nil, fmt.Errorf("%w: only the agent that created the session may change it", ErrForbidden)
	}
	if err := m.checkCreator(s); err != nil {
		return nil, err
	}
	app, err := m.app(s.App, s.Tenant)
	if err != nil {
		return nil, err
	}
	return m.update(ctx, id, "", func(cur *Session) error {
		if m.busy(cur) {
			return ErrBusy
		}
		if cur.State != StateOpen && cur.State != StateVerified {
			return fmt.Errorf("%w (it is %s)", ErrState, cur.State)
		}
		if len(cur.Events) >= maxEvents {
			return fmt.Errorf("%w: too many operations; discard it and start again", ErrState)
		}
		cur.State, cur.Witness = StateOpen, nil
		return fn(cur, app)
	})
}

// changesFromCode reports whether migrations in the repository are the only
// source of database changes.
func changesFromCode(s *Session, app config.ShadowApp) bool {
	return s.Surfaces.Code && app.MigrationsDir != ""
}

// SetChanges replaces the database changes of a session that has no
// migrations directory.
func (m *Manager) SetChanges(ctx context.Context, c Caller, id string, changes []Change) (*Session, error) {
	s, err := m.mutate(ctx, c, id, func(s *Session, app config.ShadowApp) error {
		if !s.Surfaces.Database || changesFromCode(s, app) {
			return fmt.Errorf("%w: this session takes its database changes from migration files, or has no database", ErrInvalid)
		}
		if len(changes) > maxChanges {
			return fmt.Errorf("%w: more than %d changes", ErrInvalid, maxChanges)
		}
		for _, ch := range changes {
			if strings.TrimSpace(ch.Name) == "" {
				return fmt.Errorf("%w: every change needs a name", ErrInvalid)
			}
		}
		if _, err := planChanges(app.Database.Driver, changes); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		d, err := changesDigest(changes)
		if err != nil {
			return err
		}
		s.Changes = changes
		return m.event(s, "changes_set", c.Principal, "Database changes replaced", map[string]any{"count": len(changes), "changes_digest": d})
	})
	if err != nil {
		return nil, err
	}
	return s.view(), nil
}

func changesDigest(c []Change) (string, error) {
	return digest("seigo.shadow-changes.v1", append([]Change{}, c...))
}
func intentsDigest(i []Intent) (string, error) {
	return digest("seigo.shadow-intents.v1", append([]Intent{}, i...))
}

func isChanges(want string, c []Change) bool {
	got, err := changesDigest(c)
	return err == nil && got == want
}
func isIntents(want string, i []Intent) bool {
	got, err := intentsDigest(i)
	return err == nil && got == want
}

// Rehearsal is the simulated answer to an API call.
type Rehearsal struct {
	Status       int
	Body         string
	Intent       Intent
	Deduplicated bool
	// Violation, when set, will fail verification until the rehearsal is reset.
	Violation string
}

// Rehearse records an API call without sending it. call.Key is the agent's
// idempotency key, or empty. policyErr is the target's content-policy refusal.
func (m *Manager) Rehearse(ctx context.Context, c Caller, id string, call Intent, policyErr error) (*Rehearsal, error) {
	var out *Rehearsal
	_, err := m.mutate(ctx, c, id, func(s *Session, app config.ShadowApp) error {
		in, r := call, &Rehearsal{} // the store may run this function again
		out = r
		violate := func(why string) error {
			r.Violation = fmt.Sprintf("%s %s %s: %s", in.Target, in.Method, in.Path, why)
			s.Violations = append(s.Violations, r.Violation)
			return m.event(s, "api_violation", c.Principal, r.Violation, nil)
		}
		if !s.Surfaces.API {
			return fmt.Errorf("%w: this session has no API surface", ErrInvalid)
		}
		i := slices.IndexFunc(app.API, func(a config.ShadowAPI) bool { return a.Target == in.Target })
		if i < 0 || !app.API[i].Allows(in.Method, in.Path) {
			return violate("the app does not allow this call")
		}
		if policyErr != nil {
			return violate("denied by the target's policy")
		}
		if err := checkPlaceholders(app.API, in); err != nil {
			return violate(err.Error())
		}
		rule, calls := app.API[i], 0
		op, err := in.operation()
		if err != nil {
			return err
		}
		if _, err := intentsDigest([]Intent{in}); err != nil { // or no witness could cover it
			return err
		}
		in.Explicit = in.Key != ""
		for _, old := range s.Intents {
			if old.Target != in.Target {
				continue
			}
			calls++
			oldOp, err := old.operation()
			if err != nil {
				return err
			}
			sameOp, sameKey := oldOp == op, in.Explicit && old.Explicit && old.Key == in.Key
			switch {
			case sameOp && (sameKey || !in.Explicit && !old.Explicit): // a retry
				*r = simulate(rule, s.ID, old)
				r.Deduplicated = true
				return nil
			case sameKey:
				return violate("idempotency key " + in.Key + " was already used for a different call")
			case sameOp:
				return violate(fmt.Sprintf("duplicate of call %d under a different idempotency key", old.Seq))
			}
		}
		if calls >= rule.MaxCalls {
			return violate(fmt.Sprintf("more than max_calls (%d)", rule.MaxCalls))
		}
		in.Seq = len(s.Intents) + 1
		if !in.Explicit {
			in.Key = fmt.Sprintf("shadow-%s-%d", s.ID, in.Seq)
		}
		s.Intents = append(s.Intents, in)
		*r = simulate(rule, s.ID, in)
		return m.event(s, "api_rehearsed", c.Principal, fmt.Sprintf("Recorded %s %s %s; nothing was sent", in.Target, in.Method, in.Path),
			map[string]any{"seq": in.Seq, "operation_digest": op})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func simulate(rule config.ShadowAPI, session string, in Intent) Rehearsal {
	r := Rehearsal{Status: rule.SimulateStatus, Body: rule.SimulateBody, Intent: in}
	if r.Status == 0 {
		r.Status = 200
	}
	if r.Body == "" {
		r.Body = `{"id":"` + shadowIDToken + `","shadow":true}`
	}
	r.Body = strings.ReplaceAll(r.Body, shadowIDToken, shadowID(session, in.Seq))
	return r
}

// ResetRehearsal forgets the recorded calls and violations. The signed event
// history keeps them.
func (m *Manager) ResetRehearsal(ctx context.Context, c Caller, id string) (*Session, error) {
	s, err := m.mutate(ctx, c, id, func(s *Session, _ config.ShadowApp) error {
		n := len(s.Violations)
		s.Intents, s.Violations = nil, nil
		return m.event(s, "api_reset", c.Principal, "API rehearsal reset", map[string]any{"violations_dropped": n})
	})
	if err != nil {
		return nil, err
	}
	return s.view(), nil
}

// policyRev changes when the app's rules or a target's policy change.
func (m *Manager) policyRev(app config.ShadowApp) (string, error) {
	revs := map[string]string{}
	for _, a := range app.API {
		revs[a.Target] = m.PolicyRevision(a.Target)
	}
	return digest("seigo.shadow-policy.v1", map[string]any{"app": app, "targets": revs})
}

// Stored reads a session without a manager, for offline export. The caller
// checks what it relies on: see Session.CheckReceipt.
func Stored(ctx context.Context, st store.Backend, id string) (*Session, error) {
	raw, ok, err := st.GetKV(ctx, kvNamespace, id)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	s := &Session{}
	if err := json.Unmarshal(raw, s); err != nil {
		return nil, fmt.Errorf("shadow: session %s is unreadable", id)
	}
	return s, nil
}

// StoredAll reads every session, without its history, for the owner of the
// store. Unreadable ones are an error.
func StoredAll(ctx context.Context, st store.Backend) ([]*Session, error) {
	all, err := st.ListKV(ctx, kvNamespace)
	if err != nil {
		return nil, err
	}
	out := make([]*Session, 0, len(all))
	for id, raw := range all {
		s := &Session{}
		if err := json.Unmarshal(raw, s); err != nil {
			return nil, fmt.Errorf("shadow: session %s is unreadable", id)
		}
		s.Events = nil
		out = append(out, s)
	}
	return out, nil
}
