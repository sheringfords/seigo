package shadow

import (
	"context"
	"errors"
	"fmt"

	"github.com/sheringfords/seigo/internal/config"
)

// surface opens the surface of an app. s is the session that it works for, or
// nil if only the place of production is asked for.
func (m *Manager) surface(app config.ShadowApp, s *Session) (Surface, error) {
	db := app.Database
	if db == nil {
		return nil, errMovedDatabase
	}
	if db.Driver != config.DriverSurface {
		return &sqlSurface{m: m, app: app, s: s}, nil
	}
	sf, err := openSurface(db.Surface, db.Options)
	if err != nil {
		return nil, err
	}
	return registered{Surface: sf, name: db.Surface}, nil
}

// copies opens the surface that holds the copies of s. If the configuration
// names another one now, a removal there would find nothing and look like
// success while the copies stay behind.
func (m *Manager) copies(app config.ShadowApp, s *Session) (Surface, error) {
	sf, err := m.surface(app, s)
	if err != nil || app.Database.Driver != config.DriverSurface {
		return sf, err // the built-in ones compare the place of their provider
	}
	now, err := sf.Place()
	if err != nil || app.Database.Driver != s.DatabaseDriver || s.Copies == nil || now != s.Copies.Place {
		return nil, errors.Join(errMovedDatabase, err)
	}
	return sf, nil
}

// copiesOf says where the copies of a new session will be.
func (m *Manager) copiesOf(app config.ShadowApp, s *Session) (*BranchBase, error) {
	at := interface{ Place() (string, error) }(nil)
	kind := ""
	if app.Database.Driver == config.DriverSurface {
		sf, err := m.surface(app, s)
		if err != nil {
			return nil, err
		}
		at, kind = sf, app.Database.Surface
	} else {
		p, err := openBranches(app.Database, m.snapshot(s.ID), copiesBase(s.ID))
		if err != nil {
			return nil, err
		}
		at, kind = p, p.Kind()
	}
	place, err := at.Place()
	if err != nil {
		return nil, err
	}
	return &BranchBase{Provider: kind, Place: place}, nil
}

// CheckSurfaces reports an app whose surface this program does not have.
func CheckSurfaces(c *config.ShadowConfig) error {
	if c == nil {
		return nil
	}
	for name, app := range c.Apps {
		if app.Database == nil || app.Database.Driver != config.DriverSurface {
			continue
		}
		surfacesMu.RLock()
		_, ok := surfaces[app.Database.Surface]
		surfacesMu.RUnlock()
		if !ok {
			return fmt.Errorf("shadow app %q: this program has no surface %q", name, app.Database.Surface)
		}
	}
	return nil
}

// sqlSurface is the built-in surface: PostgreSQL, with the providers of copies
// in branch.go, and SQLite.
type sqlSurface struct {
	m   *Manager
	app config.ShadowApp
	s   *Session
}

func (d *sqlSurface) Place() (string, error) {
	db, err := openDatabase(d.app.Database)
	if err != nil {
		return "", err
	}
	return db.identity()
}

func (d *sqlSurface) Clone(ctx context.Context, name string) (*Copy, error) {
	b, err := d.m.copyDatabase(ctx, d.app, d.s, name)
	if err != nil {
		return nil, err
	}
	return &Copy{Name: b.Name, Driver: b.Access.Driver, Address: b.Access.Database, masking: b.Masking}, nil
}

func (d *sqlSurface) Verify(ctx context.Context, c *Copy, changes []Change) (*Checked, error) {
	r, w := &Report{}, &Witness{}
	if err := applyToShadow(ctx, d.app.Database, c.access(), changes, r, w); err != nil {
		return nil, err
	}
	return &Checked{Failures: r.Failures, Before: w.SchemaBefore, After: w.SchemaAfter, Content: w.ShadowDBDigest, Diff: r.Database,
		schemaTx: w.SchemaTx, online: w.Online, migration: r.Migration}, nil
}

func (d *sqlSurface) Digest(ctx context.Context, c *Copy) (string, error) {
	return contentDigest(ctx, c.access())
}

func (d *sqlSurface) Cleanup(ctx context.Context, name string) error {
	p, err := d.m.branches(d.app, d.s)
	if err != nil {
		return err
	}
	return d.m.dropCopy(ctx, p, d.s, name)
}

func (d *sqlSurface) Promote(ctx context.Context, session string) (SurfacePromotion, error) {
	db, err := openDatabase(d.app.Database)
	if err != nil {
		return nil, err
	}
	conn, err := db.promotion(ctx)
	if err != nil {
		return nil, err
	}
	// An earlier attempt that still works there could commit after the next
	// question, so keep it out until the promotion is over.
	unlock, err := conn.lockSession(ctx, session)
	if err != nil {
		conn.close()
		return nil, err
	}
	return &sqlPromotion{m: d.m, app: d.app, s: d.s, conn: conn, unlock: unlock}, nil
}

// sqlPromotion is the connection of one promotion.
type sqlPromotion struct {
	m      *Manager
	app    config.ShadowApp
	s      *Session
	conn   *dbConn
	unlock func()
	// refused is true once transact has made sure that nothing was committed.
	refused bool
}

func (p *sqlPromotion) Close() {
	p.unlock()
	p.conn.close()
}

func (p *sqlPromotion) Applied(ctx context.Context, changesDigest string) (bool, error) {
	if p.refused {
		return false, nil
	}
	return p.conn.applied(ctx, p.s.ID, changesDigest)
}

// Apply runs both phases of the change, or what is left of them.
func (p *sqlPromotion) Apply(ctx context.Context, c Candidate) error {
	plan, err := planChanges(p.conn.dialect, c.Changes)
	if err != nil {
		return err
	}
	done, err := p.conn.applied(ctx, p.s.ID, c.ChangesDigest)
	if err != nil {
		return unknown(err)
	}
	if !done {
		if err := p.transact(ctx, p.conn, plan.tx); err != nil {
			return err
		}
		if p.m.crashAt("after-transaction") {
			return errCrashed
		}
	}
	builds := func(ctx context.Context) error { return p.conn.promoteOnline(ctx, plan.online, p.s.Witness.Online) }
	if len(plan.online) == 0 {
		return builds(ctx)
	}
	return c.Slow(ctx, builds)
}
