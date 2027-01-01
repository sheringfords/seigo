package shadow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/reconcile"
)

// DBBranchProvider makes the isolated copies ("branches") of an app's
// production database that a session works on. The agent and each verification
// get a branch of their own, always made of the same source and never of
// another branch: Create has no way to name one.
//
// A provider never writes to production. Reading its schema and running the
// promoted changes stay with the database interface.
type DBBranchProvider interface {
	// Kind is the provider's name in seigo.yaml.
	Kind() string
	// Place is a digest of where the branches are, without credentials.
	Place() (string, error)
	// Prepare checks the source, and fixes the point that the branches of a
	// session start from.
	Prepare(ctx context.Context) (BranchBase, error)
	// Create makes a branch and a login that opens this branch and nothing
	// else. When it fails, it removes what it made. If it cannot tell whether
	// something is left, the error is errUnsureCopy.
	Create(ctx context.Context, name string, base BranchBase) (*DBBranch, error)
	// Inspect looks a branch up, and returns nil when there is none.
	Inspect(ctx context.Context, name string) (*BranchInfo, error)
	// Drop removes a branch with its login. One that does not exist is no error.
	Drop(ctx context.Context, name string) error
}

// BranchBase says what the copies of a session are made of. It is in the
// session's record and holds no credential.
type BranchBase struct {
	Provider string `json:"provider"`
	Place    string `json:"place_digest"`
	// Source is the template database or the parent branch.
	Source string `json:"source,omitempty"`
	// Point tells one state of the source from another: the template's
	// generation or the parent's log position.
	Point string `json:"point,omitempty"`
	// Ready is false until Prepare has run. A pushed session prepares its copies
	// when it is first verified, if it needs any.
	Ready bool `json:"ready"`
	// Isolation is the isolation_mode of the copies, if it is not the default.
	// OpenDatabases are then the other databases that the login of the last copy
	// can connect to.
	Isolation     string   `json:"isolation,omitempty"`
	OpenDatabases []string `json:"open_databases,omitempty"`
	// Masking says what was masked in Source itself, so that no copy of it needs
	// masking again. It is nil if Source is as production was.
	Masking *MaskingRecord `json:"masking,omitempty"`
}

// DBBranch is a new branch. Access is not stored anywhere.
type DBBranch struct {
	Name   string
	Access dbAccess
	Base   BranchBase
	// Masking says what was masked before the branch was returned.
	Masking *MaskingRecord
}

// BranchInfo is what a provider knows about an existing branch.
type BranchInfo struct {
	Name  string
	ID    string
	State string
}

// DatabaseCopy tells in a report which copy a verification used, or why it
// made none.
type DatabaseCopy struct {
	Made    bool        `json:"made"`
	Skipped string      `json:"skipped,omitempty"`
	Base    *BranchBase `json:"base,omitempty"`
	// Masking says what was masked in the copy, if the app has masking.
	Masking *MaskingRecord `json:"masking,omitempty"`
}

func (c *DatabaseCopy) String() string {
	switch {
	case c == nil:
		return ""
	case !c.Made:
		return "skipped: " + c.Skipped
	case c.Base == nil:
		return "made"
	}
	out := strings.TrimSpace("made by " + c.Base.Provider + " " + c.Base.Source)
	if c.Base.Isolation != "" {
		out += ", isolation " + c.Base.Isolation
	}
	if c.Masking != nil {
		out += fmt.Sprintf(", %d columns masked", len(c.Masking.Columns))
	}
	return out
}

// openBranches returns the configured provider. snapshot and base are the file
// and the database of the dump provider: see dumpBranches.
func openBranches(c *config.ShadowDatabase, snapshot, base string) (DBBranchProvider, error) {
	switch c.BranchProvider() {
	case config.BranchDump:
		return openDump(c, snapshot, base)
	case config.BranchTemplate:
		return openTemplate(c)
	case config.BranchNeon:
		return openNeon(c)
	}
	return nil, errors.New("shadow: unknown database branch provider") // never fall back to another one
}

// branches opens the provider that holds the copies of s. If the configuration
// names another place now, a removal there would find nothing and look like
// success while the copies of production stay behind.
func (m *Manager) branches(app config.ShadowApp, s *Session) (DBBranchProvider, error) {
	if app.Database == nil || app.Database.Driver != s.DatabaseDriver {
		return nil, errMovedDatabase
	}
	want := s.Copies
	if want == nil { // a session of an earlier version
		want = &BranchBase{Provider: config.BranchDump, Place: s.Destinations["database"], Ready: true}
	}
	var p DBBranchProvider
	var err error
	switch want.Provider {
	case app.Database.BranchProvider():
		p, err = openBranches(app.Database, m.snapshot(s.ID), copiesBase(s.ID))
	case config.BranchDump: // needs nothing that another provider took away
		p, err = openDump(app.Database, m.snapshot(s.ID), copiesBase(s.ID))
	default:
		return nil, errMovedDatabase
	}
	if err != nil {
		return nil, err
	}
	if now, err := p.Place(); err != nil || now != want.Place {
		return nil, errors.Join(errMovedDatabase, err)
	}
	return p, nil
}

// base is what the next copy of s is made of.
func (s *Session) base() BranchBase {
	if s.Copies == nil {
		return BranchBase{Provider: config.BranchDump, Place: s.Destinations["database"], Ready: true}
	}
	return *s.Copies
}

// copyDatabase makes a branch for s. The first one also fixes, in s, what all
// of the session's branches are made of. A branch that has to be masked is
// returned masked or not at all.
func (m *Manager) copyDatabase(ctx context.Context, app config.ShadowApp, s *Session, name string) (*DBBranch, error) {
	if app.Database != nil { // before anything is read from production
		if m.RequireMasking {
			if err := app.Database.CheckMaskingStrict(); err != nil {
				return nil, fmt.Errorf("shadow: %w", err)
			}
		} else if err := app.Database.CheckMasking(); err != nil {
			return nil, fmt.Errorf("shadow: %w", err)
		}
	}
	p, err := m.branches(app, s)
	if err != nil {
		return nil, err
	}
	if done := s.base().Masking; done != nil { // also if the configuration has no masking any more
		if now, err := maskingRules(app.Database); err != nil {
			return nil, err
		} else if now != done.RulesDigest {
			return nil, errors.New("shadow: the source of the session's database copies was made with other masking than is configured now; create a new session")
		}
	}
	masking, made := app.Database.Masking, name
	var key maskKey
	if masking != nil {
		if key, err = readMaskKey(masking.KeyEnv); err != nil {
			return nil, err
		}
		if d, ok := p.(dumpBranches); ok {
			d.mask = func(ctx context.Context, a dbAccess) (*MaskingRecord, error) {
				return m.maskCopy(ctx, app.Database, a, key)
			}
			p = d
		}
		if app.Database.Driver == "sqlite" {
			made = m.rawCopy(s.ID, name)
			if err := p.Drop(ctx, made); err != nil { // left by a crash
				return nil, err
			}
		}
	}
	if !s.base().Ready {
		db, err := openDatabase(app.Database)
		if err != nil {
			return nil, err
		}
		if s.Owners, err = productionOwners(ctx, db); err != nil { // before the snapshot: a later change is then noticed
			return nil, err
		}
		base, err := p.Prepare(ctx)
		if err != nil {
			return nil, err
		}
		base.Provider, base.Place = s.Copies.Provider, s.Copies.Place
		*s.Copies = base
	}
	if s.Copies == nil { // a session of an earlier version: what Create finds out has to stay
		b := s.base()
		s.Copies = &b
	}
	b, err := p.Create(ctx, made, s.base())
	if err != nil {
		if errors.Is(err, errUnsureCopy) {
			if s.Unsure == nil {
				s.Unsure = map[string]string{}
			}
			s.Unsure[name] = m.timestamp()
		}
		return nil, err
	}
	*s.Copies = b.Base
	b.Masking = b.Base.Masking
	// Each time: the source or production may have changed since the last copy.
	if p.Kind() != config.BranchDump {
		if err := sameSchema(ctx, app.Database, b.Access); err != nil {
			return nil, errors.Join(err, dropBranch(context.WithoutCancel(ctx), p, b.Name))
		}
	}
	if masking != nil && b.Masking == nil {
		if b.Masking, err = m.maskCopy(ctx, app.Database, b.Access, key); err == nil && made != name {
			// A new file, which has no page of the old one.
			if err = (sqliteDB{path: made}).snapshot(ctx, name); err == nil {
				err = p.Drop(ctx, made)
			}
			b.Name, b.Access.Database = name, name
		}
		if err != nil {
			gone := context.WithoutCancel(ctx)
			err = errors.Join(err, dropBranch(gone, p, made))
			if made != name {
				err = errors.Join(err, dropBranch(gone, p, name))
			}
			return nil, err
		}
	}
	s.Copies.Ready = true
	b.Base.Ready = true
	return b, nil
}

var errUnsureCopy = errors.New("shadow: it is not known whether a database copy was made; it is looked for again when the session is discarded")

// unsureQuiet is how long after a doubtful creation a copy may still turn up.
const unsureQuiet = 15 * time.Minute

// dropCopy is dropBranch for a session. If the creation of the copy was
// doubtful, that it is not there proves nothing until unsureQuiet is over.
func (m *Manager) dropCopy(ctx context.Context, p DBBranchProvider, s *Session, name string) error {
	at, unsure := s.Unsure[name]
	found := false
	if unsure {
		b, err := p.Inspect(ctx, name)
		if err != nil {
			return err
		}
		found = b != nil
	}
	if err := dropBranch(ctx, p, name); err != nil || !unsure {
		return err
	}
	since, err := time.Parse(time.RFC3339Nano, at)
	if !found && (err != nil || m.Now().Sub(since) < unsureQuiet) {
		return fmt.Errorf("%w: %w; try again %s after the attempt at %s", ErrState, errUnsureCopy, unsureQuiet, at)
	}
	delete(s.Unsure, name)
	return nil
}

// dropBranch removes a branch and makes sure that it is gone.
func dropBranch(ctx context.Context, p DBBranchProvider, name string) error {
	ctx, cancel := context.WithTimeout(ctx, cleanupTimeout)
	defer cancel()
	if err := p.Drop(ctx, name); err != nil {
		return err
	}
	left, err := p.Inspect(ctx, name)
	if err == nil && left != nil {
		err = errors.New("shadow: a database copy is still there after its removal")
	}
	return err
}

// sameSchema refuses a copy whose schema differs from production. Promotion would refuse
// it too, but only after the agent has done its work.
func sameSchema(ctx context.Context, c *config.ShadowDatabase, copied dbAccess) error {
	db, err := openDatabase(c)
	if err != nil {
		return err
	}
	read := func(conn *dbConn, err error) (string, error) {
		if err != nil {
			return "", err
		}
		defer conn.close()
		if err := conn.begin(ctx); err != nil {
			return "", err
		}
		defer conn.rollback()
		st, err := conn.state(ctx, false) // the catalog only
		if err != nil {
			return "", err
		}
		return st.schemaDigest()
	}
	want, err1 := read(db.production(ctx))
	got, err2 := read(copied.open(ctx))
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	if got != want {
		return errors.New("shadow: the source of the database copies has another schema than production; refresh the template (seigo shadow refresh-template), or start a new session if the copies are branches")
	}
	return nil
}

// noDatabaseWork says why this verification needs no copy of the database, or
// returns "" when it needs one. It needs one unless every sign of database work
// is ruled out, and the operator has said that the commands do not read it.
func (m *Manager) noDatabaseWork(ctx context.Context, app config.ShadowApp, s *Session, changes []Change, w *Witness) (string, error) {
	if !app.Database.SkipUnchanged || len(changes) > 0 {
		return "", nil
	}
	if app.Replay != nil && replayApplies(s) {
		return "", nil // the served app reads its database
	}
	if !s.Surfaces.Code {
		return "the session records no database change", nil
	}
	if !changesFromCode(s, app) {
		return "", nil // nobody looked for migrations in the code
	}
	files, err := reconcile.ChangedPaths(ctx, app.Repository, w.BaseSHA, w.CombinedTree)
	if err != nil {
		return "", err
	}
	if slices.ContainsFunc(files, func(f string) bool { return databaseFile(app.MigrationsDir, f) }) {
		return "", nil
	}
	return "the candidate has no new migration and changes no file that looks like one", nil
}

// databaseFile reports whether a changed file may be about the database, also
// outside of the directory that Seigo takes migrations from. It is wrong on the
// side of making a copy.
func databaseFile(migrations, file string) bool {
	lower := strings.ToLower(file)
	if dir := strings.ToLower(migrations); dir == "." || lower == dir || strings.HasPrefix(lower, dir+"/") {
		return true
	}
	switch path.Ext(lower) {
	case ".sql", ".ddl", ".psql", ".prisma", ".dbml":
		return true
	}
	for _, sign := range []string{"migrat", "schema", "database", "alembic", "flyway", "liquibase", "changelog"} {
		if strings.Contains(lower, sign) {
			return true
		}
	}
	return slices.ContainsFunc(strings.FieldsFunc(lower, func(r rune) bool { return r < 'a' || r > 'z' }), func(word string) bool {
		return slices.Contains([]string{"db", "sql", "ddl", "model", "models", "entity", "entities"}, word)
	})
}

// --- The default provider: a snapshot in a file ---

// dumpBranches takes one snapshot per session, and makes each copy of it. With
// SQLite the snapshot is a file. With PostgreSQL it is the database base on
// production's own server: pg_dump writes snapshot, pg_restore reads it into
// base, and the file is removed. Nobody can connect to base.
type dumpBranches struct {
	db             database
	snapshot, base string
	// mask masks base before a copy can be made of it. It may be nil.
	mask func(context.Context, dbAccess) (*MaskingRecord, error)
}

// copiesBase follows from the session, so that a removal finds a base which a
// crash kept out of the record.
func copiesBase(session string) string { return "seigo_base_" + session }

func openDump(c *config.ShadowDatabase, snapshot, base string) (DBBranchProvider, error) {
	db, err := openDatabase(c)
	if err != nil {
		return nil, err
	}
	return dumpBranches{db: db, snapshot: snapshot, base: base}, nil
}

func (d dumpBranches) Kind() string           { return config.BranchDump }
func (d dumpBranches) Place() (string, error) { return d.db.identity() }

func (d dumpBranches) Prepare(ctx context.Context) (BranchBase, error) {
	// A crash may have left half of one.
	if err := os.Remove(d.snapshot); err != nil && !errors.Is(err, os.ErrNotExist) {
		return BranchBase{}, errors.New("shadow: cannot replace the snapshot")
	}
	pg, ok := d.db.(pgDB)
	if !ok {
		return BranchBase{}, d.db.snapshot(ctx, d.snapshot)
	}
	if err := pg.snapshot(ctx, d.snapshot); err != nil {
		return BranchBase{}, errors.Join(err, d.removeDump())
	}
	return d.restoreBase(ctx, pg, BranchBase{})
}

// restoreBase makes base of the dump, and removes the dump whether that worked
// or not.
func (d dumpBranches) restoreBase(ctx context.Context, pg pgDB, b BranchBase) (BranchBase, error) {
	err := pg.drop(ctx, d.base) // left by a crash
	if err == nil {
		b.Masking, err = pg.restoreBase(ctx, d.snapshot, d.base, d.mask)
	}
	if err := errors.Join(err, d.removeDump()); err != nil {
		return BranchBase{}, err
	}
	b.Source = d.base
	return b, nil
}

func (d dumpBranches) removeDump() error {
	if err := os.Remove(d.snapshot); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("shadow: cannot remove the dump of production")
	}
	return nil
}

func (d dumpBranches) Create(ctx context.Context, name string, base BranchBase) (*DBBranch, error) {
	pg, ok := d.db.(pgDB)
	if !ok {
		a, err := d.db.clone(ctx, d.snapshot, name)
		if err != nil {
			return nil, err
		}
		return &DBBranch{Name: name, Access: a, Base: base}, nil
	}
	if base.Source == "" { // a session of an earlier version, which kept its dump
		if _, err := os.Stat(d.snapshot); err != nil {
			// A new dump would have other rows than the session's first copy.
			return nil, errors.New("shadow: the snapshot of this session is gone; create a new session")
		}
		var err error
		if base, err = d.restoreBase(ctx, pg, base); err != nil {
			return nil, err
		}
	}
	a, err := pg.cloneBase(ctx, base.Source, name)
	if err != nil {
		return nil, err
	}
	if pg.managed {
		base.Isolation = config.IsolationManaged
		if base.OpenDatabases, err = pg.openTo(ctx, name); err != nil {
			return nil, errors.Join(err, pg.undo(ctx, name))
		}
	}
	return &DBBranch{Name: name, Access: a, Base: base}, nil
}

func (d dumpBranches) Inspect(ctx context.Context, name string) (*BranchInfo, error) {
	if pg, ok := d.db.(pgDB); ok {
		return pg.inspect(ctx, name)
	}
	if _, err := os.Stat(name); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, errors.New("shadow: cannot look at the shadow database")
	}
	return &BranchInfo{Name: name, State: "ready"}, nil
}

func (d dumpBranches) Drop(ctx context.Context, name string) error { return d.db.drop(ctx, name) }

// inspect looks for the database and for the role of a copy.
func (d pgDB) inspect(ctx context.Context, name string) (*BranchInfo, error) {
	c, err := d.production(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	found, err := c.strings(ctx, "SELECT 'database '||oid FROM pg_database WHERE datname=$1 UNION ALL SELECT 'role '||oid FROM pg_roles WHERE rolname=$1 ORDER BY 1", name)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	info := &BranchInfo{Name: name, ID: found[0], State: "ready"}
	if len(found) != 2 {
		info.State = "incomplete"
	}
	return info, nil
}

// takeOver gives everything in the connected copy to role, which so far owns
// nothing: a copy of files has the owners of its source. It runs before anybody
// has the role's password. REASSIGN OWNED also covers whole databases. With
// others, those go back to their owner in the same transaction; without, such
// an owner is an error, because the databases belong to somebody else.
func (c *dbConn) takeOver(ctx context.Context, role string, others bool) error {
	// A foreign server can lead to production, with a login that is stored in it.
	if foreign, err := c.strings(ctx, "SELECT srvname FROM pg_foreign_server ORDER BY 1"); err != nil {
		return err
	} else if len(foreign) > 0 {
		return fmt.Errorf("shadow: the source of the database copies has the foreign server %s, which could lead out of the copy; remove it there", foreign[0])
	}
	owners, err := c.strings(ctx, `SELECT DISTINCT r.rolname::text FROM pg_shdepend d JOIN pg_roles r ON r.oid=d.refobjid
		WHERE d.refclassid='pg_authid'::regclass AND d.deptype='o' AND r.rolname<>$1
		AND d.dbid=(SELECT oid FROM pg_database WHERE datname=current_database()) ORDER BY 1`, role)
	if err != nil {
		return err
	}
	// A subscription would take part in the replication of its source.
	if n, err := c.scalar(ctx, "SELECT count(subname) FROM pg_subscription WHERE subdbid=(SELECT oid FROM pg_database WHERE datname=current_database())"); err != nil {
		return err
	} else if n != "0" {
		return errors.New("shadow: the source of the database copies has a subscription, which a copy would continue; use a source without one")
	}
	if err := c.exec(ctx, "BEGIN"); err != nil {
		return err
	}
	defer c.rollback() // a no-op after the commit
	if others {
		// Transfer the current database first so role becomes pg_database_owner
		// (owning schema public) before REASSIGN OWNED checks schema CREATE rights.
		curDB, err := c.scalar(ctx, "SELECT current_database()")
		if err != nil {
			return err
		}
		if err := c.exec(ctx, "ALTER DATABASE "+ident(curDB)+" OWNER TO "+ident(role)); err != nil {
			return fmt.Errorf("shadow: give the copy to its login: %w", err)
		}
	}
	for _, owner := range owners {
		more, err := c.strings(ctx, `SELECT datname::text FROM pg_database WHERE datdba=(SELECT oid FROM pg_roles WHERE rolname=$1) AND datname<>current_database() ORDER BY 1`, owner)
		if err != nil {
			return err
		}
		if len(more) > 0 && !others {
			return fmt.Errorf("shadow: the role %s owns tables of the template and the database %s; give the tables to a role that owns no database", owner, more[0])
		}
		// Move schemas before REASSIGN OWNED so the new owner already has
		// CREATE on every schema regardless of pg_shdepend scan order.
		schemas, err := c.strings(ctx, `SELECT nspname::text FROM pg_namespace WHERE nspowner=(SELECT oid FROM pg_roles WHERE rolname=$1) AND `+pgUserSchema("oid")+` ORDER BY 1`, owner)
		if err != nil {
			return err
		}
		for _, s := range schemas {
			if err := c.exec(ctx, "ALTER SCHEMA "+ident(s)+" OWNER TO "+ident(role)); err != nil {
				return fmt.Errorf("shadow: give the copy to its login: %w", err)
			}
		}
		if err := c.exec(ctx, "REASSIGN OWNED BY "+ident(owner)+" TO "+ident(role)); err != nil {
			return fmt.Errorf("shadow: give the copy to its login: %w", err)
		}
		for _, db := range more {
			if err := c.exec(ctx, "ALTER DATABASE "+ident(db)+" OWNER TO "+ident(owner)); err != nil {
				return fmt.Errorf("shadow: give the copy to its login: %w", err)
			}
		}
	}
	// What a superuser owns is not listed above and cannot be reassigned. A
	// routine of theirs could run with their rights.
	other := func(catalog, owner, schema string) string {
		return " FROM " + catalog + " x WHERE x." + owner + "<>(SELECT oid FROM pg_roles WHERE rolname=$1) AND " + pgUserSchema("x."+schema) +
			" AND NOT EXISTS (SELECT 1 FROM pg_depend e WHERE e.classid='" + catalog + "'::regclass AND e.objid=x.oid AND e.deptype='e')"
	}
	left, err := c.strings(ctx, "SELECT 'routine '||x.proname"+other("pg_proc", "proowner", "pronamespace")+
		" UNION ALL SELECT 'relation '||x.relname"+other("pg_class", "relowner", "relnamespace")+" AND x.relkind IN ('r','p','v','m','f','S') ORDER BY 1", role)
	if err != nil {
		return err
	}
	if len(left) > 0 {
		return fmt.Errorf("shadow: %s in the source of the database copies belongs to a superuser; give it to an ordinary role", left[0])
	}
	return c.commit(ctx)
}
