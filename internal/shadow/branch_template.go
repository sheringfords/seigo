package shadow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

// templateBranches copies a golden database with CREATE DATABASE ... TEMPLATE
// ... STRATEGY FILE_COPY. PostgreSQL 18 can clone the files instead (see
// file_copy_method), which takes about the same time for any size on a file
// system that shares blocks. Production is not read for a copy, only when the
// operator refreshes the template.
//
// Every copy is made of the template. No session ever connects to it, and a
// template that accepts connections is refused: that is also why production
// itself can never be one.
type templateBranches struct {
	admin    pgDB // the cluster of the template and the copies
	template string
	method   string
}

func openTemplate(c *config.ShadowDatabase) (templateBranches, error) {
	d := pgDB{binDir: c.PGBinDir}
	var err error
	if d.dsn, d.url, d.cfg, err = readDSN(c.Branch.DSNEnv); err != nil {
		return templateBranches{}, err
	}
	return templateBranches{admin: d, template: c.Branch.Template, method: c.Branch.FileCopyMethod}, nil
}

func (t templateBranches) Kind() string { return config.BranchTemplate }

func (t templateBranches) Place() (string, error) {
	return digest("seigo.shadow-copies.v1", []any{config.BranchTemplate, fmt.Sprintf("%s:%d", t.admin.cfg.Host, t.admin.cfg.Port)})
}

// ready connects to the cluster and checks the template. It returns the
// template's generation: a new one is another database with another OID.
func (t templateBranches) ready(ctx context.Context) (_ *dbConn, generation string, err error) {
	c, err := t.admin.production(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		if err != nil {
			c.close()
		}
	}()
	if err := c.fileCopy(ctx, t.method); err != nil {
		return nil, "", err
	}
	found, err := c.strings(ctx, "SELECT concat_ws(' ', oid, datistemplate, datallowconn) FROM pg_database WHERE datname=$1", t.template)
	if err != nil {
		return nil, "", err
	}
	if len(found) == 0 {
		return nil, "", fmt.Errorf("shadow: the template database %s does not exist; run seigo shadow refresh-template", t.template)
	}
	f := strings.Fields(found[0])
	if len(f) != 3 || f[1] != "t" || f[2] != "f" {
		return nil, "", fmt.Errorf("shadow: the database %s is no golden template: it must have IS_TEMPLATE true and ALLOW_CONNECTIONS false", t.template)
	}
	return c, f[0], nil
}

// fileCopy makes sure that STRATEGY FILE_COPY exists and works as configured.
func (c *dbConn) fileCopy(ctx context.Context, method string) error {
	version, err := c.scalar(ctx, "SELECT current_setting('server_version_num')::int")
	if err != nil {
		return err
	}
	v, err := strconv.Atoi(version)
	if err != nil {
		return err
	}
	if method, err = copyMethod(v, method); err != nil || method == "" {
		return err
	}
	if err := c.exec(ctx, "SELECT set_config('file_copy_method', $1, false)", method); err != nil {
		return fmt.Errorf("shadow: this server cannot do file_copy_method %s; file_copy_method: copy in seigo.yaml makes full copies: %w", method, err)
	}
	return nil
}

// copyMethod is what to set file_copy_method to on a server of this version,
// or "" where it does not exist and the operator asked for full copies.
func copyMethod(version int, configured string) (string, error) {
	switch {
	case version >= 180000 && configured == "":
		return "clone", nil
	case version >= 180000:
		return configured, nil
	case configured != "copy":
		return "", errors.New("shadow: branch provider pg_template needs PostgreSQL 18 to clone files; file_copy_method: copy allows full copies with PostgreSQL 15 to 17")
	case version < 150000:
		return "", errors.New("shadow: branch provider pg_template needs PostgreSQL 15 or later (STRATEGY FILE_COPY)")
	}
	return "", nil
}

func (t templateBranches) Prepare(ctx context.Context) (BranchBase, error) {
	c, generation, err := t.ready(ctx)
	if err != nil {
		return BranchBase{}, err
	}
	c.close()
	return BranchBase{Source: t.template, Point: generation}, nil
}

func (t templateBranches) Create(ctx context.Context, name string, base BranchBase) (_ *DBBranch, err error) {
	c, generation, err := t.ready(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	defer func() {
		if err != nil {
			err = errors.Join(err, t.admin.undo(ctx, name))
		}
	}()
	password, err := t.admin.newLogin(ctx, c, name)
	if err != nil {
		return nil, err
	}
	if err := c.newDatabase(ctx, name, "TEMPLATE "+ident(t.template)+" STRATEGY FILE_COPY"); err != nil {
		return nil, err
	}
	// A refresh may have put another template under the name meanwhile.
	if now, err := c.strings(ctx, "SELECT oid::text FROM pg_database WHERE datname=$1", t.template); err != nil {
		return nil, err
	} else if len(now) != 1 || now[0] != generation {
		return nil, errors.New("shadow: the template was replaced while it was copied; try again")
	}
	inside, err := openConn(ctx, "postgres", t.admin.address(t.admin.cfg.User, t.admin.cfg.Password, name))
	if err != nil {
		return nil, err
	}
	defer inside.close()
	if err := inside.takeOver(ctx, name, false); err != nil {
		return nil, err
	}
	if err := c.limitClone(ctx, name); err != nil {
		return nil, err
	}
	// The template may be a newer one than the session began with. The report
	// says which, and a promotion compares the schema with production's.
	base.Source, base.Point = t.template, generation
	return &DBBranch{Name: name, Access: dbAccess{Driver: "postgres", Database: t.admin.address(name, password, name)}, Base: base}, nil
}

func (t templateBranches) Inspect(ctx context.Context, name string) (*BranchInfo, error) {
	return t.admin.inspect(ctx, name)
}

func (t templateBranches) Drop(ctx context.Context, name string) error {
	return t.admin.drop(ctx, name)
}

// --- The golden template ---

// goldenComment starts the comment on a template that Seigo made. Seigo
// replaces no other database.
const goldenComment = "seigo-golden/1 "

type goldenNote struct {
	Owner string `json:"owner"` // of the tables in it
	At    string `json:"at"`
}

// goldenBuild names a template while it is made, or until it is removed. The
// role that owns the tables keeps this name.
var goldenBuild = regexp.MustCompile(`^seigo_golden_[0-9a-f]{16}$`)

// goldenLock keeps two refreshes on one server apart.
const goldenLock = "seigo.shadow-golden"

// RefreshTemplate dumps production, restores it on the cluster of the copies
// and puts the result in the place of the app's template in one step. Copies
// that exist do not depend on the old one. If anything fails, the old template
// stays. It returns the new generation.
func RefreshTemplate(ctx context.Context, cfg *config.ShadowDatabase) (generation string, err error) {
	if cfg == nil || cfg.BranchProvider() != config.BranchTemplate {
		return "", errors.New("shadow: the app's database has no branch provider pg_template")
	}
	t, err := openTemplate(cfg)
	if err != nil {
		return "", err
	}
	source, err := openPostgres(cfg)
	if err != nil {
		return "", err
	}
	c, err := t.admin.production(ctx)
	if err != nil {
		return "", err
	}
	defer c.close()
	if err := c.fileCopy(ctx, t.method); err != nil {
		return "", err
	}
	unlock, err := c.lockSession(ctx, goldenLock)
	if err != nil {
		if errors.Is(err, ErrIncomplete) {
			err = errors.New("shadow: another refresh is running on this server")
		}
		return "", err
	}
	defer unlock()
	if _, err := c.golden(ctx, t.template); err != nil { // before the long part
		return "", err
	}
	if err := t.sweepGolden(ctx, c); err != nil { // what a crash left
		return "", err
	}

	prod, err := source.production(ctx)
	if err != nil {
		return "", err
	}
	like, err := prod.locale(ctx)
	prod.close()
	if err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp("", "seigo-golden-*") // mode 0700: it is a copy of production
	if err != nil {
		return "", errors.New("shadow: cannot create a directory for the dump")
	}
	defer os.RemoveAll(dir)
	at, file := time.Now().UTC().Format(time.RFC3339), filepath.Join(dir, "dump")
	if err := source.snapshot(ctx, file); err != nil {
		return "", err
	}
	suffix, err := randomHex(8)
	if err != nil {
		return "", err
	}
	name := "seigo_golden_" + suffix
	access, err := t.admin.restore(ctx, c, file, name, like)
	_ = os.Remove(file) // remove the raw pg_dump file immediately after restore
	if err != nil {
		return "", err
	}
	defer func() {
		if err != nil {
			tidy, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			defer cancel()
			err = errors.Join(err, t.removeGolden(tidy, c, name)) // the next refresh tries again
		}
	}()
	// The copies inherit the planner's statistics.
	inside, err := access.open(ctx)
	if err == nil {
		err = inside.exec(ctx, "SET statement_timeout=0; SET transaction_timeout=0")
		if err != nil { // before PostgreSQL 17
			err = inside.exec(ctx, "SET statement_timeout=0")
		}
		if err == nil {
			err = inside.exec(ctx, "ANALYZE")
		}
		inside.close()
	}
	if err != nil {
		return "", fmt.Errorf("shadow: analyze the template: %w", err)
	}
	note, err := json.Marshal(goldenNote{Owner: name, At: at})
	if err != nil {
		return "", err
	}
	for _, q := range []string{
		// The role keeps the tables, but no database and no way in.
		"ALTER DATABASE " + ident(name) + " OWNER TO CURRENT_USER",
		"ALTER DATABASE " + ident(name) + " WITH ALLOW_CONNECTIONS false IS_TEMPLATE true",
		"ALTER ROLE " + ident(name) + " NOLOGIN PASSWORD NULL",
		"COMMENT ON DATABASE " + ident(name) + " IS '" + strings.ReplaceAll(goldenComment+string(note), "'", "''") + "'",
	} {
		if err := c.exec(ctx, q); err != nil {
			return "", fmt.Errorf("shadow: freeze the template: %w", err)
		}
	}
	if err := t.swapGolden(ctx, c, name); err != nil {
		return "", err
	}
	now, err := c.strings(ctx, "SELECT oid::text FROM pg_database WHERE datname=$1", t.template)
	if err != nil {
		return "", err
	}
	if len(now) != 1 {
		return "", errors.New("shadow: the template is gone")
	}
	generation = now[0]
	// The new template is in place, so a failure here is not one of the refresh.
	// The next one tries again.
	_ = t.sweepGolden(ctx, c)
	return generation, nil
}

// golden reads the note on a template. Nil means that there is no such
// database, and one without a note is not Seigo's to replace.
func (c *dbConn) golden(ctx context.Context, name string) (*goldenNote, error) {
	found, err := c.strings(ctx, "SELECT coalesce(shobj_description(oid,'pg_database'),'') FROM pg_database WHERE datname=$1", name)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	raw, ok := strings.CutPrefix(found[0], goldenComment)
	note := &goldenNote{}
	if !ok || json.Unmarshal([]byte(raw), note) != nil || !goldenBuild.MatchString(note.Owner) {
		return nil, fmt.Errorf("shadow: the database %s was not made by seigo shadow refresh-template, so it is not replaced; remove it, or choose another name", name)
	}
	return note, nil
}

// swapGolden gives the new template its name. A copy that is being made of the
// old one holds a lock on it, so the rename waits.
func (t templateBranches) swapGolden(ctx context.Context, c *dbConn, name string) error {
	if err := c.exec(ctx, "BEGIN"); err != nil {
		return err
	}
	defer c.rollback()
	old, err := c.golden(ctx, t.template)
	if err != nil {
		return err
	}
	if old != nil {
		if err := c.exec(ctx, "ALTER DATABASE "+ident(t.template)+" RENAME TO "+ident(old.Owner)); err != nil {
			return fmt.Errorf("shadow: replace the template: %w", err)
		}
	}
	if err := c.exec(ctx, "ALTER DATABASE "+ident(name)+" RENAME TO "+ident(t.template)); err != nil {
		return fmt.Errorf("shadow: replace the template: %w", err)
	}
	return c.commit(ctx)
}

// sweepGolden removes templates that were replaced or never finished, and the
// roles that owned their tables. The caller holds the lock of refreshes, so
// nobody is at work on one.
func (t templateBranches) sweepGolden(ctx context.Context, c *dbConn) error {
	names, err := c.strings(ctx, `SELECT datname::text FROM pg_database WHERE datname LIKE 'seigo\_golden\_%' UNION SELECT rolname::text FROM pg_roles WHERE rolname LIKE 'seigo\_golden\_%'`)
	if err != nil {
		return err
	}
	used, err := c.strings(ctx, `SELECT shobj_description(oid,'pg_database') FROM pg_database WHERE datname NOT LIKE 'seigo\_golden\_%' AND shobj_description(oid,'pg_database') LIKE 'seigo-golden/%'`)
	if err != nil {
		return err
	}
	for _, name := range names {
		if !goldenBuild.MatchString(name) || slices.ContainsFunc(used, func(note string) bool { return strings.Contains(note, name) }) {
			continue
		}
		if err := t.removeGolden(ctx, c, name); err != nil {
			return err
		}
	}
	return nil
}

func (t templateBranches) removeGolden(ctx context.Context, c *dbConn, name string) error {
	found, err := c.strings(ctx, "SELECT 'x' FROM pg_database WHERE datname=$1", name)
	if err != nil {
		return err
	}
	if len(found) > 0 { // a template cannot be dropped
		if err := c.exec(ctx, "ALTER DATABASE "+ident(name)+" IS_TEMPLATE false"); err != nil {
			return err
		}
	}
	return t.admin.drop(ctx, name)
}
