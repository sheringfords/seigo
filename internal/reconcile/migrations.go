package reconcile

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ErrMigrationHistory means the candidate changed or removed a migration that
// the base already has, or added one that sorts before it.
var ErrMigrationHistory = errors.New("shadow: existing migrations are immutable and new ones must sort after them")

// ErrMigrationLayout means that the migrations directory holds something that
// Seigo does not know how to run. A guess could leave out a migration, or run
// one that undoes the others, so nothing is run.
var ErrMigrationLayout = errors.New("shadow: unknown migrations layout")

// MigrationFile is one migration: a file of a flat directory, or the
// migration.sql of a Prisma directory.
type MigrationFile struct{ Name, SQL string }

// migrationEntry is one entry of a listed directory. key decides the order.
type migrationEntry struct{ key, name, oid string }

// migrationExtras are files of known tools that hold no SQL.
var migrationExtras = []string{".gitkeep", ".gitignore", "README.md", "atlas.sum", "migration_lock.toml"}

const nestedMigration = "migration.sql"

// listMigrations reads one of two layouts, and refuses every other:
//
//	flat    <dir>/001_init.sql
//	nested  <dir>/20260102030405_init/migration.sql   (Prisma)
func listMigrations(ctx context.Context, repo, treeish, dir string) ([]migrationEntry, error) {
	refuse := func(format string, args ...any) ([]migrationEntry, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrMigrationLayout}, args...)...)
	}
	out, err := gitRun(ctx, repo, nil, "ls-tree", "-r", "-z", "--full-tree", treeish, "--", dir+"/")
	if err != nil {
		return nil, fmt.Errorf("shadow: list migrations: %w", err)
	}
	var flat, nested []migrationEntry
	for _, line := range strings.Split(out, "\x00") {
		meta, file, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		rel := strings.TrimPrefix(file, dir+"/")
		f := strings.Fields(meta) // mode, type, object
		if len(f) != 3 || (f[0] != "100644" && f[0] != "100755") {
			return refuse("%s is not a regular file", rel)
		}
		if slices.Contains(migrationExtras, rel) {
			continue
		}
		lower := strings.ToLower(rel)
		parts := strings.Split(rel, "/")
		switch {
		case strings.HasSuffix(lower, ".down.sql") || strings.HasSuffix(lower, "/down.sql"):
			return refuse("%s undoes a migration; Seigo has no use for it and must not run it", rel)
		case len(parts) == 1 && strings.HasSuffix(rel, ".sql"):
			flat = append(flat, migrationEntry{rel, rel, f[2]})
		case len(parts) == 2 && parts[1] == nestedMigration:
			nested = append(nested, migrationEntry{parts[0], rel, f[2]})
		default:
			return refuse("%s is neither <name>.sql nor <name>/%s", rel, nestedMigration)
		}
	}
	if len(flat) > 0 && len(nested) > 0 {
		return refuse("%s and %s mix two layouts, which have no common order", flat[0].name, nested[0].name)
	}
	all := append(flat, nested...)
	// By the name of the file or directory. Git's own order puts "a-b/" before "a/".
	slices.SortFunc(all, func(a, b migrationEntry) int { return strings.Compare(a.key, b.key) })
	return all, nil
}

// NewMigrations returns the migrations of dir that tree has and base lacks,
// in order. A changed or removed one of base is ErrMigrationHistory, and
// anything in dir that is not a migration of a known layout, or a dir that is
// not there, is ErrMigrationLayout.
func NewMigrations(ctx context.Context, repo, base, tree, dir string) ([]MigrationFile, error) {
	old, err := listMigrations(ctx, repo, base, dir)
	if err != nil {
		return nil, err
	}
	cur, err := listMigrations(ctx, repo, tree, dir)
	if err != nil {
		return nil, err
	}
	if len(cur) == 0 && len(old) == 0 {
		if out, err := gitRun(ctx, repo, nil, "cat-file", "-t", tree+":"+dir); err != nil || strings.TrimSpace(out) != "tree" {
			return nil, fmt.Errorf("%w: the directory %s does not exist; if there are no migrations yet, add %s/.gitkeep", ErrMigrationLayout, dir, dir)
		}
	}
	oids := map[string]string{}
	for _, m := range cur {
		oids[m.name] = m.oid
	}
	known, last := map[string]bool{}, ""
	for _, m := range old {
		if oids[m.name] != m.oid {
			return nil, fmt.Errorf("%w: %s", ErrMigrationHistory, m.name)
		}
		known[m.name], last = true, m.key
	}
	var out []MigrationFile
	for _, m := range cur {
		if known[m.name] {
			continue
		}
		if m.key <= last {
			return nil, fmt.Errorf("%w: %s", ErrMigrationHistory, m.name)
		}
		body, err := gitRunRaw(ctx, repo, "cat-file", "blob", m.oid)
		if err != nil {
			return nil, fmt.Errorf("shadow: read migration %s", m.name)
		}
		sql, err := upSection(string(body))
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrMigrationLayout, m.name, err)
		}
		out = append(out, MigrationFile{Name: m.name, SQL: sql})
	}
	return out, nil
}

// migrationMarker is a directive of goose ("-- +goose Up"), sql-migrate
// ("-- +migrate Up") or dbmate ("-- migrate:up"), which keep both directions
// in one file.
var migrationMarker = regexp.MustCompile(`(?i)^\s*--\s*(?:\+\s*goose\s+|\+\s*migrate\s+|migrate\s*:\s*)([a-z]+)`)

// upSection returns the part of a migration that applies it. A file without
// directives is that part. The tools read the directives line by line, also
// inside a quoted text, and so does this.
func upSection(sql string) (string, error) {
	var up strings.Builder
	section := ""
	for line := range strings.Lines(sql) {
		m := migrationMarker.FindStringSubmatch(line)
		if m == nil {
			if section == "" && strings.TrimSpace(line) != "" && !strings.HasPrefix(strings.TrimSpace(line), "--") {
				section = "plain"
			}
			if section != "down" {
				up.WriteString(line)
			}
			continue
		}
		switch d := strings.ToLower(m[1]); {
		case (d == "up" || d == "down") && section == "plain":
			return "", errors.New("SQL before the first Up or Down directive")
		case d == "up" && section == "":
			section = "up"
		case d == "down" && section == "up":
			section = "down"
		case d == "up" || d == "down":
			return "", errors.New("the directives must be one Up and then at most one Down")
		case d == "envsub":
			return "", errors.New("the ENVSUB directive is not supported")
		}
		if section != "down" {
			up.WriteString(line) // a comment, so the line numbers stay
		}
	}
	return up.String(), nil
}
