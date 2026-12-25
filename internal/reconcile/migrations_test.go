package reconcile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// migrationRepo commits files and returns the commit.
func migrationRepo(t *testing.T) (repo string, commit func(map[string]string) string) {
	repo = t.TempDir()
	shadowGit(t, repo, "init", "-q", "-b", "main")
	return repo, func(files map[string]string) string {
		t.Helper()
		for name, body := range files {
			p := filepath.Join(repo, name)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if body == "" {
				if err := os.Remove(p); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		shadowGit(t, repo, "add", "-A")
		shadowGit(t, repo, "commit", "-q", "--allow-empty", "-m", "x")
		return shadowGit(t, repo, "rev-parse", "HEAD")
	}
}

func TestMigrationLayouts(t *testing.T) {
	type files = map[string]string
	for name, c := range map[string]struct {
		base, next files
		want       string // the names, or
		err        error
		says       string
	}{
		"flat":        {files{"m/001.sql": "A"}, files{"m/003.sql": "C", "m/002.sql": "B", "m/README.md": "x"}, "002.sql 003.sql", nil, ""},
		"up suffix":   {files{"m/001.up.sql": "A"}, files{"m/002.up.sql": "B"}, "002.up.sql", nil, ""},
		"empty":       {files{"m/.gitkeep": "\n"}, files{"src/a.go": "package a"}, "", nil, ""},
		"nothing new": {files{"m/001.sql": "A"}, files{"src/a.go": "package a"}, "", nil, ""},
		"prisma": {files{"m/20250101000000_init/migration.sql": "A", "m/migration_lock.toml": "x"},
			files{"m/20250102000000_b/migration.sql": "B", "m/20250102000000/migration.sql": "C"}, "20250102000000/migration.sql 20250102000000_b/migration.sql", nil, ""},

		"prisma edited":   {files{"m/1_a/migration.sql": "A"}, files{"m/1_a/migration.sql": "B"}, "", ErrMigrationHistory, "1_a"},
		"prisma removed":  {files{"m/1_a/migration.sql": "A", "m/2_b/migration.sql": "B"}, files{"m/1_a/migration.sql": ""}, "", ErrMigrationHistory, "1_a"},
		"prisma too old":  {files{"m/2_b/migration.sql": "A"}, files{"m/1_a/migration.sql": "B"}, "", ErrMigrationHistory, "1_a"},
		"too old by name": {files{"m/1-a/migration.sql": "A"}, files{"m/1/migration.sql": "B"}, "", ErrMigrationHistory, "1/"},
		"flat removed":    {files{"m/001.sql": "A", "m/.gitkeep": "\n"}, files{"m/001.sql": ""}, "", ErrMigrationHistory, "001.sql"},

		"no directory":        {files{"src/a.go": "package a"}, files{"db/migrations/001.sql": "A"}, "", ErrMigrationLayout, "does not exist"},
		"a file, not a dir":   {files{"m": "x"}, files{"src/a.go": "package a"}, "", ErrMigrationLayout, "does not exist"},
		"mixed":               {files{"m/001.sql": "A"}, files{"m/002_b/migration.sql": "B"}, "", ErrMigrationLayout, "mix two layouts"},
		"down file":           {files{"m/001.up.sql": "A"}, files{"m/002.down.sql": "B"}, "", ErrMigrationLayout, "undoes"},
		"down file, capitals": {files{"m/001.up.sql": "A"}, files{"m/002.DOWN.sql": "B"}, "", ErrMigrationLayout, "undoes"},
		"up and down in dirs": {files{"m/.gitkeep": "\n"}, files{"m/001_a/up.sql": "A", "m/001_a/down.sql": "B"}, "", ErrMigrationLayout, ""},
		"other file in dir":   {files{"m/.gitkeep": "\n"}, files{"m/001_a/steps.sql": "A"}, "", ErrMigrationLayout, "neither"},
		"too deep":            {files{"m/.gitkeep": "\n"}, files{"m/2025/001_a/migration.sql": "A"}, "", ErrMigrationLayout, "neither"},
		"a program":           {files{"m/001.sql": "A"}, files{"m/002_b.py": "B"}, "", ErrMigrationLayout, "neither"},
		"capitals":            {files{"m/001.sql": "A"}, files{"m/002.SQL": "B"}, "", ErrMigrationLayout, "neither"},
		"goose with a gap":    {files{"m/001.sql": "A"}, files{"m/002.sql": "SELECT 1;\n-- +goose Down\nDROP TABLE t;\n"}, "", ErrMigrationLayout, "before the first"},
	} {
		t.Run(name, func(t *testing.T) {
			repo, commit := migrationRepo(t)
			base := commit(c.base)
			got, err := NewMigrations(t.Context(), repo, base, commit(c.next), "m")
			if c.err != nil {
				if !errors.Is(err, c.err) || !strings.Contains(err.Error(), c.says) {
					t.Fatalf("got %v, %v", got, err)
				}
				return
			}
			var names []string
			for _, m := range got {
				names = append(names, m.Name)
				if m.SQL == "" {
					t.Errorf("%s is empty", m.Name)
				}
			}
			if err != nil || strings.Join(names, " ") != c.want {
				t.Fatalf("got %q, %v", names, err)
			}
		})
	}
	t.Run("symlink", func(t *testing.T) {
		repo, commit := migrationRepo(t)
		base := commit(map[string]string{"m/001.sql": "A"})
		if err := os.Symlink("../secret", filepath.Join(repo, "m", "002.sql")); err != nil {
			t.Fatal(err)
		}
		if _, err := NewMigrations(t.Context(), repo, base, commit(nil), "m"); !errors.Is(err, ErrMigrationLayout) {
			t.Fatal(err)
		}
	})
}

func TestUpSection(t *testing.T) {
	for in, want := range map[string]string{
		"CREATE TABLE t (a int);\n": "CREATE TABLE t (a int);\n",
		"-- +goose Up\nA;\n-- +goose StatementBegin\nB;\n-- +goose StatementEnd\n-- +goose Down\nDROP;\n-- +goose StatementBegin\nX;\n": "-- +goose Up\nA;\n-- +goose StatementBegin\nB;\n-- +goose StatementEnd\n",
		"-- a note\n--+goose up\nA;\n  -- +GOOSE DOWN\nDROP;":                                                                           "-- a note\n--+goose up\nA;\n",
		"-- migrate:up\nA;\n-- migrate:down\nDROP;\n":                                                                                   "-- migrate:up\nA;\n",
		"-- +migrate Up notransaction\nA;\n-- +migrate Down\nDROP;\n":                                                                   "-- +migrate Up notransaction\nA;\n",
		"-- migrate: users first\nA;\n":                                                                                                 "-- migrate: users first\nA;\n",
		"-- +goose Up\n-- +goose Down\nDROP;\n":                                                                                         "-- +goose Up\n",
		"-- +goose Down\nDROP;\n":                                                                                                       "!",
		"A;\n-- +goose Up\nB;\n":                                                                                                        "!",
		"-- +goose Up\nA;\n-- +goose Down\nDROP;\n-- +goose Up\nB;\n":                                                                   "!",
		"-- +goose Up\nA;\n-- +goose Up\nB;\n":                                                                                          "!",
		"-- +goose Up\n-- +goose ENVSUB ON\nA ${X};\n-- +goose Down\nB":                                                                 "!",
	} {
		got, err := upSection(in)
		if want == "!" {
			if err == nil {
				t.Errorf("%q gave %q", in, got)
			}
		} else if err != nil || got != want {
			t.Errorf("%q gave %q, %v", in, got, err)
		}
	}
}

// TestCloneHoldsOnlyTheBranch: the clone that an agent gets has no candidate
// of another session, and nothing that production's history dropped.
func TestCloneHoldsOnlyTheBranch(t *testing.T) {
	repo, commit := migrationRepo(t)
	base := commit(map[string]string{"a": "1\n"})
	secret := commit(map[string]string{"a": "a secret of another session\n"})
	blob := shadowGit(t, repo, "rev-parse", secret+":a")
	shadowGit(t, repo, "update-ref", "refs/seigo/shadow/other", secret)
	dropped := commit(map[string]string{"a": "a secret that was removed\n"})
	shadowGit(t, repo, "reset", "-q", "--hard", base)
	dir := filepath.Join(t.TempDir(), "clone")
	if err := CloneShadow(t.Context(), repo, dir, "refs/heads/main", "candidate", base); err != nil {
		t.Fatal(err)
	}
	objects := shadowGit(t, dir, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)")
	for _, oid := range []string{secret, blob, dropped} {
		if strings.Contains(objects, oid) {
			t.Errorf("the clone holds %s", oid)
		}
	}
	if !strings.Contains(objects, base) {
		t.Fatal("the clone lacks the base")
	}
}
