package shadow

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

func TestDatabaseFile(t *testing.T) {
	for file, want := range map[string]bool{
		"db/001.sql": true, "sql/x/y": true, "Migrations/x.py": true, "prisma/schema.prisma": true, "app/models/user.rb": true, "app/user_model.py": true,
		"src/db.ts": true, "alembic/env.py": true, "server/database.go": true, "x.SQL": true,
		"main.go": false, "docs/remodeling.md": false, "src/feedback.ts": false, "sqlite-notes.txt": false,
	} {
		if got := databaseFile("sql", file); got != want {
			t.Errorf("%s: %v", file, got)
		}
	}
	if !databaseFile(".", "main.go") {
		t.Error("every file is in a migrations directory that is the whole repository")
	}
}

// A served app reads its database, whatever the candidate changes.
func TestReplayNeedsTheCopy(t *testing.T) {
	m, s := &Manager{}, &Session{Surfaces: Surfaces{Database: true}}
	app := config.ShadowApp{Database: &config.ShadowDatabase{Driver: "sqlite", SkipUnchanged: true}}
	if why, err := m.noDatabaseWork(t.Context(), app, s, nil, &Witness{}); err != nil || why == "" {
		t.Errorf("%q %v", why, err)
	}
	app.Replay = &config.ShadowReplay{ServeCommand: []string{"serve"}}
	if why, err := m.noDatabaseWork(t.Context(), app, s, nil, &Witness{}); err != nil || why != "" {
		t.Errorf("skipped before a replay: %q %v", why, err)
	}
}

// A witness without a copy cannot carry a database change to production.
func TestSkippedWitnessHasNoChanges(t *testing.T) {
	id, _, err := proof.LoadOrCreateIdentity(filepath.Join(t.TempDir(), "id"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		changes []Change
		skipped string
		ok      bool
	}{{nil, "", true}, {nil, "none", true}, {[]Change{{Name: "1", SQL: "SELECT 1"}}, "", true}, {[]Change{{Name: "1", SQL: "SELECT 1"}}, "none", false}} {
		w := &Witness{Schema: witnessSchema, SessionID: "s", ChangesDigest: must(changesDigest(c.changes)), IntentsDigest: must(intentsDigest(nil)), DatabaseSkipped: c.skipped}
		d, err := w.Digest()
		if w.Signature, err = signWith(id.PrivateKey, d, err); err != nil {
			t.Fatal(err)
		}
		p := &promotion{m: &Manager{Options: Options{Identity: id}}, s: &Session{ID: "s", Changes: c.changes, Witness: w}}
		if err := p.checkWitness(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestDatabaseCopySaysWhatItIs(t *testing.T) {
	for want, c := range map[string]*DatabaseCopy{
		"": nil, "skipped: why": {Skipped: "why"}, "made": {Made: true}, "made by dump": {Made: true, Base: &BranchBase{Provider: "dump"}},
		"made by neon br-main": {Made: true, Base: &BranchBase{Provider: "neon", Source: "br-main"}},
		"made by dump, isolation managed_postgres, 1 columns masked": {Made: true, Base: &BranchBase{Provider: "dump", Isolation: "managed_postgres"}, Masking: &MaskingRecord{Columns: make([]MaskedColumn, 1)}},
	} {
		if got := c.String(); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if _, err := openBranches(&config.ShadowDatabase{Driver: "postgres", Branch: &config.ShadowBranch{Provider: "other"}}, "", ""); err == nil || !strings.Contains(err.Error(), "unknown") {
		t.Errorf("another provider: %v", err)
	}
}
