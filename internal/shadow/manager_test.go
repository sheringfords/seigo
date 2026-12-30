package shadow

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// failingStore refuses every write after the first allowed ones.
type failingStore struct {
	Store
	allowed int
}

func (f *failingStore) UpdateShadowSession(ctx context.Context, id string, history bool, change func(store.ShadowSession) (store.ShadowSession, []store.ShadowEvent, error)) error {
	if f.allowed == 0 {
		return errors.New("disk full")
	}
	f.allowed--
	return f.Store.UpdateShadowSession(ctx, id, history, change)
}

// The store fails after the copies were made: no copy and no lease may stay.
func TestCreateCleansUpWhenTheStoreFails(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("CREATE TABLE t (a)"); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	st, err := store.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	id, _, err := proof.LoadOrCreateIdentity(filepath.Join(dir, "id"))
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(Options{Store: &failingStore{Store: st}, Identity: id, Fence: gitfence.NewWithBackend(st), Dir: filepath.Join(dir, "shadow"), Now: time.Now,
		Config: &config.ShadowConfig{Apps: map[string]config.ShadowApp{"a": {Stewards: []string{"s"}, Database: &config.ShadowDatabase{Driver: "sqlite", Path: path}}}},
		Admit:  func(context.Context, string) error { return nil }, Enrollment: func(context.Context, string) (string, error) { return "", nil }, TargetURL: func(string) string { return "" }})
	if _, _, err := m.Create(context.Background(), Caller{Principal: "agent", Tenant: "default"}, CreateRequest{App: "a"}); err == nil {
		t.Fatal("creation succeeded")
	}
	if left, _ := os.ReadDir(m.Dir); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}
