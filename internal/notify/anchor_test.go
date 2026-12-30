package notify

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

type anchorWorld struct {
	t   *testing.T
	st  *store.Store
	id  *proof.Identity
	n   int
	dir string
}

func newAnchorWorld(t *testing.T) *anchorWorld {
	t.Helper()
	dir := t.TempDir()
	st, err := store.OpenTestCopy(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return &anchorWorld{t: t, st: st, id: id, dir: dir}
}

func (w *anchorWorld) event() {
	w.t.Helper()
	w.n++
	run, now := fmt.Sprint("r", w.n), time.Now().UTC().Format(time.RFC3339Nano)
	r := store.RunRecord{ID: run, ActionName: "a", IdempotencyKey: run, InputHash: "h", State: store.StatePending, CreatedAt: now, UpdatedAt: now}
	if _, _, err := w.st.CreateRunWithEventIfNotExists(w.t.Context(), w.id, r, store.AdmittedEvent(r, "t")); err != nil {
		w.t.Fatal(err)
	}
}

func (w *anchorWorld) publish(a Anchor) (proof.Checkpoint, error) {
	return PublishAnchors(w.t.Context(), w.st, w.id, a, time.Now())
}

func (w *anchorWorld) keys() *proof.Keyring { return proof.TrustEd25519(w.id.PublicKey) }

func readLog(t *testing.T, path string) []proof.AnchorRecord {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	recs, _, err := proof.ReadAnchorLog(f)
	if err != nil {
		t.Fatal(err)
	}
	return recs
}

func TestFileAnchor(t *testing.T) {
	w := newAnchorWorld(t)
	path := filepath.Join(t.TempDir(), "anchor.log")
	a := &FileAnchor{Path: path, Keys: w.keys()}
	for want := uint64(1); want <= 3; want++ {
		w.event()
		for range 2 { // the second time there is nothing new
			if head, err := w.publish(a); err != nil || head.Epoch != want {
				t.Fatalf("epoch %d, want %d: %v", head.Epoch, want, err)
			}
		}
	}
	if log, err := w.keys().VerifyAnchorLog(readLog(t, path)); err != nil || log.Len() != 3 {
		t.Fatal(err)
	}

	// A crash cut off the last line. The epoch comes again, and nothing is changed
	// that was in the file.
	whole, _ := os.ReadFile(path)
	cut := whole[:len(whole)-20]
	if err := os.WriteFile(path, cut, 0o600); err != nil {
		t.Fatal(err)
	}
	a = &FileAnchor{Path: path, Keys: w.keys()}
	if head, err := w.publish(a); err != nil || head.Epoch != 3 {
		t.Fatalf("epoch %d: %v", head.Epoch, err)
	}
	now, _ := os.ReadFile(path)
	if !strings.HasPrefix(string(now), string(cut)) || len(readLog(t, path)) != 3 {
		t.Errorf("the file was not only appended to:\n%s", now)
	}

	// A second place gets all of it.
	copied := &FileAnchor{Path: filepath.Join(t.TempDir(), "copy.log"), Keys: w.keys()}
	if head, err := w.publish(copied); err != nil || head.Epoch != 3 {
		t.Errorf("a new file: epoch %d, %v", head.Epoch, err)
	}
	// The file is lost while the server runs. That is not the time to start one.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	w.event()
	if _, err := w.publish(a); err == nil {
		t.Error("a file that is gone was begun again")
	}
}

// The database was changed or restored: what the anchor holds is not what it says.
func TestAnchorFindsAnotherHistory(t *testing.T) {
	w, other := newAnchorWorld(t), newAnchorWorld(t)
	other.id = w.id
	dir := t.TempDir()
	path := filepath.Join(dir, "anchor.log")
	w.event()
	if _, err := w.publish(&FileAnchor{Path: path, Keys: w.keys()}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	other.event()
	if _, err := other.publish(&FileAnchor{Path: path, Keys: w.keys()}); err == nil {
		t.Error("two stores wrote one log")
	}

	// The same log, with another epoch 1.
	raw, _, err := w.st.GetKV(t.Context(), "anchor_epoch", "log")
	if err != nil {
		t.Fatal(err)
	}
	forked := newAnchorWorld(t)
	forked.id = w.id
	if err := forked.st.UpdateKV(t.Context(), "anchor_epoch", "log", func([]byte, bool) ([]byte, error) {
		var st map[string]any
		_ = json.Unmarshal(raw, &st)
		st["epoch"] = 0
		return json.Marshal(st)
	}); err != nil {
		t.Fatal(err)
	}
	forked.event()
	if _, err := forked.publish(&FileAnchor{Path: path, Keys: w.keys()}); !errors.Is(err, proof.ErrEquivocation) {
		t.Errorf("another epoch 1: %v", err)
	}
	if now, _ := os.ReadFile(path); string(now) != string(before) {
		t.Error("the log changed")
	}
}

func TestWebhookAnchor(t *testing.T) {
	w := newAnchorWorld(t)
	var mu sync.Mutex
	status, seen := http.StatusOK, []string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		body, _ := io.ReadAll(r.Body)
		if err := VerifyCallbackSignature(w.id.PublicKey, r.Header.Get(protocol.HeaderCallbackSignature), body, time.Now(), time.Minute); err != nil {
			t.Error(err)
		}
		seen = append(seen, string(body))
		if status == http.StatusFound {
			rw.Header().Set("Location", "https://127.0.0.1:1/")
		}
		rw.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	a, err := NewWebhookAnchor(w.id, srv.URL+"/secret-path", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	w.event()
	// The address is not public, as that of a metadata service.
	if _, err := w.publish(a); !errors.Is(err, ErrNotPublic) || len(seen) != 0 {
		t.Fatalf("a private address: %v", err)
	}
	trust(t, a.send, srv)
	set := func(code int) { mu.Lock(); status = code; mu.Unlock() }
	for _, code := range []int{500, 302} {
		set(code)
		if _, err := w.publish(a); err == nil || strings.Contains(err.Error(), "secret-path") {
			t.Errorf("%d: %v", code, err)
		}
	}
	set(200)
	if head, err := w.publish(a); err != nil || head.Epoch != 1 {
		t.Fatalf("%+v %v", head, err)
	}
	if len(seen) != 3 || seen[0] != seen[1] || seen[1] != seen[2] {
		t.Errorf("a retry sent another record: %q", seen)
	}
	w.event()
	if head, err := w.publish(a); err != nil || head.Epoch != 2 || len(seen) != 4 {
		t.Errorf("%+v %v, %d requests", head, err, len(seen))
	}
	if _, err := w.publish(a); err != nil || len(seen) != 4 {
		t.Errorf("%v, an acknowledged epoch was sent again", err)
	}
	if strings.Contains(a.Name(), "secret") || strings.Contains(a.Name(), "127.0.0.1") {
		t.Errorf("the name %s has the URL", a.Name())
	}
	for _, bad := range []string{"", "http://example.com/a", "https://u:p@example.com/", "https:///a", "https://example.com/#a", "file:///etc/passwd"} {
		if _, err := NewWebhookAnchor(w.id, bad, time.Now); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// A store that lost commits which an anchor has is found before it is used: it is
// behind, it went on by itself since, or it is another one. The check changes nothing.
func TestCheckAnchorFindsLostCommits(t *testing.T) {
	w := newAnchorWorld(t)
	path := filepath.Join(t.TempDir(), "anchor.log")
	anchor := func() Anchor { return &FileAnchor{Path: path, Keys: w.keys()} }
	if err := CheckAnchor(t.Context(), w.st, anchor()); err != nil {
		t.Fatalf("an anchor that holds nothing yet: %v", err)
	}
	w.event()
	if _, err := w.publish(anchor()); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "restored")
	if err := os.MkdirAll(backup, 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(w.dir, store.DBFilename))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`VACUUM INTO ?`, filepath.Join(backup, store.DBFilename)); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	w.event()
	if _, err := w.publish(anchor()); err != nil {
		t.Fatal(err)
	}
	w.event() // not anchored yet, and no regression
	if err := CheckAnchor(t.Context(), w.st, anchor()); err != nil {
		t.Fatalf("the store that wrote it: %v", err)
	}
	before, _ := os.ReadFile(path)

	restored, err := store.Open(backup)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	if err := CheckAnchor(t.Context(), restored, anchor()); !errors.Is(err, store.ErrRegressed) {
		t.Errorf("a store that is behind: %v", err)
	}
	fork := &anchorWorld{t: t, st: restored, id: w.id, n: 100}
	fork.event()
	if _, _, err := store.CutEpochs(t.Context(), restored, w.id, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := CheckAnchor(t.Context(), restored, anchor()); !errors.Is(err, store.ErrRegressed) {
		t.Errorf("a store that went on by itself: %v", err)
	}
	if err := CheckAnchor(t.Context(), newAnchorWorld(t).st, anchor()); !errors.Is(err, store.ErrRegressed) {
		t.Errorf("an empty store: %v", err)
	}
	if after, _ := os.ReadFile(path); string(after) != string(before) {
		t.Error("the check wrote to the anchor")
	}
	forged := newAnchorWorld(t)
	forged.event()
	theirs := filepath.Join(t.TempDir(), "theirs.log")
	if _, err := forged.publish(&FileAnchor{Path: theirs, Keys: forged.keys()}); err != nil {
		t.Fatal(err)
	}
	if err := CheckAnchor(t.Context(), w.st, &FileAnchor{Path: theirs, Keys: w.keys()}); err == nil {
		t.Error("a log that another key signed passes")
	}
}
