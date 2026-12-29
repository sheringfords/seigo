package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
)

// documents is a surface that is no SQL database: collections of JSON documents
// in one file. A change is a JSON object that says which collection gets which
// documents. It uses only what package shadow exports.
type documents struct{ file, copies string }

type documentFile struct {
	Collections map[string]map[string]any `json:"collections"`
	Applied     map[string]string         `json:"applied"` // changes digest by session
}

var documentLock sync.Mutex // one promotion at a time

func init() {
	shadow.RegisterSurface("documents", func(o map[string]string) (shadow.Surface, error) {
		if o["file"] == "" || o["copies"] == "" {
			return nil, errors.New("documents needs the options file and copies")
		}
		return documents{o["file"], o["copies"]}, nil
	})
}

func readDocuments(file string) (documentFile, error) {
	var d documentFile
	raw, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(raw, &d)
	}
	return d, err
}

func (d documentFile) write(file string) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file+".new", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(file+".new", file)
}

// apply changes d in memory.
func (d documentFile) apply(changes []shadow.Change) error {
	for _, ch := range changes {
		var c struct {
			Collection string         `json:"collection"`
			Put        map[string]any `json:"put"`
		}
		if err := json.Unmarshal([]byte(ch.SQL), &c); err != nil || c.Collection == "" {
			return fmt.Errorf("%s is no document change", ch.Name)
		}
		if d.Collections[c.Collection] == nil {
			d.Collections[c.Collection] = map[string]any{}
		}
		maps.Copy(d.Collections[c.Collection], c.Put)
	}
	return nil
}

func hashOf(v any) string {
	raw, _ := json.Marshal(v)
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// shape is the part that must not differ between the copy and production.
func (d documentFile) shape() string { return hashOf(slices.Sorted(maps.Keys(d.Collections))) }

func (s documents) Place() (string, error) { return s.file, nil }

func (s documents) Clone(_ context.Context, name string) (*shadow.Copy, error) {
	d, err := readDocuments(s.file)
	if err != nil {
		return nil, err
	}
	file := filepath.Join(s.copies, name+".json")
	return &shadow.Copy{Name: name, Driver: "documents", Address: file}, d.write(file)
}

func (s documents) Verify(_ context.Context, c *shadow.Copy, changes []shadow.Change) (*shadow.Checked, error) {
	d, err := readDocuments(c.Address)
	if err != nil {
		return nil, err
	}
	out := &shadow.Checked{Before: d.shape()}
	if err := d.apply(changes); err != nil {
		out.Failures = []string{err.Error()}
		return out, nil
	}
	if price, _ := d.Collections["plans"]["pro"].(float64); price <= 0 {
		out.Failures = append(out.Failures, "plan pro needs a price")
	}
	out.After, out.Content = d.shape(), hashOf(d.Collections)
	return out, d.write(c.Address)
}

func (s documents) Digest(_ context.Context, c *shadow.Copy) (string, error) {
	d, err := readDocuments(c.Address)
	return hashOf(d.Collections), err
}

func (s documents) Cleanup(_ context.Context, name string) error {
	if err := os.Remove(filepath.Join(s.copies, name+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s documents) Promote(_ context.Context, session string) (shadow.SurfacePromotion, error) {
	documentLock.Lock()
	return documentPromotion{s.file, session}, nil
}

type documentPromotion struct{ file, session string }

func (p documentPromotion) Close() { documentLock.Unlock() }

func (p documentPromotion) Applied(_ context.Context, digest string) (bool, error) {
	d, err := readDocuments(p.file)
	got, ok := d.Applied[p.session]
	if ok && got != digest {
		err = errors.New("other changes were applied for this session")
	}
	return ok, err
}

func (p documentPromotion) Apply(ctx context.Context, c shadow.Candidate) error {
	if done, err := p.Applied(ctx, c.ChangesDigest); done || err != nil {
		return err
	}
	d, err := readDocuments(p.file)
	if err != nil {
		return err
	}
	before := d.shape()
	if err := d.apply(c.Changes); err != nil {
		return err
	}
	if err := c.Check(before, d.shape()); err != nil {
		return err
	}
	if d.Applied == nil {
		d.Applied = map[string]string{}
	}
	n, _ := d.Collections["ledger"]["writes"].(float64) // counts what lands
	d.Collections["ledger"]["writes"] = n + 1
	d.Applied[c.Session] = c.ChangesDigest
	return d.write(p.file)
}

type documentWorld struct {
	*shadowWorld
	file, copies string
}

func newDocumentWorld(t *testing.T) *documentWorld {
	dir := t.TempDir()
	w := &documentWorld{newShadowWorld(t), filepath.Join(dir, "production.json"), filepath.Join(dir, "copies")}
	if err := os.Mkdir(w.copies, 0o700); err != nil {
		t.Fatal(err)
	}
	w.set(func(d *documentFile) {
		d.Collections = map[string]map[string]any{"plans": {"pro": 10.0}, "ledger": {"writes": 0.0}}
	})
	w.cfg.Shadow.Apps["prices"] = config.ShadowApp{Stewards: []string{"steward"}, Database: &config.ShadowDatabase{
		Driver: config.DriverSurface, Surface: "documents", Options: map[string]string{"file": w.file, "copies": w.copies}}}
	if err := errors.Join(w.cfg.Validate(), shadow.CheckSurfaces(w.cfg.Shadow)); err != nil {
		t.Fatal(err)
	}
	w.srv = New(w.opts)
	return w
}

func (w *documentWorld) set(change func(*documentFile)) {
	w.t.Helper()
	d, _ := readDocuments(w.file)
	change(&d)
	if err := d.write(w.file); err != nil {
		w.t.Fatal(err)
	}
}

func (w *documentWorld) read() string {
	w.t.Helper()
	raw, err := os.ReadFile(w.file)
	if err != nil {
		w.t.Fatal(err)
	}
	return string(raw)
}

func (w *documentWorld) left() int {
	files, err := os.ReadDir(w.copies)
	if err != nil {
		w.t.Fatal(err)
	}
	return len(files)
}

func (w *documentWorld) change(id string, sql ...string) {
	w.t.Helper()
	var changes []shadow.Change
	for i, text := range sql {
		changes = append(changes, shadow.Change{Name: fmt.Sprintf("change-%d", i), SQL: text})
	}
	body, _ := json.Marshal(map[string]any{"changes": changes})
	w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", string(body)), 200, shadow.StateOpen)
}

// verified returns a session that raises a price and adds a collection.
func (w *documentWorld) verified() string {
	w.t.Helper()
	id, _ := w.create("prices")
	w.change(id, `{"collection":"plans","put":{"pro":20}}`, `{"collection":"coupons","put":{}}`)
	w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	return id
}

// A surface that Seigo knows nothing about goes from a copy to a promotion that
// is bound to the witness, with the same receipt as PostgreSQL.
func TestShadowCustomSurfaceFullStory(t *testing.T) {
	w := newDocumentWorld(t)
	before := w.read()
	r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"prices"}`), 201, shadow.StateOpen)
	id := r.Sess.ID
	if r.Acc.Driver != "documents" || r.Acc.Database == w.file || w.left() != 1 {
		t.Fatalf("access: %+v, %d copies", r.Acc, w.left())
	}
	w.change(id, `{"collection":"plans","put":{"pro":-1}}`)
	if r := w.act("agent", id, "verify"); r.code != 422 || !strings.Contains(string(r.raw), "plan pro needs a price") {
		t.Fatalf("a change that the surface refuses: %d %s", r.code, r.raw)
	}
	w.change(id, `{"collection":"plans","put":{"pro":20}}`)
	r = w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified)
	if c := r.Sess.Report.DatabaseCopy; c == nil || !c.Made || c.Base.Provider != "documents" {
		t.Errorf("the report does not name the copy: %+v", c)
	}
	if err := r.Sess.Witness.Verify(w.opts.Identity.PublicKey); err != nil || r.Sess.Witness.SchemaBefore == "" || r.Sess.Witness.ShadowDBDigest == "" {
		t.Fatalf("witness: %+v, %v", r.Sess.Witness, err)
	}
	if w.read() != before {
		t.Fatal("production changed before the promotion")
	}
	if r := w.act("agent", id, "promote"); r.code != 403 {
		t.Fatalf("the author promoted: %d %s", r.code, r.raw)
	}
	r = w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if err := r.Sess.CheckReceipt(w.opts.Identity.PublicKey); err != nil {
		t.Fatal(err)
	}
	if db := r.Sess.Receipt.Database; db == nil || db.ChangesDigest != r.Sess.Witness.ChangesDigest || !r.Sess.Receipt.Complete {
		t.Fatalf("receipt: %+v", r.Sess.Receipt)
	}
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted) // the same receipt
	if d, err := readDocuments(w.file); err != nil || d.Collections["plans"]["pro"] != 20.0 || d.Collections["ledger"]["writes"] != 1.0 {
		t.Fatalf("production: %+v, %v", d, err)
	}
	if w.left() != 0 || !r.Sess.CleanedUp {
		t.Errorf("%d copies are left", w.left())
	}
	if strings.Contains(w.seen.String(), w.file) {
		t.Error("an answer names the address of production")
	}
}

// Nothing but what was verified, on the production that it was verified for.
func TestShadowCustomSurfaceIsBoundToTheWitness(t *testing.T) {
	for name, c := range map[string]struct {
		tamper func(*documentWorld, string)
		code   string
	}{
		"other changes": {func(w *documentWorld, id string) {
			w.editStored(id, func(s *shadow.Session) { s.Changes[0].SQL = `{"collection":"plans","put":{"pro":1}}` })
		}, "witness_invalid"},
		"production moved on": {func(w *documentWorld, _ string) {
			w.set(func(d *documentFile) { d.Collections["vouchers"] = map[string]any{} })
		}, ""},
		"somebody made the same collection": {func(w *documentWorld, _ string) { // the end would be the same
			w.set(func(d *documentFile) { d.Collections["coupons"] = map[string]any{} })
		}, ""},
		"another production": {func(w *documentWorld, _ string) {
			other := w.file + ".other"
			raw, _ := os.ReadFile(w.file)
			write(w.t, other, string(raw))
			w.cfg.Shadow.Apps["prices"].Database.Options["file"] = other
			w.srv = New(w.opts)
		}, "witness_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newDocumentWorld(t)
			id := w.verified()
			c.tamper(w, id)
			before := w.read()
			if r := w.act("steward", id, "promote"); r.code != 409 || c.code != "" && r.Err != c.code {
				t.Fatalf("got %d %s", r.code, r.raw)
			}
			if w.read() != before {
				t.Error("production changed")
			}
		})
	}
}

func TestShadowCustomSurfaceResumesAfterCrash(t *testing.T) {
	w := newDocumentWorld(t)
	id := w.verified()
	w.srv.shadow.TestCrash = func(s string) bool { return s == "after-database" }
	if r := w.act("steward", id, "promote"); r.code != 500 {
		t.Fatalf("crash: %d %s", r.code, r.raw)
	}
	w.srv = New(w.opts)
	w.later()
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if d, _ := readDocuments(w.file); d.Collections["ledger"]["writes"] != 1.0 {
		t.Errorf("applied %v times", d.Collections["ledger"]["writes"])
	}

	id = w.verified()
	w.srv.shadow.TestCrash = func(s string) bool { return s == "after-database" }
	w.act("steward", id, "promote")
	w.srv = New(w.opts)
	w.later()
	r := w.want(w.act("steward", id, "settle"), 200, shadow.StatePromoted)
	if !r.Sess.Receipt.Settled || r.Sess.Receipt.Database == nil {
		t.Errorf("receipt: %+v", r.Sess.Receipt)
	}
}

func TestShadowCustomSurfaceDiscard(t *testing.T) {
	w := newDocumentWorld(t)
	before := w.read()
	id := w.verified()
	w.want(w.act("agent", id, "discard"), 200, shadow.StateDiscarded)
	if w.left() != 0 || w.read() != before {
		t.Errorf("%d copies are left, production is %s", w.left(), w.read())
	}
}
