package proof

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/atomicfile"
)

func TestIdentitySurvivesARestart(t *testing.T) {
	dir := t.TempDir()
	first, created, err := LoadOrCreateIdentity(dir)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	pubPath := filepath.Join(dir, PublicKeyFilename)
	if err := os.Remove(pubPath); err != nil {
		t.Fatal(err)
	}
	again, created, err := LoadOrCreateIdentity(dir)
	if err != nil || created || again.KeyID != first.KeyID {
		t.Fatal(created, err)
	}
	if b, err := os.ReadFile(pubPath); err != nil || string(b) != first.PublicPEM {
		t.Fatalf("the public key was not written again: %q %v", b, err)
	}
	if info, err := os.Stat(filepath.Join(dir, PrivateKeyFilename)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal("signing key mode", info.Mode(), err)
	}
}

// Others verify with signing.pub, so a key that does not fit it must not sign,
// and the file must not change under them.
func TestIdentityRefusesAForeignPublicKey(t *testing.T) {
	other, _, err := LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		pub     string
		noOwner bool
	}{
		"another key":                 {pub: other.PublicPEM},
		"half a file":                 {pub: other.PublicPEM[:40]},
		"empty file":                  {pub: ""},
		"another key, no signing key": {pub: other.PublicPEM, noOwner: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			priv, pub := filepath.Join(dir, PrivateKeyFilename), filepath.Join(dir, PublicKeyFilename)
			if !tc.noOwner {
				if _, _, err := LoadOrCreateIdentity(dir); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(pub, []byte(tc.pub), 0o644); err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(priv)
			if id, _, err := LoadOrCreateIdentity(dir); !errors.Is(err, ErrPublicKeyMismatch) || id != nil {
				t.Fatalf("started with a foreign signing.pub: %v", err)
			}
			if got, _ := os.ReadFile(pub); string(got) != tc.pub {
				t.Fatal("signing.pub was overwritten")
			}
			if after, _ := os.ReadFile(priv); !bytes.Equal(before, after) {
				t.Fatal("signing.key changed")
			}
		})
	}
}

func TestConcurrentStartsShareOneIdentity(t *testing.T) {
	for range 20 {
		dir := t.TempDir()
		ids, errs := make([]*Identity, 8), make([]error, 8)
		var wg sync.WaitGroup
		for i := range ids {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ids[i], _, errs[i] = LoadOrCreateIdentity(dir)
			}()
		}
		wg.Wait()
		for i := range ids {
			if errs[i] != nil || ids[i].KeyID != ids[0].KeyID {
				t.Fatal(i, errs[i])
			}
		}
	}
}

// The first start leaves nothing that a crash can halve or take away: each file
// is synced before it has its name, and the directory after that, before the key
// signs anything. The directory above a new state directory is synced as well.
func TestIdentityCreationFsyncsParentDirAndAtomicPub(t *testing.T) {
	defer func() { atomicfile.TestHook = nil }()
	base := t.TempDir()
	dir := filepath.Join(base, "new", "state")
	priv, pub := filepath.Join(dir, PrivateKeyFilename), filepath.Join(dir, PublicKeyFilename)
	var steps []string
	atomicfile.TestHook = func(step, path string) error {
		rel, _ := filepath.Rel(base, path)
		steps = append(steps, step+" "+rel)
		if step == "publish" {
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s has its name before it is complete: %v", rel, err)
			}
		}
		return nil
	}
	id, created, err := LoadOrCreateIdentity(dir)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	want := []string{"syncdir new", "syncdir .",
		"sync new/state/signing.key", "publish new/state/signing.key", "syncdir new/state",
		"sync new/state/signing.pub", "publish new/state/signing.pub", "syncdir new/state"}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps:\n%s\nwant:\n%s", strings.Join(steps, "\n"), strings.Join(want, "\n"))
	}
	if b, err := os.ReadFile(pub); err != nil || string(b) != id.PublicPEM {
		t.Fatalf("signing.pub: %q %v", b, err)
	}

	// A crash or an error at each step: no identity is returned, no file is
	// incomplete, and the next start works.
	fail := errors.New("disk")
	for i, step := range want {
		dir = filepath.Join(t.TempDir(), "new", "state")
		priv, pub = filepath.Join(dir, PrivateKeyFilename), filepath.Join(dir, PublicKeyFilename)
		n := 0
		atomicfile.TestHook = func(string, string) error {
			if n++; n == i+1 {
				return fail
			}
			return nil
		}
		if id, _, err := LoadOrCreateIdentity(dir); !errors.Is(err, fail) || id != nil {
			t.Fatalf("failure at %q: %v", step, err)
		}
		var kept *Identity
		if b, err := os.ReadFile(priv); err == nil {
			if kept, err = parsePrivateKeyPEM(b); err != nil {
				t.Fatalf("failure at %q left half a key: %v", step, err)
			}
		}
		if b, err := os.ReadFile(pub); err == nil && string(b) != kept.PublicPEM {
			t.Fatalf("failure at %q left signing.pub as %q", step, b)
		}
		atomicfile.TestHook = nil
		if again, _, err := LoadOrCreateIdentity(dir); err != nil || kept != nil && again.KeyID != kept.KeyID {
			t.Fatalf("start after a failure at %q: %v", step, err)
		}
	}
}
