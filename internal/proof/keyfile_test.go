package proof

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
)

var (
	pass = []byte("correct horse battery")
	noon = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
)

func open(t *testing.T, dir string, passphrase []byte) *Identity {
	t.Helper()
	id, _, err := OpenIdentity(dir, passphrase, nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestEncryptedKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, PrivateKeyFilename)
	id, created, err := OpenIdentity(dir, pass, nil)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode(), err)
	}
	if again := open(t, dir, pass); again.KeyID != id.KeyID {
		t.Error("another key after a restart")
	}
	file, _ := os.ReadFile(path)
	if bytes.Contains(file, id.PrivateKey.Seed()) || bytes.Contains(file, []byte("PRIVATE KEY")) {
		t.Error("the key is in the clear")
	}
	if _, _, err := OpenIdentity(dir, []byte("wrong horse battery"), nil); !errors.Is(err, ErrPassphrase) {
		t.Errorf("a wrong passphrase: %v", err)
	}
	if _, _, err := LoadOrCreateIdentity(dir); !errors.Is(err, ErrKeyEncrypted) {
		t.Errorf("no passphrase: %v", err)
	}
	if now, _ := os.ReadFile(path); !bytes.Equal(now, file) {
		t.Error("a failed load changed the file")
	}

	var good encryptedKey
	if err := json.Unmarshal(file, &good); err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*encryptedKey){
		"key ID":     func(e *encryptedKey) { e.KeyID = "ed25519:0000000000000000" },
		"iterations": func(e *encryptedKey) { e.Iterations++ },
		"salt":       func(e *encryptedKey) { e.Salt[0] ^= 1 },
		"nonce":      func(e *encryptedKey) { e.Nonce[0] ^= 1 },
		"ciphertext": func(e *encryptedKey) { e.Ciphertext[0] ^= 1 },
		"tag":        func(e *encryptedKey) { e.Ciphertext[len(e.Ciphertext)-1] ^= 1 },
	} {
		bad := good
		bad.Salt, bad.Nonce, bad.Ciphertext = bytes.Clone(good.Salt), bytes.Clone(good.Nonce), bytes.Clone(good.Ciphertext)
		edit(&bad)
		data, _ := json.Marshal(bad)
		if _, err := parseKey(data, pass); !errors.Is(err, ErrPassphrase) {
			t.Errorf("%s changed: %v", name, err)
		}
	}
	for name, edit := range map[string]func(*encryptedKey){
		"schema":              func(e *encryptedKey) { e.Schema = "seigo.encrypted-key.v2" },
		"KDF":                 func(e *encryptedKey) { e.KDF = "none" },
		"cipher":              func(e *encryptedKey) { e.Cipher = "none" },
		"cheap KDF":           func(e *encryptedKey) { e.Iterations = 1 },
		"KDF without an end":  func(e *encryptedKey) { e.Iterations = 1 << 40 },
		"nonce of a bad size": func(e *encryptedKey) { e.Nonce = nil },
	} {
		bad := good
		edit(&bad)
		data, _ := json.Marshal(bad)
		if _, err := parseKey(data, pass); err == nil || errors.Is(err, ErrPassphrase) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := OpenIdentity(t.TempDir(), []byte("short"), nil); err == nil {
		t.Error("a short passphrase was accepted")
	}
}

func TestEncryptKey(t *testing.T) {
	dir := t.TempDir()
	id := open(t, dir, nil)
	// Somebody who sets a passphrase believes that the key is encrypted.
	if _, _, err := OpenIdentity(dir, pass, nil); !errors.Is(err, ErrKeyNotEncrypted) {
		t.Errorf("a plain key: %v", err)
	}
	next := []byte("another passphrase")
	for _, step := range []struct{ was, to []byte }{{nil, pass}, {pass, next}, {next, nil}} {
		if _, err := EncryptKey(dir, step.was, step.to); err != nil {
			t.Fatal(err)
		}
		if got := open(t, dir, step.to); got.KeyID != id.KeyID {
			t.Fatal("the key changed")
		}
		if _, _, err := OpenIdentity(dir, step.was, nil); err == nil {
			t.Errorf("%q still opens the key", step.was)
		}
	}
}

func TestRotateKey(t *testing.T) {
	for name, pass := range map[string][]byte{"plain": nil, "encrypted": pass} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			first := open(t, dir, pass)
			old, cur, err := RotateKey(dir, pass, nil, noon)
			if err != nil {
				t.Fatal(err)
			}
			second := open(t, dir, pass)
			if old.Version != 1 || old.KeyID != first.KeyID || old.RetiredAt == "" || cur.Version != 2 || cur.KeyID != second.KeyID || second.KeyID == first.KeyID {
				t.Errorf("%+v %+v", old, cur)
			}
			archived, err := os.ReadFile(filepath.Join(dir, "signing.v1.key"))
			if err != nil {
				t.Fatal(err)
			}
			if id, err := parseKey(archived, pass); err != nil || id.KeyID != first.KeyID {
				t.Errorf("the old key: %v", err)
			}
			ring, err := ServerKeyring(dir, second)
			if err != nil || ring.Len() != 2 {
				t.Errorf("%d keys, %v", ring.Len(), err)
			}

			// The old file is put back.
			if err := os.WriteFile(filepath.Join(dir, PrivateKeyFilename), archived, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(filepath.Join(dir, PublicKeyFilename)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := OpenIdentity(dir, pass, nil); err == nil {
				t.Error("a retired key signs again")
			}
		})
	}
}

// A crash at every step of a change leaves a directory on which nothing starts, or
// one key that is complete. A second call ends the change.
func TestRotateKeySurvivesACrash(t *testing.T) {
	t.Cleanup(func() { atomicfile.TestHook = nil })
	crash := errors.New("crash")
	for fail := 1; ; fail++ {
		dir := t.TempDir()
		first := open(t, dir, nil)
		steps := 0
		atomicfile.TestHook = func(string, string) error {
			if steps++; steps >= fail {
				return crash
			}
			return nil
		}
		_, _, err := RotateKey(dir, nil, nil, noon)
		atomicfile.TestHook = nil
		if err == nil {
			if fail < 10 {
				t.Fatalf("only %d steps", fail)
			}
			return
		}
		if !errors.Is(err, crash) {
			t.Fatal(err)
		}
		if id, _, err := OpenIdentity(dir, nil, nil); err == nil && id.KeyID != first.KeyID || err != nil && !errors.Is(err, ErrKeyChangeOpen) {
			t.Errorf("step %d: %v", fail, err)
		}
		if _, _, err := RotateKey(dir, nil, nil, noon); err != nil {
			t.Errorf("step %d: again: %v", fail, err)
			continue
		}
		id := open(t, dir, nil)
		h, err := ReadKeyHistory(dir)
		if err != nil || len(h.Keys) != 2 || h.Keys[0].KeyID != first.KeyID || h.Keys[1].KeyID != id.KeyID {
			t.Errorf("step %d: history %+v %v", fail, h, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "signing.v1.key")); err != nil {
			t.Errorf("step %d: %v", fail, err)
		}
	}
}

// Nobody signs with a key that is marked, and a change of the key is the way on.
func TestCompromisedKeyDoesNotSign(t *testing.T) {
	dir := t.TempDir()
	id := open(t, dir, nil)
	if _, err := UpdateKeyHistory(dir, id, noon, func(h KeyHistory) (KeyHistory, error) { return h.Compromised(id.KeyID, noon, nil) }); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenIdentity(dir, nil, nil); !errors.Is(err, ErrKeyCompromised) {
		t.Errorf("%v", err)
	}
	if _, _, err := RotateKey(dir, nil, nil, noon); err != nil {
		t.Fatal(err)
	}
	if next := open(t, dir, nil); next.KeyID == id.KeyID {
		t.Error("the same key")
	}
	if h, err := ReadKeyHistory(dir); err != nil || h.Keys[0].CompromisedAt == "" {
		t.Errorf("the mark is gone: %+v %v", h, err)
	}
}

// An external signer has its own files, and only its history is here.
func TestRotateExternalSigner(t *testing.T) {
	dir := t.TempDir()
	one, two := open(t, t.TempDir(), nil), open(t, t.TempDir(), nil)
	a, b := Ed25519Signer(one.PrivateKey), Ed25519Signer(two.PrivateKey)
	id, _, err := OpenIdentity(dir, nil, a)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := RotateKey(dir, nil, b, noon); err == nil {
		t.Error("the key before is not on record")
	}
	if _, err := UpdateKeyHistory(dir, id, noon, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RotateKey(dir, nil, a, noon); err == nil {
		t.Error("the signer has the same key")
	}
	if old, cur, err := RotateKey(dir, nil, b, noon); err != nil || old.KeyID != one.KeyID || cur.KeyID != two.KeyID {
		t.Errorf("%+v %+v %v", old, cur, err)
	}
	if _, err := os.Stat(filepath.Join(dir, PrivateKeyFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a key file: %v", err)
	}
	if _, _, err := OpenIdentity(dir, nil, a); err == nil {
		t.Error("the retired signer signs again")
	}
}
