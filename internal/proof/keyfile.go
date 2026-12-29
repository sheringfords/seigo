package proof

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
)

const (
	// EncryptedKeySchema versions the encrypted form of signing.key.
	EncryptedKeySchema = "seigo.encrypted-key.v1"
	// HistoryFilename is the file of the KeyHistory in the state directory.
	HistoryFilename = "keys.json"
	// NextKeyFilename is there only while a change of the key is not complete.
	NextKeyFilename = "signing.next.key"

	encryptedKDF    = "pbkdf2-hmac-sha256"
	encryptedCipher = "aes-256-gcm"
	// kdfIterations is what OWASP recommends for this KDF. scrypt and Argon2 are
	// not in the standard library.
	kdfIterations    = 600_000
	minKDFIterations = 100_000
	maxKDFIterations = 10_000_000
	kdfSaltSize      = 32
	// MinPassphrase is the shortest passphrase that a new key takes.
	MinPassphrase = 12
)

var (
	// ErrKeyEncrypted: signing.key is encrypted, and there is no passphrase.
	ErrKeyEncrypted = errors.New("the signing key is encrypted and needs its passphrase")
	// ErrKeyNotEncrypted: there is a passphrase, and signing.key does not need it.
	ErrKeyNotEncrypted = errors.New("a passphrase is set, and the signing key is not encrypted")
	// ErrPassphrase: the passphrase is wrong, or the file was changed. The two
	// look the same.
	ErrPassphrase = errors.New("the passphrase is wrong, or the encrypted key was changed")
	// ErrKeyChangeOpen: a change of the signing key stopped half way.
	ErrKeyChangeOpen = errors.New("a change of the signing key is not complete; run seigo key rotate again to complete it")
)

// encryptedKey is a PKCS8 key under a passphrase. All but Ciphertext is
// authenticated together with the key.
type encryptedKey struct {
	Schema     string `json:"schema"`
	KeyID      string `json:"key_id"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations"`
	Salt       []byte `json:"salt"`
	Cipher     string `json:"cipher"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext,omitempty"`
}

func (e encryptedKey) aead(passphrase []byte) (cipher.AEAD, []byte, error) {
	key, err := pbkdf2.Key(sha256.New, string(passphrase), e.Salt, e.Iterations, 32)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	e.Ciphertext = nil
	header, err := json.Marshal(e)
	return aead, append([]byte(EncryptedKeySchema+"\x00"), header...), err
}

// marshalKey writes a private key as the content of signing.key: PKCS8 in PEM, or
// encrypted if there is a passphrase.
func marshalKey(priv ed25519.PrivateKey, passphrase []byte) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	if len(passphrase) == 0 {
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
	}
	if len(passphrase) < MinPassphrase {
		return nil, fmt.Errorf("a passphrase needs at least %d bytes", MinPassphrase)
	}
	e := encryptedKey{
		Schema: EncryptedKeySchema, KeyID: KeyIDFor(priv.Public().(ed25519.PublicKey)),
		KDF: encryptedKDF, Iterations: kdfIterations, Salt: make([]byte, kdfSaltSize),
		Cipher: encryptedCipher, Nonce: make([]byte, 12),
	}
	if _, err := rand.Read(e.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(e.Nonce); err != nil {
		return nil, err
	}
	aead, header, err := e.aead(passphrase)
	if err != nil {
		return nil, err
	}
	e.Ciphertext = aead.Seal(nil, e.Nonce, der, header)
	out, err := json.MarshalIndent(e, "", "  ")
	return append(out, '\n'), err
}

// isEncryptedKey says whether data is meant to be an encrypted key: a PEM file does
// not begin with a brace.
func isEncryptedKey(data []byte) bool { return bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) }

// parseKey reads what marshalKey wrote. It never falls back from one form to the
// other: a server that was told to use a passphrase does not start on a plain key.
func parseKey(data, passphrase []byte) (*Identity, error) {
	if !isEncryptedKey(data) {
		if len(passphrase) > 0 {
			return nil, ErrKeyNotEncrypted
		}
		return parsePrivateKeyPEM(data)
	}
	if len(passphrase) == 0 {
		return nil, ErrKeyEncrypted
	}
	var e encryptedKey
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return nil, fmt.Errorf("read the encrypted key: %w", err)
	}
	if e.Schema != EncryptedKeySchema || e.KDF != encryptedKDF || e.Cipher != encryptedCipher {
		return nil, fmt.Errorf("unsupported encrypted key: schema %q, kdf %q, cipher %q", e.Schema, e.KDF, e.Cipher)
	}
	if e.Iterations < minKDFIterations || e.Iterations > maxKDFIterations || len(e.Salt) < 16 || len(e.Nonce) != 12 {
		return nil, fmt.Errorf("the encrypted key has parameters out of range: %d iterations, a salt of %d bytes, a nonce of %d", e.Iterations, len(e.Salt), len(e.Nonce))
	}
	aead, header, err := e.aead(passphrase)
	if err != nil {
		return nil, err
	}
	der, err := aead.Open(nil, e.Nonce, e.Ciphertext, header)
	if err != nil {
		return nil, ErrPassphrase
	}
	id, err := parsePrivateKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		return nil, err
	}
	if id.KeyID != e.KeyID {
		return nil, fmt.Errorf("the encrypted key is %s and says %s", id.KeyID, e.KeyID)
	}
	return id, nil
}

// ReadKeyHistory reads the history of a state directory. Without the file it is
// empty: the server has not changed its key with seigo key rotate.
func ReadKeyHistory(stateDir string) (KeyHistory, error) {
	path := filepath.Join(stateDir, HistoryFilename)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return KeyHistory{}, nil
	}
	if err != nil {
		return KeyHistory{}, err
	}
	h, err := ParseKeyHistory(data)
	if err != nil {
		return KeyHistory{}, fmt.Errorf("%s: %w", path, err)
	}
	return h, nil
}

func writeKeyHistory(stateDir string, h KeyHistory) error {
	data, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(stateDir, HistoryFilename), append(data, '\n'), 0o644)
}

// With returns the history with id as the current key. It adds the key if somebody
// changed the files by hand, and refuses one that was retired or compromised.
func (h KeyHistory) With(id *Identity, now time.Time) (KeyHistory, error) {
	v, err := id.Verifier()
	if err != nil {
		return KeyHistory{}, err
	}
	switch cur := h.Current(); {
	case cur.KeyID != id.KeyID:
		public := []byte(id.PublicKey)
		if id.Signer != nil {
			public = id.Signer.PublicKey()
		}
		return h.Add(v, public, now)
	case cur.CompromisedAt != "":
		return KeyHistory{}, fmt.Errorf("%w: %s is the current key; change it with seigo key rotate", ErrKeyCompromised, id.KeyID)
	}
	return h, nil
}

// checkNoChange refuses a state directory in which a key change is open.
func checkNoChange(stateDir string) error {
	_, err := os.Lstat(filepath.Join(stateDir, NextKeyFilename))
	if err == nil {
		return ErrKeyChangeOpen
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// checkHistory refuses a key that the history says is retired or compromised.
func checkHistory(stateDir string, id *Identity) error {
	h, err := ReadKeyHistory(stateDir)
	if err != nil || len(h.Keys) == 0 {
		return err
	}
	_, err = h.With(id, time.Now())
	return err
}

// OpenIdentity returns the identity that signs for a state directory: the one of
// signer if it is not nil, and else that of signing.key, which it creates if there
// is none. With a passphrase the file must be encrypted, and without one it must
// not be. created says that the key is new.
func OpenIdentity(stateDir string, passphrase []byte, signer Signer) (id *Identity, created bool, err error) {
	if err := checkNoChange(stateDir); err != nil {
		return nil, false, err
	}
	if signer != nil {
		id, err = NewIdentity(signer)
	} else {
		id, created, err = loadOrCreate(stateDir, passphrase)
	}
	if err != nil {
		return nil, false, err
	}
	return id, created, checkHistory(stateDir, id)
}

// EncryptKey writes signing.key again under next, or in plain form if next is
// empty. The key stays the same. Whoever read the old file still has it.
func EncryptKey(stateDir string, passphrase, next []byte) (*Identity, error) {
	if err := checkNoChange(stateDir); err != nil {
		return nil, err
	}
	path := filepath.Join(stateDir, PrivateKeyFilename)
	id, err := loadIdentity(path, filepath.Join(stateDir, PublicKeyFilename), passphrase)
	if err != nil {
		return nil, err
	}
	data, err := marshalKey(id.PrivateKey, next)
	if err != nil {
		return nil, err
	}
	return id, atomicfile.Write(path, data, 0o600)
}

// RotateKey makes a new signing key and retires the current one in the history. The
// old private key stays beside it as signing.v<version>.key, in the form that it
// had. If it stops half way, no server starts on the directory, and a second call
// completes the change with the same new key.
//
// signer is the new external signer, or nil. With one there is only the history to
// change, because its key is not here.
func RotateKey(stateDir string, passphrase []byte, signer Signer, now time.Time) (old, next KeyRecord, err error) {
	fail := func(err error) (KeyRecord, KeyRecord, error) { return KeyRecord{}, KeyRecord{}, err }
	h, err := ReadKeyHistory(stateDir)
	if err != nil {
		return fail(err)
	}
	keyPath, pubPath, nextPath := filepath.Join(stateDir, PrivateKeyFilename), filepath.Join(stateDir, PublicKeyFilename), filepath.Join(stateDir, NextKeyFilename)
	if signer != nil {
		id, err := NewIdentity(signer)
		if err != nil {
			return fail(err)
		}
		if len(h.Keys) == 0 || h.Current().KeyID == id.KeyID {
			return fail(errors.New("the signer still has the key that is in use, or there is no key history yet; run seigo key history before the signer gets its new key"))
		}
		old := h.Current()
		if h, err = h.With(id, now); err != nil {
			return fail(err)
		}
		return old, h.Current(), writeKeyHistory(stateDir, h)
	}

	oldData, err := os.ReadFile(keyPath)
	if err != nil {
		return fail(err)
	}
	cur, err := parseKey(oldData, passphrase)
	if err != nil {
		return fail(fmt.Errorf("load %s: %w", keyPath, err))
	}
	newData, err := os.ReadFile(nextPath)
	if errors.Is(err, os.ErrNotExist) {
		// A wrong signing.pub is found before anything changes.
		if err := ensurePublicKey(pubPath, cur); err != nil {
			return fail(err)
		}
		if h.Current().KeyID != cur.KeyID {
			if h, err = h.With(cur, now); err != nil {
				return fail(err)
			}
			if err := writeKeyHistory(stateDir, h); err != nil {
				return fail(err)
			}
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return fail(err)
		}
		if newData, err = marshalKey(priv, passphrase); err != nil {
			return fail(err)
		}
		if err := atomicfile.Create(nextPath, newData, 0o600); err != nil {
			return fail(err)
		}
	} else if err != nil {
		return fail(err)
	}
	id, err := parseKey(newData, passphrase)
	if err != nil {
		return fail(fmt.Errorf("load %s: %w", nextPath, err))
	}
	if h.Current().KeyID != id.KeyID {
		if h, err = h.With(id, now); err != nil {
			return fail(err)
		}
		if err := writeKeyHistory(stateDir, h); err != nil {
			return fail(err)
		}
	}
	if cur.KeyID == id.KeyID && len(h.Keys) > 1 { // only the last step is missing
		return h.Keys[len(h.Keys)-2], h.Current(), os.Remove(nextPath)
	}
	if len(h.Keys) < 2 || cur.KeyID != h.Keys[len(h.Keys)-2].KeyID {
		return fail(fmt.Errorf("%s holds %s, which is not the key before %s in the history", keyPath, cur.KeyID, id.KeyID))
	}
	old = h.Keys[len(h.Keys)-2]
	archive := filepath.Join(stateDir, fmt.Sprintf("signing.v%d.key", old.Version))
	if err := atomicfile.Create(archive, oldData, 0o600); err != nil && !errors.Is(err, os.ErrExist) {
		return fail(err)
	}
	if err := atomicfile.Write(pubPath, []byte(id.PublicPEM), 0o644); err != nil {
		return fail(err)
	}
	if err := atomicfile.Write(keyPath, newData, 0o600); err != nil {
		return fail(err)
	}
	return old, h.Current(), os.Remove(nextPath)
}

// UpdateKeyHistory changes the history file. It adds id first if the key is not in
// it; id may be nil.
func UpdateKeyHistory(stateDir string, id *Identity, now time.Time, change func(KeyHistory) (KeyHistory, error)) (KeyHistory, error) {
	h, err := ReadKeyHistory(stateDir)
	if err != nil {
		return KeyHistory{}, err
	}
	if id != nil && h.Current().KeyID != id.KeyID {
		if h, err = h.With(id, now); err != nil {
			return KeyHistory{}, err
		}
	}
	if change != nil {
		if h, err = change(h); err != nil {
			return KeyHistory{}, err
		}
	}
	return h, writeKeyHistory(stateDir, h)
}

// ServerKeyring is what a server trusts for its own records: its key history with
// id as the current key.
func ServerKeyring(stateDir string, id *Identity) (*Keyring, error) {
	h, err := ReadKeyHistory(stateDir)
	if err != nil {
		return nil, err
	}
	if h, err = h.With(id, time.Now()); err != nil {
		return nil, err
	}
	return h.Keyring()
}
