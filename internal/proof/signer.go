package proof

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"
)

// AlgEd25519 is the algorithm of every key that Seigo makes itself.
const AlgEd25519 = "ed25519"

// signTimeout bounds one signature of a Signer, which may ask another machine.
// Events are signed inside of the transaction that stores them.
const signTimeout = 10 * time.Second

var (
	// ErrNoSigner: there is no key to sign with.
	ErrNoSigner = errors.New("proof: signing identity required")
	// ErrSigner: a Signer failed, or gave a signature that its key does not verify.
	ErrSigner = errors.New("proof: the signer failed")
	// ErrAlgorithm: a format or this build has no use for the algorithm of a key.
	ErrAlgorithm = errors.New("proof: unsupported signature algorithm")
)

// Signer signs with one private key that Seigo does not have to see: it can be in
// a KMS or an HSM. An adapter needs only the standard library's types. NewIdentity
// makes a signing identity of it. A Signer is used by many goroutines at once.
type Signer interface {
	// Algorithm names the scheme, such as AlgEd25519. It must be registered.
	Algorithm() string
	// PublicKey is the public key in the raw encoding of the algorithm.
	PublicKey() []byte
	// Sign signs message as it is. Seigo gives it a digest with a domain in front,
	// and in the older formats a short text. Ed25519 has no prehash here.
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

// Verifier checks the signatures of one public key.
type Verifier interface {
	Algorithm() string
	KeyID() string
	// Verify returns nil only for a good signature of message.
	Verify(message, signature []byte) error
}

// Ed25519Signer is the Signer of a private key in memory.
type Ed25519Signer ed25519.PrivateKey

func (Ed25519Signer) Algorithm() string { return AlgEd25519 }

func (k Ed25519Signer) PublicKey() []byte {
	if len(k) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.PrivateKey(k).Public().(ed25519.PublicKey)
}

func (k Ed25519Signer) Sign(_ context.Context, message []byte) ([]byte, error) {
	if len(k) != ed25519.PrivateKeySize {
		return nil, ErrNoSigner
	}
	return ed25519.Sign(ed25519.PrivateKey(k), message), nil
}

// NewIdentity makes an identity that signs with s. Events, epoch roots, heads and
// leases take any registered algorithm. The other formats, execution witnesses of
// version 1 among them, are fixed to Ed25519 and refuse another key.
func NewIdentity(s Signer) (*Identity, error) {
	if s == nil {
		return nil, ErrNoSigner
	}
	v, err := NewVerifier(s.Algorithm(), s.PublicKey())
	if err != nil {
		return nil, err
	}
	id := &Identity{Signer: s, KeyID: v.KeyID(), verifier: v}
	if s.Algorithm() == AlgEd25519 {
		id.PublicKey = ed25519.PublicKey(slices.Clone(s.PublicKey()))
	}
	if id.PublicPEM, err = publicPEM(s.Algorithm(), s.PublicKey()); err != nil {
		return nil, err
	}
	return id, nil
}

// Algorithm is the algorithm of the identity's key.
func (id *Identity) Algorithm() string {
	if id != nil && id.Signer != nil {
		return id.Signer.Algorithm()
	}
	return AlgEd25519
}

// Verifier checks what the identity signs.
func (id *Identity) Verifier() (Verifier, error) {
	switch {
	case id == nil:
		return nil, ErrNoSigner
	case id.verifier != nil:
		return id.verifier, nil
	}
	return NewVerifier(AlgEd25519, id.PublicKey)
}

// Sign signs message with the identity's key. A signature of a Signer is checked
// before it is used: one that does not verify would be in the log for good.
func (id *Identity) Sign(message []byte) ([]byte, error) {
	if id == nil {
		return nil, ErrNoSigner
	}
	if id.Signer == nil {
		return Ed25519Signer(id.PrivateKey).Sign(context.Background(), message)
	}
	ctx, cancel := context.WithTimeout(context.Background(), signTimeout)
	defer cancel()
	sig, err := id.Signer.Sign(ctx, message)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSigner, err)
	}
	v, err := id.Verifier()
	if err != nil {
		return nil, err
	}
	if err := v.Verify(message, sig); err != nil {
		return nil, fmt.Errorf("%w: its signature does not verify with %s", ErrSigner, id.KeyID)
	}
	return sig, nil
}

// Key is the identity's key for the formats that are fixed to Ed25519. SignEd25519
// uses it.
func (id *Identity) Key() crypto.Signer {
	switch {
	case id == nil:
		return nil
	case id.Signer == nil:
		return id.PrivateKey
	}
	return identityKey{id}
}

// identityKey lets an identity stand where a private key is expected.
type identityKey struct{ id *Identity }

func (k identityKey) Public() crypto.PublicKey { return k.id.PublicKey }

func (k identityKey) Sign(_ io.Reader, message []byte, _ crypto.SignerOpts) ([]byte, error) {
	return k.id.Sign(message)
}

// Ed25519Public returns the public key of key, or nil if it is no Ed25519 key.
func Ed25519Public(key crypto.Signer) ed25519.PublicKey {
	if priv, ok := key.(ed25519.PrivateKey); ok && len(priv) != ed25519.PrivateKeySize {
		return nil // Public would panic
	}
	if key == nil {
		return nil
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil
	}
	return pub
}

// SignEd25519 signs message, without a prehash, for a format that knows Ed25519
// only. It refuses any other key.
func SignEd25519(key crypto.Signer, message []byte) ([]byte, error) {
	if Ed25519Public(key) == nil {
		return nil, fmt.Errorf("%w: this format needs an Ed25519 key", ErrAlgorithm)
	}
	return key.Sign(nil, message, crypto.Hash(0))
}
