//go:build go1.27

package proof

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"slices"
)

// AlgComposite is Composite ML-DSA of RFC 10073, id-MLDSA65-Ed25519-SHA512: a
// signature holds as long as one of the two schemes does. crypto/mldsa is in the
// standard library from Go 1.27 on, so a program that an older Go built refuses
// such a key by name.
//
// Neither half is a signature of the message by itself. Both cover a prefix with
// the label of the composite, and ML-DSA has the label as its context as well.
const AlgComposite = "ed25519+ml-dsa-65"

const (
	compositePrefix = "CompositeAlgorithmSignatures2025"
	compositeLabel  = "COMPSIG-MLDSA65-Ed25519-SHA512"
	// compositeContext is the application context of all that Seigo signs so.
	compositeContext = "seigo.proof.v1"

	compositePublicSize    = mldsa.MLDSA65PublicKeySize + ed25519.PublicKeySize
	compositeSignatureSize = mldsa.MLDSA65SignatureSize + ed25519.SignatureSize
	// CompositeSeedSize is the size of a private key: the seed of ML-DSA, and then
	// that of Ed25519.
	CompositeSeedSize = mldsa.PrivateKeySize + ed25519.SeedSize
)

func init() {
	registerAlgorithm(AlgComposite, func(public []byte) (Verifier, error) {
		return newCompositeVerifier(public, compositeContext)
	})
}

// compositeMessage is M' of RFC 10073 section 2.2.
func compositeMessage(message []byte, context string) []byte {
	h := sha512.Sum512(message)
	return slices.Concat([]byte(compositePrefix+compositeLabel), []byte{byte(len(context))}, []byte(context), h[:])
}

type compositeSigner struct {
	ml      *mldsa.PrivateKey
	ed      ed25519.PrivateKey
	context string
}

// GenerateComposite makes a new key. Its halves must never be used alone or in
// another key (RFC 10073 section 3.1).
func GenerateComposite() (Signer, []byte, error) {
	seed := make([]byte, CompositeSeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, err
	}
	s, err := NewCompositeSigner(seed)
	return s, seed, err
}

// NewCompositeSigner returns the Signer of a private key.
func NewCompositeSigner(seed []byte) (Signer, error) {
	return newCompositeSigner(seed, compositeContext)
}

func newCompositeSigner(seed []byte, context string) (Signer, error) {
	if len(seed) != CompositeSeedSize || len(context) > 255 {
		return nil, fmt.Errorf("proof: a %s key has %d bytes, not %d", AlgComposite, CompositeSeedSize, len(seed))
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, err
	}
	return &compositeSigner{ml, ed25519.NewKeyFromSeed(seed[mldsa.PrivateKeySize:]), context}, nil
}

func (*compositeSigner) Algorithm() string { return AlgComposite }

func (k *compositeSigner) PublicKey() []byte {
	return slices.Concat(k.ml.PublicKey().Bytes(), k.ed.Public().(ed25519.PublicKey))
}

func (k *compositeSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	m := compositeMessage(message, k.context)
	sig, err := k.ml.Sign(nil, m, &mldsa.Options{Context: compositeLabel})
	if err != nil {
		return nil, err
	}
	return append(sig, ed25519.Sign(k.ed, m)...), nil
}

type compositeVerifier struct {
	ml      *mldsa.PublicKey
	ed      ed25519.PublicKey
	id      string
	context string
}

func newCompositeVerifier(public []byte, context string) (Verifier, error) {
	if len(public) != compositePublicSize || len(context) > 255 {
		return nil, fmt.Errorf("proof: a %s public key has %d bytes, not %d", AlgComposite, compositePublicSize, len(public))
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public[:mldsa.MLDSA65PublicKeySize])
	if err != nil {
		return nil, err
	}
	return &compositeVerifier{ml, ed25519.PublicKey(slices.Clone(public[mldsa.MLDSA65PublicKeySize:])), keyIDOf(AlgComposite, public), context}, nil
}

func (*compositeVerifier) Algorithm() string { return AlgComposite }
func (v *compositeVerifier) KeyID() string   { return v.id }

// Verify needs both halves.
func (v *compositeVerifier) Verify(message, signature []byte) error {
	if len(signature) != compositeSignatureSize {
		return errors.New("proof: a composite signature has two halves of fixed size")
	}
	m, n := compositeMessage(message, v.context), mldsa.MLDSA65SignatureSize
	if err := mldsa.Verify(v.ml, m, signature[:n], &mldsa.Options{Context: compositeLabel}); err != nil {
		return errBadSignature
	}
	if !ed25519.Verify(v.ed, m, signature[n:]) {
		return errBadSignature
	}
	return nil
}
