package lease

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	// ProfileSoftwareDPoP is possession-only DPoP (cannot distinguish a live disk
	// clone from the original node until a supervisor advances the incarnation).
	ProfileSoftwareDPoP = "software_dpop"
	// ProfileAttestedIncarnation requires a single-use server enrollment challenge
	// signed by the enrolling workload key and enforces a server-side monotonic
	// incarnation counter so disk clones lose authority immediately on re-enrollment.
	ProfileAttestedIncarnation = "attested_incarnation"
)

var (
	ErrAttestationInvalid       = errors.New("invalid workload enrollment attestation")
	ErrStaleAuthorityIncarnation = errors.New("capability lease authority_incarnation is stale")
)

// KeyThumbprint is the RFC 7638 thumbprint of an Ed25519 public key, as stored
// in a workload's enrollment.
func KeyThumbprint(pub ed25519.PublicKey) string {
	return jwkThumbprint(dpopJWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)})
}

func enrollmentAttestationMessage(nonce, workloadID, bootID, jkt string, expectedIncarnation uint64) []byte {
	return []byte(fmt.Sprintf("seigo.enroll.v1:%s:%s:%s:%s:%d", nonce, workloadID, bootID, jkt, expectedIncarnation))
}

// SignEnrollmentAttestation signs a server-issued enrollment challenge using
// the workload's DeviceKey, returning base64url-encoded (publicKey, signature).
func (k *DeviceKey) SignEnrollmentAttestation(nonce, workloadID, bootID string, expectedIncarnation uint64) (pubKeyB64, sigB64 string, err error) {
	if k == nil || len(k.private) != ed25519.PrivateKeySize || nonce == "" || workloadID == "" || bootID == "" {
		return "", "", ErrAttestationInvalid
	}
	pub := k.private.Public().(ed25519.PublicKey)
	msg := enrollmentAttestationMessage(nonce, workloadID, bootID, k.Thumbprint(), expectedIncarnation)
	sig := ed25519.Sign(k.private, msg)
	return base64.RawURLEncoding.EncodeToString(pub), base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyEnrollmentAttestation verifies that pubKeyB64 derives jkt and that
// sigB64 is a valid Ed25519 signature over the canonical enrollment challenge.
func VerifyEnrollmentAttestation(pubKeyB64, sigB64, nonce, workloadID, bootID, jkt string, expectedIncarnation uint64) error {
	pubBytes, err := base64.RawURLEncoding.Strict().DecodeString(pubKeyB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return ErrAttestationInvalid
	}
	derivedJKT := jwkThumbprint(dpopJWK{Kty: "OKP", Crv: "Ed25519", X: pubKeyB64})
	if derivedJKT != jkt {
		return ErrAttestationInvalid
	}
	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return ErrAttestationInvalid
	}
	msg := enrollmentAttestationMessage(nonce, workloadID, bootID, jkt, expectedIncarnation)
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), msg, sigBytes) {
		return ErrAttestationInvalid
	}
	return nil
}
