package reconcile

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
)

// PackAttestationSchema names the signed statement that a pack passed the gate.
const PackAttestationSchema = "seigo.probe-pack-attestation.v0"

// PackAttestation says that the file with PackDigest passed every case of Gate.
// A driver of seigo.yaml uses a pack only with one, signed by the key that
// seigo.yaml names.
type PackAttestation struct {
	Schema     string   `json:"schema"`
	Pack       string   `json:"pack"`
	PackDigest string   `json:"pack_digest"`
	Origin     string   `json:"origin"`
	Gate       string   `json:"gate"`
	Cases      []string `json:"cases"`
	IssuedAt   string   `json:"issued_at"`
	KeyID      string   `json:"key_id"`
	Signature  string   `json:"signature,omitempty"`
}

var errPackFailed = errors.New("the pack did not pass the gate: nothing was signed")

func (a PackAttestation) digest() ([]byte, error) {
	a.Signature = ""
	raw, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	if raw, err = canonjson.JCS(raw); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(PackAttestationSchema+"\x00"), raw...))
	return sum[:], nil
}

// AttestProbePack runs the gate on a pack and signs the result with id, if every
// case passed. There is no other way to sign one.
func AttestProbePack(ctx context.Context, raw []byte, id *proof.Identity, now time.Time) (*PackAttestation, *GateReport, error) {
	p, err := ParseProbePack(raw)
	if err != nil {
		return nil, nil, err
	}
	report, err := VerifyProbePack(ctx, p)
	if err != nil {
		return nil, nil, err
	}
	if !report.Passed {
		return nil, report, errPackFailed
	}
	a := &PackAttestation{Schema: PackAttestationSchema, Pack: p.Name, PackDigest: p.Digest, Origin: p.Request.Origin, Gate: GateSchema,
		Cases: GateCaseNames(), IssuedAt: now.UTC().Format(time.RFC3339), KeyID: id.KeyID}
	d, err := a.digest()
	if err != nil {
		return nil, report, err
	}
	sig, err := proof.SignEd25519(id.Key(), d)
	if err != nil {
		return nil, report, err
	}
	a.Signature = base64.StdEncoding.EncodeToString(sig)
	return a, report, nil
}

// OpenAttestedPack returns the pack in raw if attestation is about exactly these
// bytes and this version of the gate, and pub signed it.
func OpenAttestedPack(raw, attestation []byte, pub ed25519.PublicKey) (*ProbePack, error) {
	if _, err := canonjson.ParseStrict(attestation); err != nil {
		return nil, fmt.Errorf("probe pack attestation: %w", err)
	}
	var a PackAttestation
	if err := json.Unmarshal(attestation, &a); err != nil {
		return nil, fmt.Errorf("probe pack attestation: %w", err)
	}
	d, err := a.digest()
	if err != nil {
		return nil, fmt.Errorf("probe pack attestation: %w", err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(a.Signature)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, d, sig) {
		return nil, errors.New("probe pack attestation: the key in pack_key did not sign it")
	}
	if a.Schema != PackAttestationSchema || a.Gate != GateSchema || !slices.Equal(a.Cases, GateCaseNames()) {
		return nil, errors.New("probe pack attestation: it is of another version of the gate; run seigo probe verify again")
	}
	if a.PackDigest != packDigest(raw) {
		return nil, errors.New("probe pack attestation: the pack was changed since; run seigo probe verify again")
	}
	p, err := ParseProbePack(raw)
	if err != nil {
		return nil, err
	}
	return p, ValidateProbePack(p)
}

// ReadPackFile reads a pack or an attestation, which are both small.
func ReadPackFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxPackFile+1))
	if err == nil && len(raw) > maxPackFile {
		err = fmt.Errorf("%s has more than %d bytes", path, maxPackFile)
	}
	return raw, err
}

func packFromConfig(rc *config.ReconcileConfig, timeout time.Duration) (Driver, error) {
	raw, err1 := ReadPackFile(rc.PackFile)
	attestation, err2 := ReadPackFile(rc.PackAttestation)
	key, err3 := base64.StdEncoding.Strict().DecodeString(rc.PackKey)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, fmt.Errorf("probe pack: %w", err)
	}
	p, err := OpenAttestedPack(raw, attestation, key)
	if err != nil {
		return nil, err
	}
	d, err := NewPackDriver(p)
	if err != nil {
		return nil, err
	}
	d.SecretRefs, d.Timeout = rc.SecretRefs, timeout
	return d, nil
}
