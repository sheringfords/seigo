package lease

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

var (
	ErrDPoPInvalid = errors.New("invalid DPoP proof")
	ErrDPoPReplay  = errors.New("DPoP proof already used")
	ErrDeviceFork  = errors.New("device binding epoch or boot key mismatch")
)

// DeviceKey is generated once by the VM boot supervisor, kept only in memory,
// and replaced after boot/fork. Never persist it in an image or checkpoint.
// A live memory clone can copy this key: DPoP alone cannot detect that clone.
type DeviceKey struct{ private ed25519.PrivateKey }

func NewDeviceKey() (*DeviceKey, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &DeviceKey{private: private}, nil
}

type dpopJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

func (k *DeviceKey) jwk() dpopJWK {
	return dpopJWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(k.private.Public().(ed25519.PublicKey))}
}

// Thumbprint is RFC 7638's SHA-256 thumbprint over the canonical public JWK.
func (k *DeviceKey) Thumbprint() string { return jwkThumbprint(k.jwk()) }
func jwkThumbprint(k dpopJWK) string {
	// These members have fixed values except for the base64url public key.
	return dpopHash([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + k.X + `"}`))
}
func dpopHash(b []byte) string {
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type DPoPClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	ATH   string `json:"ath"`
	Nonce string `json:"nonce,omitempty"`
}

// Proof signs an access-token-bound resource request. Query and fragment are
// excluded from htu per RFC 9449. Each call gets a fresh random jti.
func (k *DeviceKey) Proof(method, target, token, nonce string, now time.Time) (string, error) {
	uri, err := dpopURI(target)
	if err != nil || !validDPoPMethod(method) || token == "" {
		return "", ErrDPoPInvalid
	}
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	header, _ := json.Marshal(struct {
		Typ string  `json:"typ"`
		Alg string  `json:"alg"`
		JWK dpopJWK `json:"jwk"`
	}{"dpop+jwt", "EdDSA", k.jwk()})
	payload, _ := json.Marshal(DPoPClaims{base64.RawURLEncoding.EncodeToString(random[:]), method, uri, now.Unix(), dpopHash([]byte(token)), nonce})
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return message + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(k.private, []byte(message))), nil
}

func validDPoPMethod(method string) bool {
	if method == "" {
		return false
	}
	for _, c := range method {
		if !strings.ContainsRune("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", c) {
			return false
		}
	}
	return true
}

func dpopURI(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return "", ErrDPoPInvalid
	}
	u.Scheme = "https"
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && port != "443" {
		host = net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	}
	u.Host = host
	u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = "", "", "", false
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

// DPoPReplayCache must atomically reserve key through expiresAt. All accepting
// replicas must share it. Implementations fail closed on exhaustion/storage error.
type DPoPReplayCache interface {
	Consume(ctx context.Context, key string, expiresAt, now time.Time) error
}

type replayEntries map[string]int64

// MaxServerSkew is how far apart the clocks of the servers on one store may be.
// Within it, a proof is spent for all of them.
const MaxServerSkew = 5 * time.Minute

type dpopReplayCache struct {
	backend   store.Backend
	mu        sync.Mutex
	entries   replayEntries
	nextPrune time.Time
}

// NewDPoPReplayCache uses transactional durable state when backend is nonnil;
// nil is suitable only for a single process where restart invalidates all tokens.
func NewDPoPReplayCache(backend store.Backend) DPoPReplayCache {
	return &dpopReplayCache{backend: backend, entries: make(replayEntries)}
}

const replayNamespace = "mesh_dpop_replay"

func (c *dpopReplayCache) Consume(ctx context.Context, key string, expiresAt, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if key == "" || !expiresAt.After(now) {
		return ErrDPoPInvalid
	}
	// A server whose clock is behind still accepts this proof when the clock of
	// another one says that it has ended. So no server forgets it that early.
	expiresAt = expiresAt.Add(MaxServerSkew)
	if c.backend == nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		for k, expiry := range c.entries {
			if expiry <= now.UnixNano() {
				delete(c.entries, k)
			}
		}
		if _, found := c.entries[key]; found {
			return ErrDPoPReplay
		}
		c.entries[key] = expiresAt.UnixNano()
		return nil
	}
	if rel, ok := c.backend.(store.RelationalStore); ok {
		// Retain replay protection across upgrades from the legacy shared blob.
		raw, exists, err := c.backend.GetKV(ctx, replayNamespace, "entries")
		if err != nil {
			return err
		}
		if exists {
			var legacy replayEntries
			if json.Unmarshal(raw, &legacy) != nil || legacy == nil {
				return ErrDPoPInvalid
			}
			if legacy[key] > now.UnixNano() {
				return ErrDPoPReplay
			}
		}
		jtiHash := dpopHash([]byte(key))
		nowUTC := now.UTC().Format(time.RFC3339Nano)
		expUTC := expiresAt.UTC().Format(time.RFC3339Nano)
		claimed, err := rel.ClaimDPoPJTI(ctx, jtiHash, expUTC, nowUTC)
		if err != nil {
			return err
		}
		if !claimed {
			return ErrDPoPReplay
		}
		c.mu.Lock()
		shouldPrune := !now.Before(c.nextPrune)
		if shouldPrune {
			c.nextPrune = now.Add(time.Minute)
		}
		c.mu.Unlock()
		if shouldPrune {
			_, _ = rel.PruneDPoPJTI(ctx, nowUTC)
		}
		return nil
	}
	// Retain replay protection across upgrades from the legacy shared blob.
	raw, exists, err := c.backend.GetKV(ctx, replayNamespace, "entries")
	if err != nil {
		return err
	}
	if exists {
		var legacy replayEntries
		if json.Unmarshal(raw, &legacy) != nil || legacy == nil {
			return ErrDPoPInvalid
		}
		if legacy[key] > now.UnixNano() {
			return ErrDPoPReplay
		}
	}
	if err := c.prune(ctx, now); err != nil {
		return err
	}
	return c.backend.UpdateKV(ctx, replayNamespace, "jti:"+dpopHash([]byte(key)), func(raw []byte, exists bool) ([]byte, error) {
		var expiry int64
		if exists {
			if json.Unmarshal(raw, &expiry) != nil {
				return nil, ErrDPoPInvalid
			}
			if expiry > now.UnixNano() {
				return nil, ErrDPoPReplay
			}
		}
		return json.Marshal(expiresAt.UnixNano())
	})
}

// Prune at most once a minute per instance. Recheck under the row transaction so
// another replica's replacement of an expired jti cannot be deleted by a sweep.
func (c *dpopReplayCache) prune(ctx context.Context, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Before(c.nextPrune) {
		return nil
	}
	rows, err := c.backend.ListKV(ctx, replayNamespace)
	if err != nil {
		return err
	}
	for key, raw := range rows {
		if !strings.HasPrefix(key, "jti:") {
			continue
		}
		var expiry int64
		if json.Unmarshal(raw, &expiry) != nil {
			return ErrDPoPInvalid
		}
		if expiry > now.UnixNano() {
			continue
		}
		if err := c.backend.UpdateKV(ctx, replayNamespace, key, func(current []byte, exists bool) ([]byte, error) {
			if !exists {
				return nil, nil
			}
			var expiry int64
			if json.Unmarshal(current, &expiry) != nil {
				return nil, ErrDPoPInvalid
			}
			if expiry <= now.UnixNano() {
				return nil, nil
			}
			return current, nil
		}); err != nil {
			return err
		}
	}
	c.nextPrune = now.Add(time.Minute)
	return nil
}

type DPoPRequest struct {
	Method      string
	URL         string // trusted external URL; never derive from untrusted forwarded headers
	AccessToken string // already authenticated, including expiry/audience/permissions
	JKT         string // issuer-authenticated cnf.jkt, never copied from the proof itself
	Nonce       string // optional server challenge, compared when nonempty
}

type DPoPVerifier struct {
	Replay    DPoPReplayCache
	MaxAge    time.Duration
	ClockSkew time.Duration
	Now       func() time.Time
}

func NewDPoPVerifier(replay DPoPReplayCache) *DPoPVerifier {
	return &DPoPVerifier{Replay: replay, MaxAge: time.Minute, ClockSkew: 5 * time.Second, Now: time.Now}
}

// Verify validates the EdDSA-only RFC 9449 resource-server profile, then consumes
// jti. It authenticates possession, not the access token or application roles.
func (v *DPoPVerifier) Verify(ctx context.Context, proof string, request DPoPRequest) (DPoPClaims, error) {
	fail := func() (DPoPClaims, error) { return DPoPClaims{}, ErrDPoPInvalid }
	if v.Replay == nil || v.MaxAge <= 0 || v.MaxAge > 10*time.Minute || v.ClockSkew < 0 || v.ClockSkew > time.Minute || v.Now == nil || request.AccessToken == "" || request.JKT == "" || !validDPoPMethod(request.Method) || len(proof) > 16384 {
		return fail()
	}
	parts := strings.Split(proof, ".")
	if len(parts) != 3 || strings.ContainsAny(proof, "\r\n\t ") {
		return fail()
	}
	header, e1 := base64.RawURLEncoding.Strict().DecodeString(parts[0])
	payload, e2 := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	signature, e3 := base64.RawURLEncoding.Strict().DecodeString(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || len(signature) != ed25519.SignatureSize {
		return fail()
	}
	var h struct {
		Typ string  `json:"typ"`
		Alg string  `json:"alg"`
		JWK dpopJWK `json:"jwk"`
	}
	if uniqueDPoPJSON(header) != nil || uniqueDPoPJSON(payload) != nil {
		return fail()
	}

	headerMembers, err := exactDPoPMembers(header, []string{"typ", "alg", "jwk"}, nil)
	if err != nil {
		return fail()
	}
	if _, err := exactDPoPMembers(headerMembers["jwk"], []string{"kty", "crv", "x"}, nil); err != nil {
		return fail()
	}
	if _, err := exactDPoPMembers(payload, []string{"jti", "htm", "htu", "iat", "ath"}, []string{"nonce"}); err != nil {
		return fail()
	}
	decoder := json.NewDecoder(strings.NewReader(string(header)))
	decoder.DisallowUnknownFields() // rejects crit, b64, private JWK material, and remote keys
	if decoder.Decode(&h) != nil || h.Typ != "dpop+jwt" || h.Alg != "EdDSA" || h.JWK.Kty != "OKP" || h.JWK.Crv != "Ed25519" {
		return fail()
	}
	public, err := base64.RawURLEncoding.Strict().DecodeString(h.JWK.X)
	if err != nil || len(public) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(public) != h.JWK.X || subtle.ConstantTimeCompare([]byte(jwkThumbprint(h.JWK)), []byte(request.JKT)) != 1 || !ed25519.Verify(public, []byte(parts[0]+"."+parts[1]), signature) {
		return fail()
	}
	var claims DPoPClaims
	if json.Unmarshal(payload, &claims) != nil || claims.JTI == "" || len(claims.JTI) > 256 || claims.IAT <= 0 || claims.HTM != request.Method || subtle.ConstantTimeCompare([]byte(claims.ATH), []byte(dpopHash([]byte(request.AccessToken)))) != 1 {
		return fail()
	}
	expected, err := dpopURI(request.URL)
	actual, err2 := dpopURI(claims.HTU)
	parsed, _ := url.Parse(claims.HTU)
	if err != nil || err2 != nil || parsed == nil || parsed.RawQuery != "" || parsed.ForceQuery || strings.Contains(claims.HTU, "#") || actual != expected || (request.Nonce != "" && subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(request.Nonce)) != 1) {
		return fail()
	}
	now := v.Now()
	if claims.IAT > now.Add(v.ClockSkew).Unix() || claims.IAT <= now.Add(-v.MaxAge-v.ClockSkew).Unix() {
		return fail()
	}
	issued := time.Unix(claims.IAT, 0)
	if err := v.Replay.Consume(ctx, dpopHash([]byte(request.JKT+"\x00"+claims.JTI)), issued.Add(v.MaxAge+v.ClockSkew), now); err != nil {
		return DPoPClaims{}, err
	}
	return claims, nil
}

// VerifyHeader is Verify for an HTTP request: proofs are the values of its DPoP
// header, of which there must be one.
// The caller provides the trusted public URL and issuer-verified confirmation key.
func (v *DPoPVerifier) VerifyHeader(ctx context.Context, method string, proofs []string, externalURL, token, jkt string) (DPoPClaims, error) {
	if len(proofs) != 1 {
		return DPoPClaims{}, ErrDPoPInvalid
	}
	return v.Verify(ctx, proofs[0], DPoPRequest{Method: method, URL: externalURL, AccessToken: token, JKT: jkt})
}

// JSON struct decoding accepts case-insensitive names; JOSE members and claims
// are case-sensitive. Check required names and reject aliases before decoding.
func exactDPoPMembers(data []byte, required, optional []string) (map[string]json.RawMessage, error) {
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil {
		return nil, ErrDPoPInvalid
	}
	canonical := make(map[string]bool)
	for _, name := range required {
		if _, exists := members[name]; !exists {
			return nil, ErrDPoPInvalid
		}
		canonical[name] = true
	}
	for _, name := range optional {
		canonical[name] = true
	}
	for name := range members {
		if canonical[strings.ToLower(name)] && strings.ToLower(name) != name {
			return nil, ErrDPoPInvalid
		}
	}
	return members, nil
}

// Reject duplicate object members (including nested JWKs), ambiguous JSON, and
// excessive nesting before unmarshalling protocol data.
func uniqueDPoPJSON(data []byte) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	var value func(int) error
	value = func(depth int) error {
		if depth > 8 {
			return ErrDPoPInvalid
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if delimiter != '{' && delimiter != '[' {
			return ErrDPoPInvalid
		}
		seen := map[string]bool{}
		for decoder.More() {
			if delimiter == '{' {
				member, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := member.(string)
				if !ok || seen[key] {
					return ErrDPoPInvalid
				}
				seen[key] = true
			}
			if err := value(depth + 1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	}
	if len(data) == 0 || data[0] != '{' {
		return ErrDPoPInvalid
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return ErrDPoPInvalid
	}
	return nil
}

// DeviceBinding is authenticated server-side state. Tokens must carry both JKT
// and Epoch in issuer-signed claims (or an equivalent durable token registry).
type DeviceBinding struct {
	WorkloadID           string `json:"workload_id"`
	BootID               string `json:"boot_id"`
	JKT                  string `json:"jkt"`
	Epoch                uint64 `json:"epoch"`
	Profile              string `json:"profile,omitempty"`
	Incarnation          uint64 `json:"incarnation,omitempty"`
	AuthorityIncarnation uint64 `json:"authority_incarnation,omitempty"`
}

// BindDevice is an enrollment/control-plane operation, NOT a bearer-token route.
// A trusted boot/fork supervisor must supply a fresh BootID and key. expectedEpoch
// provides CAS: competing enrollments from the same epoch detect a fork. Rotation
// invalidates tokens from the old epoch; callers must reissue them explicitly.
func BindDevice(ctx context.Context, backend store.Backend, workload, bootID, jkt string, expectedEpoch uint64) (DeviceBinding, error) {
	key, err := base64.RawURLEncoding.Strict().DecodeString(jkt)
	if backend == nil || workload == "" || bootID == "" || err != nil || len(key) != sha256.Size || expectedEpoch == ^uint64(0) {
		return DeviceBinding{}, ErrDeviceFork
	}
	var result DeviceBinding
	err = backend.UpdateKV(ctx, "mesh_devices", workload, func(current []byte, exists bool) ([]byte, error) {
		var old DeviceBinding
		if exists {
			if json.Unmarshal(current, &old) != nil || old.WorkloadID != workload || old.Epoch == 0 {
				return nil, ErrDeviceFork
			}
		}
		if old.Epoch != expectedEpoch || (exists && (old.BootID == bootID || old.JKT == jkt)) {
			return nil, ErrDeviceFork
		}
		result = DeviceBinding{WorkloadID: workload, BootID: bootID, JKT: jkt, Epoch: old.Epoch + 1}
		return json.Marshal(result)
	})
	if err != nil {
		return DeviceBinding{}, err
	}
	return result, nil
}

// VerifyBoundDPoP validates current boot state before accepting a proof. Issued
// must come from the authenticated token, never from request JSON or headers.
func (v *DPoPVerifier) VerifyBoundDPoP(ctx context.Context, backend store.Backend, issued DeviceBinding, proof string, request DPoPRequest) (DPoPClaims, error) {
	if backend == nil || issued.WorkloadID == "" || issued.BootID == "" || issued.Epoch == 0 || issued.JKT == "" || request.JKT != issued.JKT {
		return DPoPClaims{}, ErrDeviceFork
	}
	raw, exists, err := backend.GetKV(ctx, "mesh_devices", issued.WorkloadID)
	if err != nil {
		return DPoPClaims{}, err
	}
	var current DeviceBinding
	if !exists || json.Unmarshal(raw, &current) != nil || current.WorkloadID != issued.WorkloadID || current.BootID != issued.BootID || current.JKT != issued.JKT || current.Epoch != issued.Epoch {
		return DPoPClaims{}, ErrDeviceFork
	}
	return v.Verify(ctx, proof, request)
}
