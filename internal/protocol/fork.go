package protocol

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ErrInvalidForkToken is returned for fork tokens that are malformed or whose
// MAC does not verify.
var ErrInvalidForkToken = errors.New("protocol: invalid fork token")

// MinForkKeyLen is the minimum server MAC key length.
const MinForkKeyLen = 32

const forkV1Prefix = "fk1."

// ForkToken authorizes a speculative branch of a parent run. Fork tokens are
// issued and verified only by the server (IssueForkToken / VerifyForkToken
// with a server-held key); harness shims and clients pass them through
// opaquely and never mint them.
type ForkToken struct {
	ParentRunID string
	BranchID    string
	Epoch       uint64
	Nonce       string
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func unb64(s string) (string, error) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil || !utf8.Valid(b) {
		return "", errors.New("field is not canonical base64url UTF-8")
	}
	return string(b), nil
}

func forkBody(ft ForkToken) string {
	// Every variable-length field is base64url (no '.'), so the encoding is
	// injective: no choice of strings can produce another token's body.
	return forkV1Prefix + b64(ft.ParentRunID) + "." + b64(ft.BranchID) + "." + strconv.FormatUint(ft.Epoch, 10) + "." + b64(ft.Nonce)
}

func forkMAC(key []byte, body string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte("seigo.fork.v1\x00"))
	m.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// IssueForkToken mints a server-side fork token.
func IssueForkToken(key []byte, ft ForkToken) (string, error) {
	if len(key) < MinForkKeyLen {
		return "", fmt.Errorf("%w: MAC key must be at least %d bytes", ErrInvalidForkToken, MinForkKeyLen)
	}
	if strings.TrimSpace(ft.ParentRunID) == "" || strings.TrimSpace(ft.BranchID) == "" || len(ft.Nonce) < 8 || ft.Epoch == 0 {
		return "", fmt.Errorf("%w: parent run, branch, positive epoch and a nonce of >= 8 bytes are required", ErrInvalidForkToken)
	}
	body := forkBody(ft)
	return body + "." + forkMAC(key, body), nil
}

// VerifyForkToken checks the MAC (constant time) and decodes the token.
func VerifyForkToken(key []byte, token string) (ForkToken, error) {
	if len(key) < MinForkKeyLen {
		return ForkToken{}, fmt.Errorf("%w: MAC key must be at least %d bytes", ErrInvalidForkToken, MinForkKeyLen)
	}
	rest, ok := strings.CutPrefix(token, forkV1Prefix)
	if !ok {
		return ForkToken{}, fmt.Errorf("%w: unknown format", ErrInvalidForkToken)
	}
	parts := strings.Split(rest, ".")
	if len(parts) != 5 {
		return ForkToken{}, fmt.Errorf("%w: expected 5 fields", ErrInvalidForkToken)
	}
	body := forkV1Prefix + strings.Join(parts[:4], ".")
	if !hmac.Equal([]byte(forkMAC(key, body)), []byte(parts[4])) {
		return ForkToken{}, fmt.Errorf("%w: MAC mismatch", ErrInvalidForkToken)
	}
	parent, err1 := unb64(parts[0])
	branch, err2 := unb64(parts[1])
	epoch, err3 := parseCanonicalUint(parts[2])
	nonce, err4 := unb64(parts[3])
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return ForkToken{}, fmt.Errorf("%w: %v", ErrInvalidForkToken, err)
	}
	ft := ForkToken{ParentRunID: parent, BranchID: branch, Epoch: epoch, Nonce: nonce}
	if forkBody(ft) != body {
		return ForkToken{}, fmt.Errorf("%w: non-canonical encoding", ErrInvalidForkToken)
	}
	return ft, nil
}
