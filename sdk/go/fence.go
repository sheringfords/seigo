package seigo

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// This file is for a target: a service that `seigo serve` sends writes to, with
// fence_token_header: true. A lock of Seigo's ends after a time, also when the write
// that holds it is still on its way. The token of the next write has a higher epoch, so
// a target that remembers the highest one can refuse the late write.
//
// The comparison is worth nothing if it is made before the write: another write can
// come in between. Both have to be one transaction, so the store is a function that
// opens it.
//
// The token is not signed. A target has to know in another way that a request is from
// Seigo, for example by a credential that only Seigo has.

// HeaderFenceToken is the header with the token.
const HeaderFenceToken = "X-Seigo-Fence-Token"

var (
	// ErrStaleFence means that a write with a higher epoch was here already.
	ErrStaleFence = errors.New("seigo: a write with a newer fence token was applied already")
	// ErrFenceMissing means that a request has no fence token.
	ErrFenceMissing = errors.New("seigo: the request has no " + HeaderFenceToken)
	// ErrFenceInvalid means that a token cannot be read, or is for another resource.
	ErrFenceInvalid = errors.New("seigo: the fence token is not valid")
	// ErrFenceSignature means that a signed fence token is missing or fails signature verification.
	ErrFenceSignature = errors.New("seigo: the fence token signature is missing or invalid")
)

const fenceV2Domain = "seigo.fence.v2\x00"

// Fence is the right to write to a resource, as long as no newer one was used.
type Fence struct {
	Resource string
	// Epoch grows each time that the lock of Resource is taken.
	Epoch uint64
	// Version is the version of the resource that the holder saw.
	Version uint64
	// Holder is the Idempotency-Key of the request.
	Holder string
	// Signature is the canonical base64url Ed25519 signature for ft2 tokens, or empty.
	Signature string
}

// Admits reports whether a write with f may be applied after the one with the epoch
// last and the key holder. Every new generation has a higher epoch. The same epoch is
// good only for the same holder: that is one request which arrived twice.
func (f Fence) Admits(last uint64, holder string) bool {
	return f.Epoch > last || f.Repeats(last, holder)
}

// Repeats reports whether f is the write that was applied last. It must not be applied
// again.
func (f Fence) Repeats(last uint64, holder string) bool {
	return f.Epoch == last && f.Holder != "" && f.Holder == holder
}

// ParseFenceToken reads a token (ft2 signed, ft1 structured, or legacy colon form). It has no Holder.
func ParseFenceToken(raw string) (Fence, error) {
	bad := func(why string) (Fence, error) { return Fence{}, fmt.Errorf("%w: %s", ErrFenceInvalid, why) }
	raw = strings.TrimSpace(raw)
	var resource, epoch, version, sig string
	if rest, ok := strings.CutPrefix(raw, "ft2."); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 4 {
			return bad("signed token needs four fields")
		}
		name, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
		if err != nil || base64.RawURLEncoding.EncodeToString(name) != parts[0] {
			return bad("the resource is no base64url")
		}
		sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(parts[3])
		if err != nil || len(sigBytes) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sigBytes) != parts[3] {
			return bad("the signature is no canonical base64url")
		}
		resource, epoch, version, sig = string(name), parts[1], parts[2], parts[3]
	} else if rest, ok := strings.CutPrefix(raw, "ft1."); ok {
		parts := strings.Split(rest, ".")
		if len(parts) != 3 {
			return bad("it needs three fields")
		}
		name, err := base64.RawURLEncoding.Strict().DecodeString(parts[0])
		if err != nil || base64.RawURLEncoding.EncodeToString(name) != parts[0] {
			return bad("the resource is no base64url")
		}
		resource, epoch, version = string(name), parts[1], parts[2]
	} else { // the form of servers before version 1
		j := strings.LastIndex(raw, ":")
		i := strings.LastIndex(raw[:max(j, 0)], ":")
		if i <= 0 {
			return bad("it needs three fields")
		}
		resource, epoch, version = raw[:i], raw[i+1:j], raw[j+1:]
	}
	f := Fence{Resource: resource, Signature: sig}
	var err error
	if f.Epoch, err = fenceNumber(epoch); err == nil {
		f.Version, err = fenceNumber(version)
	}
	if err != nil || resource == "" {
		return bad("the resource, the epoch or the version is missing")
	}
	return f, nil
}

// VerifySignature checks that f carries a valid Ed25519 signature created by pub.
func (f Fence) VerifySignature(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid verification key", ErrFenceSignature)
	}
	if f.Signature == "" {
		return fmt.Errorf("%w: token is unsigned", ErrFenceSignature)
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(f.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != f.Signature {
		return fmt.Errorf("%w: malformed signature", ErrFenceSignature)
	}
	payload := fmt.Sprintf("ft2.%s.%d.%d", base64.RawURLEncoding.EncodeToString([]byte(f.Resource)), f.Epoch, f.Version)
	if !ed25519.Verify(pub, []byte(fenceV2Domain+payload), sig) {
		return fmt.Errorf("%w: signature mismatch", ErrFenceSignature)
	}
	return nil
}

// ReadSignedFence reads the fence of a request and verifies its Ed25519 signature against pub.
func ReadSignedFence(r *http.Request, resource string, pub ed25519.PublicKey) (Fence, error) {
	f, err := ReadFence(r, resource)
	if err != nil {
		return Fence{}, err
	}
	if err := f.VerifySignature(pub); err != nil {
		return Fence{}, err
	}
	return f, nil
}

func fenceNumber(s string) (uint64, error) {
	n, err := strconv.ParseUint(s, 10, 64)
	if err == nil && strconv.FormatUint(n, 10) != s {
		err = strconv.ErrSyntax
	}
	return n, err
}

// ReadFence returns the fence of a request. resource is what the request writes to, by
// the target's own account. Seigo knows the resource only from the caller, so a token
// for another one proves nothing. For a caller in a tenant other than the default one,
// Seigo puts "tenant/<tenant>/" in front of the resource.
func ReadFence(r *http.Request, resource string) (Fence, error) {
	tokens, keys := r.Header.Values(HeaderFenceToken), r.Header.Values("Idempotency-Key")
	if len(tokens) == 0 {
		return Fence{}, ErrFenceMissing
	}
	if len(tokens) > 1 || len(keys) > 1 {
		return Fence{}, fmt.Errorf("%w: the token or the Idempotency-Key is there twice", ErrFenceInvalid)
	}
	f, err := ParseFenceToken(tokens[0])
	if err != nil {
		return Fence{}, err
	}
	if resource == "" || f.Resource != resource {
		return Fence{}, fmt.Errorf("%w: it is for another resource", ErrFenceInvalid)
	}
	if f.Epoch == 0 { // the first lock has the epoch 1
		return Fence{}, fmt.Errorf("%w: it has no epoch", ErrFenceInvalid)
	}
	if len(keys) == 1 {
		f.Holder = keys[0]
	}
	return f, nil
}

// FenceStore applies a write if f is not stale. In one transaction it compares f with
// what is stored for f.Resource, stores f, and calls write. It returns ErrStaleFence,
// and does not call write, unless f.Admits. repeated says that f.Repeats: the write was
// committed before. If write returns an error, nothing may be left of the transaction,
// and FenceStore returns that error.
type FenceStore[Tx any] func(ctx context.Context, f Fence, write func(tx Tx, repeated bool) error) error

// FencedWrite answers a request inside the transaction of a FenceStore. It changes
// nothing if repeated is true, and answers as it did the first time. With a status of
// 400 or more the transaction is rolled back.
//
// A fence does not replace the Idempotency-Key: a retry of the same call after a crash
// comes with the same key and a higher epoch, and the target has to know it by the key.
type FencedWrite[Tx any] func(w http.ResponseWriter, r *http.Request, tx Tx, f Fence, repeated bool)

// RequireFence returns a handler that lets through only writes with a fence token that
// is not stale. resource says what a request writes to. The answer leaves only after
// the transaction was committed.
//
// It answers 428 without a token, 400 for one that is not valid, 409 for a stale one,
// and 500 if the store fails. Seigo takes 409 and 500 for an unknown outcome and asks
// its probe: an earlier attempt with the same key may have been applied.
// RequireSignedFence is like RequireFence, and also verifies the token's Ed25519
// signature against pub before touching the store. Unsigned or forged tokens are
// rejected with 401 fence_signature_invalid so a spoofed epoch cannot lock out a
// resource.
func RequireSignedFence[Tx any](pub ed25519.PublicKey, store FenceStore[Tx], resource func(*http.Request) string, write FencedWrite[Tx]) http.Handler {
	return requireFence(pub, store, resource, write)
}

func RequireFence[Tx any](store FenceStore[Tx], resource func(*http.Request) string, write FencedWrite[Tx]) http.Handler {
	return requireFence(nil, store, resource, write)
}

func requireFence[Tx any](pub ed25519.PublicKey, store FenceStore[Tx], resource func(*http.Request) string, write FencedWrite[Tx]) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var f Fence
		var err error
		if pub != nil {
			f, err = ReadSignedFence(r, resource(r), pub)
		} else {
			f, err = ReadFence(r, resource(r))
		}
		switch {
		case errors.Is(err, ErrFenceMissing):
			fenceError(w, http.StatusPreconditionRequired, "fence_token_required")
			return
		case errors.Is(err, ErrFenceSignature):
			fenceError(w, http.StatusUnauthorized, "fence_signature_invalid")
			return
		case err != nil:
			fenceError(w, http.StatusBadRequest, "fence_token_invalid")
			return
		}
		var answer bufferedAnswer
		err = store(r.Context(), f, func(tx Tx, repeated bool) error {
			answer = bufferedAnswer{header: http.Header{}}
			write(&answer, r, tx, f, repeated)
			if answer.status >= http.StatusBadRequest {
				return errFenceRollback
			}
			return nil
		})
		switch {
		case err == nil && answer.header != nil, errors.Is(err, errFenceRollback):
			answer.send(w)
		case errors.Is(err, ErrStaleFence):
			fenceError(w, http.StatusConflict, "stale_fence_token")
		default: // also a store that did not call write
			fenceError(w, http.StatusInternalServerError, "fence_store_failed")
		}
	})
}

var errFenceRollback = errors.New("seigo: the write was refused")

func fenceError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

type bufferedAnswer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedAnswer) Header() http.Header { return b.header }

func (b *bufferedAnswer) WriteHeader(status int) {
	if b.status == 0 && status >= 200 {
		b.status = status
	}
}

func (b *bufferedAnswer) Write(p []byte) (int, error) {
	b.WriteHeader(http.StatusOK)
	return b.body.Write(p)
}

func (b *bufferedAnswer) send(w http.ResponseWriter) {
	b.WriteHeader(http.StatusOK)
	maps.Copy(w.Header(), b.header)
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body.Bytes())
}

var fenceTable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// FenceSchema is the table that SQLFences needs, for SQLite and PostgreSQL.
func FenceSchema(table string) string {
	return `CREATE TABLE IF NOT EXISTS ` + table + ` (resource TEXT PRIMARY KEY, last_fence_epoch BIGINT NOT NULL, holder TEXT NOT NULL)`
}

// SQLFences is a FenceStore in a table of the target's own database, made with
// FenceSchema. It works with SQLite and PostgreSQL. table must be a constant.
func SQLFences(db *sql.DB, table string) FenceStore[*sql.Tx] {
	return func(ctx context.Context, f Fence, write func(*sql.Tx, bool) error) error {
		if !fenceTable.MatchString(table) {
			return fmt.Errorf("seigo: %q is no name of a table", table)
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		repeated, err := AdvanceFence(ctx, tx, table, f)
		if err != nil {
			return err
		}
		if err := write(tx, repeated); err != nil {
			return err
		}
		return tx.Commit()
	}
}

// AdvanceFence is the comparison of SQLFences, for a target that opens the transaction
// itself. The row stays locked until tx ends.
func AdvanceFence(ctx context.Context, tx *sql.Tx, table string, f Fence) (repeated bool, err error) {
	changed := func(query string) (bool, error) {
		res, err := tx.ExecContext(ctx, query, f.Resource, f.Epoch, f.Holder)
		if err != nil {
			return false, err
		}
		n, err := res.RowsAffected()
		return n > 0, err
	}
	// The comparison is part of the statement that stores the epoch.
	if newer, err := changed(`INSERT INTO ` + table + ` AS t (resource, last_fence_epoch, holder) VALUES ($1, $2, $3)
		ON CONFLICT (resource) DO UPDATE SET last_fence_epoch = excluded.last_fence_epoch, holder = excluded.holder
		WHERE t.last_fence_epoch < excluded.last_fence_epoch`); newer || err != nil {
		return false, err
	}
	if same, err := changed(`UPDATE ` + table + ` SET holder = $3 WHERE resource = $1 AND last_fence_epoch = $2 AND holder = $3 AND holder <> ''`); same || err != nil {
		return same, err
	}
	return false, ErrStaleFence
}
