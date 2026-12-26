package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// Signed one-shot approval tokens (Phase A item 4).
//
// A token is base64url(JCS(payload)) + "." + base64url(Ed25519 signature
// over "seigo.approval.v1\x00" + JCS(payload)), signed by the server's
// identity. It binds one approver to one run's admitted descriptor
// (run_id, input_hash) under the server's current key, and its jti
// can be consumed once: the consumption is a transactional KV insert.
// Every approval goes through a token; an approval without one mints and
// consumes a token internally, so the same checks and the same signed
// record apply to every path (REST approve, webhook callback).

const (
	approvalTokenType       = "seigo.approval.v1"
	approvalTokenNamespace  = "approval_tokens"
	approvalTokenDefaultTTL = 15 * time.Minute
	approvalTokenMaxTTL     = 24 * time.Hour
	approvalTokenClockSkew  = 2 * time.Minute

	problemTypeApprovalTokenInvalid = "https://seigo.dev/problems/approval-token-invalid"
	problemTypeApprovalTokenReused  = "https://seigo.dev/problems/approval-token-reused"
)

// EventApprovalTokenConsumed records which token authorized an approval.
const EventApprovalTokenConsumed = "approval_token_consumed"

type approvalTokenPayload struct {
	V                    int    `json:"v"`
	Typ                  string `json:"typ"`
	RunID                string `json:"run_id"`
	InputHash            string `json:"input_hash"`
	AuthorityIncarnation string `json:"authority_incarnation"` // decimal uint64
	Approver             string `json:"approver"`
	JTI                  string `json:"jti"`
	IssuedAt             string `json:"iat"`
	ExpiresAt            string `json:"exp"`
	KeyID                string `json:"key_id"`
}

var errApprovalToken = errors.New("approval token rejected")

// newApprovalJTI returns a unique token ID: random, or drawn from the
// injected ID source when one is set (deterministic simulation), so a
// replayed schedule signs the same events.
func (s *Server) newApprovalJTI() (string, error) {
	if s.newRunIDFn != nil {
		return "jti-" + s.newRunIDFn(), nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func approvalSigningInput(canon []byte) []byte {
	return append([]byte(approvalTokenType+"\x00"), canon...)
}

func (s *Server) mintApprovalToken(ctx context.Context, run store.RunRecord, approver string, ttl time.Duration) (string, approvalTokenPayload, error) {
	if s.identity == nil {
		return "", approvalTokenPayload{}, errors.New("no signing identity")
	}
	if ttl <= 0 {
		ttl = approvalTokenDefaultTTL
	}
	if ttl > approvalTokenMaxTTL {
		ttl = approvalTokenMaxTTL
	}
	incarnation, err := s.authority.Current(ctx)
	if err != nil {
		return "", approvalTokenPayload{}, err
	}
	jti, err := s.newApprovalJTI()
	if err != nil {
		return "", approvalTokenPayload{}, err
	}
	now := s.now().UTC()
	p := approvalTokenPayload{
		V: 1, Typ: approvalTokenType, RunID: run.ID, InputHash: run.InputHash,
		AuthorityIncarnation: strconv.FormatUint(incarnation, 10),
		Approver:             approver, JTI: jti,
		IssuedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(ttl).Format(time.RFC3339Nano),
		KeyID: s.identity.KeyID,
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", p, err
	}
	canon, err := protocol.JCS(raw)
	if err != nil {
		return "", p, err
	}
	sig := ed25519.Sign(s.identity.PrivateKey, approvalSigningInput(canon))
	enc := base64.RawURLEncoding
	return enc.EncodeToString(canon) + "." + enc.EncodeToString(sig), p, nil
}

// verifyApprovalToken checks a presented token against the run being
// approved and the approving actor. It does not consume it.
func (s *Server) verifyApprovalToken(ctx context.Context, token string, run store.RunRecord, actor string) (approvalTokenPayload, error) {
	var p approvalTokenPayload
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return p, fmt.Errorf("%w: malformed", errApprovalToken)
	}
	enc := base64.RawURLEncoding
	canon, err1 := enc.DecodeString(parts[0])
	sig, err2 := enc.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return p, fmt.Errorf("%w: malformed encoding", errApprovalToken)
	}
	if !ed25519.Verify(s.identity.PublicKey, approvalSigningInput(canon), sig) {
		return p, fmt.Errorf("%w: bad signature", errApprovalToken)
	}
	// The signed bytes must already be canonical, so the payload Seigo
	// checks is exactly the payload that was signed.
	if again, err := protocol.JCS(canon); err != nil || string(again) != string(canon) {
		return p, fmt.Errorf("%w: payload is not canonical", errApprovalToken)
	}
	dec := json.NewDecoder(strings.NewReader(string(canon)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return p, fmt.Errorf("%w: payload: %v", errApprovalToken, err)
	}
	// Whether a token was spent is known only to the incarnation that issued it.
	incarnation, err := s.authority.Current(ctx)
	if err != nil {
		return p, err
	}
	switch {
	case p.V != 1 || p.Typ != approvalTokenType:
		return p, fmt.Errorf("%w: unsupported token type", errApprovalToken)
	case p.KeyID != s.identity.KeyID:
		return p, fmt.Errorf("%w: signed by another key", errApprovalToken)
	case p.RunID != run.ID:
		return p, fmt.Errorf("%w: token was issued for another run", errApprovalToken)
	case p.InputHash != run.InputHash:
		return p, fmt.Errorf("%w: run inputs changed since the token was issued", errApprovalToken)
	case p.AuthorityIncarnation != strconv.FormatUint(incarnation, 10):
		return p, fmt.Errorf("%w: issued under another authority incarnation", errApprovalToken)
	case p.Approver != actor:
		return p, fmt.Errorf("%w: token was issued to another approver", errApprovalToken)
	case p.JTI == "":
		return p, fmt.Errorf("%w: missing jti", errApprovalToken)
	}
	iat, err1 := time.Parse(time.RFC3339Nano, p.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339Nano, p.ExpiresAt)
	now := s.now()
	if err1 != nil || err2 != nil || !exp.After(iat) || exp.Sub(iat) > approvalTokenMaxTTL {
		return p, fmt.Errorf("%w: invalid validity window", errApprovalToken)
	}
	if now.After(exp) {
		return p, fmt.Errorf("%w: expired", errApprovalToken)
	}
	if iat.After(now.Add(approvalTokenClockSkew)) {
		return p, fmt.Errorf("%w: issued in the future", errApprovalToken)
	}
	return p, nil
}

var errApprovalTokenReused = errors.New("approval token already used")

// consumeApprovalToken marks the jti used, atomically: a second consume of
// the same jti fails, whichever process or replica attempts it.
func (s *Server) consumeApprovalToken(ctx context.Context, p approvalTokenPayload) error {
	return s.store.UpdateKV(ctx, approvalTokenNamespace, p.JTI, func(_ []byte, exists bool) ([]byte, error) {
		if exists {
			return nil, errApprovalTokenReused
		}
		return json.Marshal(map[string]string{"run_id": p.RunID, "approver": p.Approver, "consumed_at": s.nowUTC()})
	})
}

func writeApprovalTokenError(w http.ResponseWriter, err error) {
	if errors.Is(err, errApprovalTokenReused) {
		writeProblem(w, http.StatusConflict, problemTypeApprovalTokenReused, "Approval Token Already Used",
			"this approval token was already consumed; mint a new one", map[string]any{"error": "approval_token_reused"})
		return
	}
	if errors.Is(err, errApprovalToken) {
		writeProblem(w, http.StatusForbidden, problemTypeApprovalTokenInvalid, "Approval Token Rejected", err.Error(),
			map[string]any{"error": "approval_token_invalid"})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "approval token: " + err.Error()})
}

// handleApprovalToken mints a token for the authenticated operator to
// approve one run. The same visibility, state and self-approval checks as
// approval apply.
func (s *Server) handleApprovalToken(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	var req struct {
		Actor      string `json:"actor"`
		TTLSeconds int    `json:"ttl_seconds"`
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
			return
		}
	}
	actor := principal.Principal
	if !principal.Enforced {
		actor = strings.TrimSpace(req.Actor)
		if actor == "" {
			actor = "api-operator"
		}
	}
	run, ok := s.loadVisibleRun(w, r, principal, r.PathValue("id"))
	if !ok {
		return
	}
	if run.State != store.StateAwaitingApproval {
		writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("run %s is in state %s (not AWAITING_APPROVAL)", run.ID, run.State)})
		return
	}
	if submitter := run.Inputs["_seigo_submitter"]; principal.Enforced && submitter != "" && submitter == actor {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "self_approval_forbidden: submitter cannot approve own run"})
		return
	}
	tok, p, err := s.mintApprovalToken(r.Context(), *run, actor, time.Duration(req.TTLSeconds)*time.Second)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval_token": tok, "run_id": run.ID, "approver": actor, "jti": p.JTI, "expires_at": p.ExpiresAt})
}

// redeemApprovalToken verifies (or, when token is empty, mints) the token
// for this approval, consumes its jti once, and appends a signed event
// naming the token. It writes the error response and returns false when
// the approval must not proceed.
func (s *Server) redeemApprovalToken(w http.ResponseWriter, r *http.Request, run store.RunRecord, actor, token string) bool {
	minted := false
	if strings.TrimSpace(token) == "" {
		t, _, err := s.mintApprovalToken(r.Context(), run, actor, 0)
		if err != nil {
			writeApprovalTokenError(w, err)
			return false
		}
		token, minted = t, true
	}
	p, err := s.verifyApprovalToken(r.Context(), token, run, actor)
	if err == nil {
		err = s.consumeApprovalToken(r.Context(), p)
	}
	if err != nil {
		writeApprovalTokenError(w, err)
		return false
	}
	if _, err := s.store.AppendEvent(r.Context(), s.identity, proofEventApprovalToken(run, actor, p, minted, s.nowUTC())); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "persist approval token event: " + err.Error()})
		return false
	}
	return true
}

func proofEventApprovalToken(run store.RunRecord, actor string, p approvalTokenPayload, minted bool, now string) proof.Event {
	return proof.Event{
		RunID: run.ID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
		EventType: EventApprovalTokenConsumed, TimestampUTC: now, Actor: actor,
		Summary: "Approval token consumed by " + actor,
		Details: map[string]any{"jti": p.JTI, "input_hash": p.InputHash, "authority_incarnation": p.AuthorityIncarnation,
			"expires_at": p.ExpiresAt, "presented": !minted},
	}
}
