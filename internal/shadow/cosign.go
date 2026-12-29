package shadow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
)

// An external verifier is also a witness of the server's own log. After each
// verification the server sends it the signed head of the session's events, and the
// proof that these only add to the head that the verifier saw before. The verifier
// keeps the last head of each session and signs the new one. So a server, or
// whoever has its key and its database, cannot take events of a verified session
// back or replace them, and then promote: the verifier would have to agree to two
// histories. The two heads together prove it, because the server signed both.

const (
	cosignSchema = "seigo.epoch-head-cosignature.v1"
	// CosignPath is where a worker takes the heads of sessions.
	CosignPath    = "/v1/cosign"
	cosignTimeout = 30 * time.Second
	maxCosign     = 64 << 10
	maxHeads      = 10000 // sessions whose head a worker keeps
)

var (
	// ErrHistory says that a session's events are not the ones that its verifier
	// has seen.
	ErrHistory = errors.New("the history of the session is not the one that its verifier has seen")
	errCosign  = errors.New("the verifier did not sign the head of the session's events")
)

// cosignRequest asks for a signature on Head. Proof leads there from the head of
// From entries, which the worker has signed; 0 is for a session that is new to it.
type cosignRequest struct {
	Head  proof.EpochHead `json:"head"`
	From  int             `json:"from"`
	Proof []string        `json:"proof,omitempty"`
}

// cosignRefusal answers it with status 409. Last is the head that the worker has,
// under the server's own signature.
type cosignRefusal struct {
	Error string           `json:"error"`
	Last  *proof.EpochHead `json:"last_head,omitempty"`
}

// Cosignature is a worker's statement that Head extends every head of this
// session that it signed before.
type Cosignature struct {
	Schema      string `json:"schema"`
	HeadDigest  string `json:"head_digest"`
	WorkerID    string `json:"worker_id"`
	Incarnation uint64 `json:"worker_incarnation"`
	PublicKey   string `json:"worker_public_key"` // base64
	IssuedAt    string `json:"issued_at"`
	Signature   string `json:"signature"`
}

func (c Cosignature) digest() (string, error) {
	c.Signature = ""
	return digest(cosignSchema, c)
}

// CosignedHead is the last head of the session's events that its verifier has
// seen. Without a Cosignature the worker is of a version that signs none.
type CosignedHead struct {
	Head        proof.EpochHead `json:"head"`
	Cosignature *Cosignature    `json:"cosignature,omitempty"`
}

func headScope(session string) string { return "shadow-session:" + session }

func headDigest(h proof.EpochHead) (string, error) {
	d, err := h.Digest()
	return hex.EncodeToString(d), err
}

// --- The server's side ---

// eventLeaves are the hashes of the session's events, the leaves of its log.
func eventLeaves(s *Session) ([][]byte, error) {
	leaves := make([][]byte, len(s.Events))
	for i, ev := range s.Events {
		b, err := hex.DecodeString(ev.EventHash)
		if err != nil || len(b) != 32 || ev.Seq != i+1 {
			return nil, fmt.Errorf("%w: its event %d is malformed", ErrHistory, i+1)
		}
		leaves[i] = b
	}
	return leaves, nil
}

// cosign gets the worker's signature on the head of the session's events. s has
// its whole history.
func (m *Manager) cosign(ctx context.Context, app config.ShadowApp, s *Session, worker *WorkerRef) (*CosignedHead, error) {
	ctx, cancel := context.WithTimeout(ctx, cosignTimeout)
	defer cancel()
	leaves, err := eventLeaves(s)
	if err != nil {
		return nil, err
	}
	req := cosignRequest{}
	if req.Head, err = proof.SignEpochHead(m.Identity, headScope(s.ID), leaves); err != nil {
		return nil, err
	}
	var last *proof.EpochHead
	if s.Head != nil && s.Head.Cosignature != nil && s.Head.Cosignature.WorkerID == worker.ID && s.Head.Cosignature.Incarnation == worker.Incarnation {
		last = &s.Head.Head
	}
	for range 2 { // the worker may know another head than this server thinks
		req.From, req.Proof = 0, nil
		if last != nil {
			if err := last.Holds(leaves); err != nil {
				return nil, fmt.Errorf("%w: %w", ErrHistory, err)
			}
			path, err := proof.ConsistencyProof(leaves, last.Size)
			if err != nil {
				return nil, err
			}
			req.From = last.Size
			for _, h := range path {
				req.Proof = append(req.Proof, hex.EncodeToString(h))
			}
		}
		status, body, err := m.askWorker(ctx, app, req)
		if err != nil {
			return nil, err
		}
		switch status {
		case http.StatusOK:
			c := &Cosignature{}
			dec := json.NewDecoder(bytes.NewReader(body))
			dec.DisallowUnknownFields()
			if err := dec.Decode(c); err != nil {
				return nil, fmt.Errorf("%w: its answer is malformed", errCosign)
			}
			out := &CosignedHead{Head: req.Head, Cosignature: c}
			if err := m.checkCosignature(out, worker); err != nil {
				return nil, err
			}
			return out, m.cosigns(ctx, worker)
		case http.StatusNotFound:
			if can, err := m.hasCosigned(ctx, worker); err != nil {
				return nil, err
			} else if can || last != nil {
				return nil, fmt.Errorf("%w: it did before, and now says that it cannot", errCosign)
			}
			return &CosignedHead{Head: req.Head}, nil
		case http.StatusConflict:
			var no cosignRefusal
			if json.Unmarshal(body, &no) == nil && no.Last == nil && last != nil {
				last = nil // it no longer has this session, so it begins again
				continue
			}
			if no.Last == nil || no.Last.Scope != req.Head.Scope || no.Last.Verify(proof.TrustEd25519(m.Identity.PublicKey)) != nil {
				return nil, fmt.Errorf("%w: it refused: %.300s", errCosign, body)
			}
			last = no.Last // its next turn finds out whether that head was honest
		default:
			return nil, fmt.Errorf("%w: it answered with status %d: %.300s", errCosign, status, body)
		}
	}
	return nil, fmt.Errorf("%w: it refused twice", errCosign)
}

// askWorker sends v to the worker's CosignPath.
func (m *Manager) askWorker(ctx context.Context, app config.ShadowApp, v cosignRequest) (int, []byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return 0, nil, err
	}
	client, err := verifierClient(app)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(app.VerifierURL, "/")+CosignPath, bytes.NewReader(raw))
	if err != nil {
		return 0, nil, errors.New("verifier_url is invalid")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: it cannot be reached, or it broke off", errCosign)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCosign+1))
	if err != nil || len(body) > maxCosign {
		return 0, nil, fmt.Errorf("%w: its answer is incomplete or too large", errCosign)
	}
	return resp.StatusCode, body, nil
}

// checkCosignature checks that the enrolled worker signed exactly this head.
func (m *Manager) checkCosignature(h *CosignedHead, worker *WorkerRef) error {
	c := h.Cosignature
	pub, err := base64.StdEncoding.Strict().DecodeString(c.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || c.Schema != cosignSchema {
		return fmt.Errorf("%w: its answer is malformed", errCosign)
	}
	want, err := headDigest(h.Head)
	if err != nil {
		return err
	}
	d, err := c.digest()
	if err != nil || c.HeadDigest != want || c.WorkerID != worker.ID || c.Incarnation != worker.Incarnation ||
		lease.KeyThumbprint(pub) != worker.Thumbprint || !checkSignature(pub, d, c.Signature) {
		return fmt.Errorf("%w: the signature is not that of worker %s on this head", errCosign, worker.ID)
	}
	return h.Head.Verify(proof.TrustEd25519(m.Identity.PublicKey))
}

// checkHistory requires that the session's events are the ones that its verifier
// has seen, up to the verification that produced the witness.
func (m *Manager) checkHistory(ctx context.Context, s *Session, witness string) error {
	w := s.Witness
	if w.Worker == nil {
		return nil
	}
	again := func(why string) error {
		return fmt.Errorf("%w: %s; verify again", ErrWitness, why)
	}
	if s.Head == nil {
		return again("its verifier has not signed the head of the session's events")
	}
	if s.Head.Cosignature == nil {
		can, err := m.hasCosigned(ctx, w.Worker)
		if err != nil {
			return err
		}
		if can {
			return again("its verifier signs the heads of sessions, but not this one")
		}
	} else if err := m.checkCosignature(s.Head, w.Worker); err != nil {
		return again(err.Error())
	}
	leaves, err := eventLeaves(s)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrWitness, err)
	}
	if err := s.Head.Head.Holds(leaves); err != nil || s.Head.Head.Scope != headScope(s.ID) {
		return fmt.Errorf("%w: %w", ErrWitness, ErrHistory)
	}
	for _, ev := range s.Events[:s.Head.Head.Size] {
		if ev.EventType == "shadow.verified" && ev.Details["witness_digest"] == witness {
			return nil
		}
	}
	return again("its verifier has not seen this verification")
}

// cosigns records that this worker signs heads. From then on it has to.
func (m *Manager) cosigns(ctx context.Context, worker *WorkerRef) error {
	if can, err := m.hasCosigned(ctx, worker); err != nil || can {
		return err
	}
	return m.Store.UpdateKV(ctx, chainNamespace, worker.ID, func(cur []byte, exists bool) ([]byte, error) {
		c := &workerChain{}
		if !exists || json.Unmarshal(cur, c) != nil {
			return nil, errors.New("the record of its chain is unreadable")
		}
		if c.Incarnation == worker.Incarnation {
			c.Cosigns = true
		}
		return json.Marshal(c)
	})
}

func (m *Manager) hasCosigned(ctx context.Context, worker *WorkerRef) (bool, error) {
	cur, exists, err := m.Store.GetKV(ctx, chainNamespace, worker.ID)
	if err != nil || !exists {
		return false, err
	}
	c := workerChain{}
	if json.Unmarshal(cur, &c) != nil {
		return false, errors.New("the record of its chain is unreadable")
	}
	return c.Cosigns && c.Incarnation == worker.Incarnation, nil
}

// --- The worker's side ---

// knownHead is the last head of a session that a worker signed.
type knownHead struct {
	Head proof.EpochHead `json:"head"`
	// Turn orders the heads by when they were signed.
	Turn uint64 `json:"turn"`
}

// headState is all that a worker remembers of the server's logs. It has to survive
// a restart, or the server could begin again.
type headState struct {
	KeyID string               `json:"authority_key_id"`
	Turn  uint64               `json:"turn"`
	Heads map[string]knownHead `json:"heads"`
}

// openHeads reads the heads that the worker has signed. Those of another server
// key are of no use.
func (k *Worker) openHeads(file string) error {
	k.headFile, k.heads = file, headState{KeyID: proof.KeyIDFor(k.Authority), Heads: map[string]knownHead{}}
	raw, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var old headState
	if err := json.Unmarshal(raw, &old); err != nil {
		return fmt.Errorf("%s has not the heads of sessions: %w", file, err)
	}
	if old.KeyID == k.heads.KeyID && old.Heads != nil {
		k.heads = old
	}
	return nil
}

// cosign signs a head of the server's log if it extends the last one. The new head
// is stored before the signature leaves the worker.
func (k *Worker) cosign(r io.Reader) (*Cosignature, int, *cosignRefusal) {
	refuse := func(status int, why string, last *proof.EpochHead) (*Cosignature, int, *cosignRefusal) {
		return nil, status, &cosignRefusal{Error: why, Last: last}
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxCosign+1))
	if err != nil || len(raw) > maxCosign {
		return refuse(400, "the request is incomplete or too large", nil)
	}
	var req cosignRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return refuse(400, "the request is malformed", nil)
	}
	if err := req.Head.Verify(proof.TrustEd25519(k.Authority)); err != nil {
		return refuse(403, "the head is not signed by the server this worker serves", nil)
	}
	path := make([][]byte, len(req.Proof))
	for i, h := range req.Proof {
		if path[i], err = hex.DecodeString(h); err != nil || len(path[i]) != 32 {
			return refuse(400, "the proof is malformed", nil)
		}
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	if known, ok := k.heads.Heads[req.Head.Scope]; ok {
		if req.From != known.Head.Size {
			return refuse(409, "this worker has seen another head of this session", &known.Head)
		}
		if err := req.Head.Extends(known.Head, path); err != nil {
			evidence, _ := json.Marshal([]proof.EpochHead{known.Head, req.Head}) // both have the server's signature
			fmt.Fprintf(k.Log, "seigo verifier: the server showed another history of %s than before: %v: %s\n", req.Head.Scope, err, evidence)
			return refuse(409, "the head does not extend the one that this worker has seen", &known.Head)
		}
	} else if req.From != 0 {
		return refuse(409, "this worker has seen no head of this session", nil)
	}
	d, err := headDigest(req.Head)
	if err != nil {
		return refuse(400, "the head is malformed", nil)
	}
	c := &Cosignature{Schema: cosignSchema, HeadDigest: d, WorkerID: k.ID, Incarnation: k.Incarnation,
		PublicKey: base64.StdEncoding.EncodeToString(k.Key.Public().(ed25519.PublicKey)), IssuedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	if d, err = c.digest(); err != nil {
		return refuse(500, "the head cannot be signed", nil)
	}
	if err := k.rememberHead(req.Head); err != nil {
		fmt.Fprintf(k.Log, "seigo verifier: the heads of sessions cannot be stored: %v\n", err)
		return refuse(500, "the worker cannot store the head", nil)
	}
	if c.Signature, err = signWith(k.Key, d, nil); err != nil {
		return refuse(500, "the head cannot be signed", nil)
	}
	return c, 200, nil
}

// rememberHead stores h. Once there are too many, the one that was signed longest
// ago makes room.
func (k *Worker) rememberHead(h proof.EpochHead) error {
	old, had := k.heads.Heads[h.Scope]
	oldest := ""
	if !had && len(k.heads.Heads) >= maxHeads {
		for scope, known := range k.heads.Heads {
			if oldest == "" || known.Turn < k.heads.Heads[oldest].Turn {
				oldest = scope
			}
		}
	}
	dropped := k.heads.Heads[oldest]
	delete(k.heads.Heads, oldest)
	k.heads.Turn++
	k.heads.Heads[h.Scope] = knownHead{Head: h, Turn: k.heads.Turn}
	err := k.saveHeads()
	if err != nil { // as before, or the server could never show this head again
		delete(k.heads.Heads, h.Scope)
		if had {
			k.heads.Heads[h.Scope] = old
		}
		if oldest != "" {
			k.heads.Heads[oldest] = dropped
		}
	}
	return err
}

func (k *Worker) saveHeads() error {
	if k.headFile == "" {
		return nil
	}
	raw, err := json.Marshal(k.heads)
	if err != nil {
		return err
	}
	return atomicfile.Write(k.headFile, raw, 0o600)
}
