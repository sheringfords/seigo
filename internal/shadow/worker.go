package shadow

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/testpaths"
)

// An external verifier (seigo verifier serve) runs a candidate's code away from
// the server that holds the signing key and production's credentials.
//
// The server sends a signed work order, the files, the changed database copy
// and the recorded traffic. The worker runs what the order says and answers
// with a signed attestation. The server believes it only if the worker's
// current enrollment signed it, for this very order. The worker decides
// nothing else: the rules, the invariants, the policy and the witness stay
// with the server.

const (
	orderSchema       = "seigo.shadow-work-order.v1"
	attestationSchema = "seigo.shadow-worker-attestation.v2"
	maxOrder          = 64 << 20
	maxAttestation    = 2 << 20
	orderValidity     = 5 * time.Minute // to arrive, not to run
	// VerifierPath is where a worker takes orders.
	VerifierPath = "/v1/verify"
)

// VerifierPrefix keeps the enrollments of verifiers apart from those of
// workloads, which share a table. No workload may have an ID that begins so.
const VerifierPrefix = "verifier:"

// blob is one file that follows the order.
type blob struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// workOrder is all that a worker needs to know. It names no production system.
type workOrder struct {
	Schema        string `json:"schema"`
	WorkerID      string `json:"worker_id"`
	SessionID     string `json:"session_id"`
	Candidate     string `json:"candidate_digest"`
	CommandDigest string `json:"command_digest"`
	// Command is the verification command, empty when it is not to run.
	Command   []string `json:"command,omitempty"`
	TimeoutMS int64    `json:"command_timeout_ms,omitempty"`
	// InTree runs Command in the files rather than in an empty directory.
	InTree bool `json:"command_in_tree,omitempty"`
	// Protected are the verifier_test_paths. A worker that does not know the
	// field refuses the order.
	Protected []string   `json:"protected_paths,omitempty"`
	Replay    *replayJob `json:"replay,omitempty"`
	Tree      *blob      `json:"tree,omitempty"`     // a tar file
	Database  *blob      `json:"database,omitempty"` // a SQLite file or a pg_dump archive
	Driver    string     `json:"database_driver,omitempty"`
	Nonce     string     `json:"nonce"`
	Expires   time.Time  `json:"expires"`
	// Signature is the server's: a worker runs nothing for anybody else.
	Signature string `json:"signature"`
}

func (o workOrder) digest() (string, error) {
	o.Signature = ""
	if o.Replay != nil {
		job := *o.Replay
		job.Items = slices.Clone(job.Items)
		for i := range job.Items {
			job.Items[i].Exchange = job.Items[i].Exchange.bound()
		}
		o.Replay = &job
	}
	return digest(orderSchema, o)
}

// commandDigest names what an order runs.
func commandDigest(command []string, replay *replayJob) (string, error) {
	var serve []string
	if replay != nil {
		serve = replay.Config.ServeCommand
	}
	return digest("seigo.shadow-command.v1", [][]string{append([]string{}, command...), append([]string{}, serve...)})
}

// Attestation is a worker's signed statement of what it ran and what came out.
type Attestation struct {
	Schema        string `json:"schema"`
	WorkerID      string `json:"worker_id"`
	Incarnation   uint64 `json:"worker_incarnation"`
	PublicKey     string `json:"worker_public_key"` // base64
	SessionID     string `json:"session_id"`
	Candidate     string `json:"candidate_digest"`
	CommandDigest string `json:"command_digest"`
	// OrderDigest covers the whole order, with its nonce, files and corpus.
	OrderDigest string        `json:"order_digest"`
	ExitCode    *int          `json:"exit_code"` // null when the command gave none
	Replay      *ReplayReport `json:"replay_report,omitempty"`
	// Failures are reasons to reject the candidate besides the two above.
	Failures    []string `json:"failures,omitempty"`
	Output      string   `json:"output,omitempty"`
	ServeOutput string   `json:"serve_output,omitempty"`
	IssuedAt    string   `json:"issued_at"`
	// ChainSeq counts what this incarnation signed, from 1. PrevAttestation is
	// the chain up to the one before, "" for the first, and Recent has the
	// digests of the last ones before this one, oldest first (chain.go).
	ChainSeq        uint64   `json:"chain_seq"`
	PrevAttestation string   `json:"prev_attestation_digest"`
	Recent          []string `json:"recent_attestations,omitempty"`
	Signature       string   `json:"signature"`
}

func (a Attestation) digest() (string, error) {
	a.Signature = ""
	return digest(attestationSchema, a)
}

func (a Attestation) is(want string) bool {
	got, err := a.digest()
	return err == nil && got == want
}

// WorkerRef names the worker behind a witness and its signed statement.
type WorkerRef struct {
	ID          string `json:"worker_id"`
	Incarnation uint64 `json:"worker_incarnation"`
	Thumbprint  string `json:"worker_key_thumbprint"`
	Attestation string `json:"attestation_digest"`
}

// --- The server's side ---

// checkWorker requires that the worker is enrolled right now, with this
// incarnation and this key.
func (m *Manager) checkWorker(ctx context.Context, id string, incarnation uint64, thumbprint string) error {
	now, key, err := m.Worker(ctx, id)
	if err != nil {
		return err
	}
	if incarnation != now {
		return fmt.Errorf("worker %s speaks for incarnation %d, but %d is enrolled", id, incarnation, now)
	}
	if thumbprint != key {
		return fmt.Errorf("worker %s did not sign with its enrolled key", id)
	}
	return nil
}

// accept checks an attestation against the order it must answer.
func (m *Manager) accept(ctx context.Context, o workOrder, a *Attestation) (*WorkerRef, error) {
	pub, err := base64.StdEncoding.Strict().DecodeString(a.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize || a.Schema != attestationSchema {
		return nil, errors.New("it is malformed")
	}
	d, err := a.digest()
	if err != nil {
		return nil, errors.New("it is malformed")
	}
	order, err := o.digest()
	if err != nil {
		return nil, err
	}
	ref := &WorkerRef{ID: o.WorkerID, Incarnation: a.Incarnation, Thumbprint: lease.KeyThumbprint(pub), Attestation: d}
	if a.WorkerID != o.WorkerID {
		return nil, errors.New("it comes from another worker")
	}
	if err := m.checkWorker(ctx, o.WorkerID, a.Incarnation, ref.Thumbprint); err != nil {
		return nil, err
	}
	if !checkSignature(pub, d, a.Signature) {
		return nil, errors.New("its signature is invalid")
	}
	if a.OrderDigest != order || a.SessionID != o.SessionID || a.Candidate != o.Candidate || a.CommandDigest != o.CommandDigest {
		return nil, errors.New("it answers another order")
	}
	// The worker must say what became of everything that it was asked to run.
	if (a.ExitCode != nil) != (len(o.Command) > 0) && (a.ExitCode != nil || len(a.Failures) == 0) {
		return nil, errors.New("it does not say how the command ended")
	}
	if (a.Replay != nil) != (o.Replay != nil) && (a.Replay != nil || len(a.Failures) == 0) {
		return nil, errors.New("it does not say how the replay ended")
	}
	sent := ""
	if o.Replay != nil {
		if sent, err = o.Replay.corpus(); err != nil {
			return nil, err
		}
	}
	if rep := a.Replay; rep != nil && (!rep.is(rep.Digest) || rep.Candidate != o.Candidate || rep.Corpus != sent ||
		rep.Total != len(o.Replay.Items) || rep.Passed < 0 || rep.Passed > rep.Total ||
		len(rep.Regressions) != min(maxRegressions, rep.Total-rep.Passed)) {
		return nil, errors.New("its replay report is inconsistent")
	}
	// Last, so that only a genuine answer moves the chain or breaks it.
	if err := m.followChain(ctx, a); err != nil {
		return nil, err
	}
	return ref, nil
}

// runOnWorker has the app's worker run the verification command and the
// replay, and puts what it attests into the report and the witness.
func (m *Manager) runOnWorker(ctx context.Context, app config.ShadowApp, s *Session, job *replayJob, command bool, changes []Change, copyDB dbAccess, r *Report, w *Witness) error {
	candidate, err := candidateDigest(s.ID, w.CombinedTree, changes)
	if err != nil {
		return err
	}
	o := workOrder{Schema: orderSchema, WorkerID: app.VerifierWorkerID, SessionID: s.ID, Candidate: candidate,
		Replay: job, Driver: copyDB.Driver, InTree: s.Surfaces.Code}
	limit, err := app.VerifyTimeoutDuration()
	if err != nil {
		return err
	}
	if command && len(app.VerifyCommand) > 0 {
		o.Command, o.TimeoutMS = app.VerifyCommand, limit.Milliseconds()
		if o.InTree {
			o.Protected = app.ProtectedPaths()
		}
	}
	if len(o.Command) == 0 && job == nil {
		return nil
	}
	if o.CommandDigest, err = commandDigest(o.Command, job); err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "seigo-order-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var att *Attestation
	send := func(ctx context.Context, work string) error {
		var err error
		att, w.Worker, err = m.order(ctx, app, o, copyDB, work, dir)
		return err
	}
	if s.Surfaces.Code && len(o.Command) > 0 {
		// Check also watches the target ref and mints the build witness.
		wait, _ := ctx.Deadline()
		d := &reconcile.GitDriver{Repository: app.Repository, BaseRef: app.TargetRef, BaseSHA: w.BaseSHA, Branch: w.CandidateSHA,
			Command: app.VerifyCommand, SigningKey: m.Identity.Key(), AuthorityIncarnation: m.Identity.AuthorityIncarnation, Timeout: time.Until(wait),
			Run: func(ctx context.Context, work string) (int, error) {
				if err := sameTests(ctx, app, w.BaseSHA, work, r); err != nil {
					return 0, err
				}
				if err := send(ctx, work); err != nil {
					return 0, err
				}
				if att.ExitCode == nil {
					return 0, errors.New("the command did not finish")
				}
				return *att.ExitCode, nil
			}}
		w.Build, err = d.Check(ctx)
		if errors.Is(err, reconcile.ErrBaseDrift) {
			r.fail(app.TargetRef + " moved during verification; verify again")
			return nil
		}
		if errors.Is(err, errTestFiles) {
			return nil // the report says why
		}
		if err != nil && (att == nil || w.Worker == nil || att.ExitCode != nil) {
			return err
		}
		if err == nil && w.Build.MergedTreeSHA != w.CombinedTree {
			return errors.New("shadow: the verified tree changed")
		}
	} else {
		work, err := materialize(ctx, app, w.CombinedTree, dir)
		if err != nil {
			return err
		}
		if err := send(ctx, work); err != nil {
			return err
		}
	}
	r.Attestation = att
	r.ExitCode, r.Output, r.ServeOutput = att.ExitCode, proof.RedactTextSecrets(att.Output), proof.RedactTextSecrets(att.ServeOutput)
	for _, f := range att.Failures {
		r.fail(f)
	}
	if att.ExitCode != nil && *att.ExitCode != 0 {
		r.fail(fmt.Sprintf("the verification command exited with status %d", *att.ExitCode))
	}
	if att.Replay != nil {
		judge(att.Replay, r, w)
	}
	return nil
}

// order packs and signs the order, sends it and checks the answer.
func (m *Manager) order(ctx context.Context, app config.ShadowApp, o workOrder, copyDB dbAccess, work, dir string) (*Attestation, *WorkerRef, error) {
	bad := func(err error) (*Attestation, *WorkerRef, error) {
		return nil, nil, fmt.Errorf("%w: %w", ErrVerifier, err)
	}
	// Before the copy of production leaves this host.
	incarnation, _, err := m.Worker(ctx, o.WorkerID)
	if err != nil {
		return bad(err)
	}
	if err := m.checkFork(ctx, o.WorkerID, incarnation); err != nil {
		return bad(err)
	}
	files := map[string]string{}
	if o.Tree, err = packTree(work, filepath.Join(dir, "tree.tar")); err != nil {
		return nil, nil, err
	}
	files["tree"] = filepath.Join(dir, "tree.tar")
	if copyDB.Driver != "" {
		files["database"] = filepath.Join(dir, "database")
		if err := copyDB.export(ctx, app.Database.PGBinDir, files["database"]); err != nil {
			return nil, nil, err
		}
		if o.Database, err = describeFile(files["database"]); err != nil {
			return nil, nil, err
		}
	}
	if o.Nonce, err = randomHex(16); err != nil {
		return nil, nil, err
	}
	o.Expires = time.Now().UTC().Add(orderValidity) // the hosts' clocks, not a test's
	d, err := o.digest()
	if o.Signature, err = signWith(m.Identity.Key(), d, err); err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) > maxOrder {
		return bad(errors.New("the recorded traffic is too large to send; lower max_samples"))
	}
	client, err := verifierClient(app)
	if err != nil {
		return bad(err)
	}
	pr, pw := io.Pipe()
	form := multipart.NewWriter(pw)
	go func() {
		pw.CloseWithError(writeOrder(form, raw, files))
	}()
	defer pr.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(app.VerifierURL, "/")+VerifierPath, pr)
	if err != nil {
		return bad(errors.New("verifier_url is invalid"))
	}
	req.Header.Set("Content-Type", form.FormDataContentType())
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return bad(errors.New("it cannot be reached, or it broke off"))
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestation+1))
	if err != nil || len(answer) > maxAttestation {
		return bad(errors.New("its answer is incomplete or too large"))
	}
	if resp.StatusCode != http.StatusOK {
		return bad(fmt.Errorf("it answered with status %d: %.300s", resp.StatusCode, answer))
	}
	a := &Attestation{}
	dec := json.NewDecoder(bytes.NewReader(answer))
	dec.DisallowUnknownFields()
	if err := dec.Decode(a); err != nil {
		return bad(errors.New("it is malformed"))
	}
	ref, err := m.accept(ctx, o, a)
	if err != nil {
		return bad(err)
	}
	return a, ref, nil
}

func verifierClient(app config.ShadowApp) (*http.Client, error) {
	tlsConfig, err := verifierTLS(app)
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tlsConfig, DisableKeepAlives: true}, // no proxy from the environment
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, err
}

func writeOrder(form *multipart.Writer, order []byte, files map[string]string) error {
	part, err := form.CreateFormField("order")
	if err == nil {
		_, err = part.Write(order)
	}
	for _, name := range []string{"tree", "database"} {
		if err != nil || files[name] == "" {
			continue
		}
		err = func() error {
			f, err := os.Open(files[name])
			if err != nil {
				return err
			}
			defer f.Close()
			part, err := form.CreateFormField(name)
			if err != nil {
				return err
			}
			_, err = io.Copy(part, f)
			return err
		}()
	}
	return errors.Join(err, form.Close())
}

func describeFile(name string) (*blob, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return &blob{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}, err
}

// packTree writes the directory to a tar file: files, their execute bit,
// directories and symbolic links.
func packTree(dir, file string) (*blob, error) {
	out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	defer out.Close()
	tw := tar.NewWriter(out)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		name, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hdr := &tar.Header{Name: filepath.ToSlash(name), Mode: int64(info.Mode().Perm()) & 0o700, Format: tar.FormatPAX}
		switch {
		case d.IsDir():
			hdr.Typeflag = tar.TypeDir
			return tw.WriteHeader(hdr)
		case d.Type() == fs.ModeSymlink:
			hdr.Typeflag = tar.TypeSymlink
			if hdr.Linkname, err = os.Readlink(path); err != nil {
				return err
			}
			return tw.WriteHeader(hdr)
		case !d.Type().IsRegular():
			return fmt.Errorf("shadow: %s is not a file", name)
		}
		hdr.Typeflag, hdr.Size = tar.TypeReg, info.Size()
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(tw, f)
		return err
	})
	if err = errors.Join(err, tw.Close(), out.Sync()); err != nil {
		return nil, err
	}
	return describeFile(file)
}

// unpackTree fills the empty directory dir. os.Root keeps every name inside
// it, also behind symbolic links.
func unpackTree(file, dir string) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	tr := tar.NewReader(f)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(hdr.Name)
		switch hdr.Typeflag {
		case tar.TypeDir:
			err = root.Mkdir(name, 0o700)
		case tar.TypeSymlink:
			err = root.Symlink(hdr.Linkname, name)
		case tar.TypeReg:
			var out *os.File
			if out, err = root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600|fs.FileMode(hdr.Mode)&0o100); err == nil {
				_, err = io.Copy(out, tr)
				err = errors.Join(err, out.Close())
			}
		default:
			err = errors.New("unexpected entry in the files")
		}
		if err != nil {
			return err
		}
	}
}

// --- The worker's side ---

// Worker runs candidates for one Seigo server. It holds no key of the server,
// only its public one, and no address or credential of a production system.
type Worker struct {
	ID string
	// Incarnation is the enrollment that the operator gave this worker. The
	// server refuses it as soon as the worker is enrolled again elsewhere.
	Incarnation uint64
	Key         ed25519.PrivateKey
	Authority   ed25519.PublicKey
	Dir         string // for temporary files; default: the system's
	// Sandbox is an argv that is put before every command, for example to
	// change to a user that cannot read Key.
	Sandbox []string
	// Profile runs every command in a sandbox that Seigo sets up, in place of
	// Sandbox.
	Profile *SandboxProfile
	// Group may use a job's files besides the worker, when the sandbox runs as
	// another user. 0: nobody else may.
	Group int
	Log   io.Writer // for problems that the server is not told; default: none
	// Postgres is the worker's own throwaway server, to restore copies on.
	Postgres *config.ShadowDatabase
	MaxFile  int64 // default 4 GiB

	chainFile string // "": the chain lasts as long as the process
	headFile  string // "": and so do the heads

	mu     sync.Mutex
	chain  chainState
	heads  headState
	nonces map[string]time.Time
	busy   chan struct{}
	once   sync.Once
}

func (k *Worker) init() {
	k.once.Do(func() {
		k.nonces, k.busy = map[string]time.Time{}, make(chan struct{}, 1)
		if k.heads.Heads == nil {
			k.heads.Heads = map[string]knownHead{}
		}
		if k.Log == nil {
			k.Log = io.Discard
		}
		if k.MaxFile == 0 {
			k.MaxFile = 4 << 30
		}
	})
}

// ServeHTTP takes signed orders at VerifierPath and heads of sessions at CosignPath,
// and says who it is at /healthz.
func (k *Worker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.init()
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		answer(200, map[string]any{"status": "ok", "worker_id": k.ID, "worker_incarnation": k.Incarnation,
			"worker_public_key": base64.StdEncoding.EncodeToString(k.Key.Public().(ed25519.PublicKey))})
	case r.Method == http.MethodPost && r.URL.Path == VerifierPath:
		a, status, err := k.handle(r)
		if err != nil {
			answer(status, map[string]any{"error": err.Error()})
			return
		}
		answer(200, a)
	case r.Method == http.MethodPost && r.URL.Path == CosignPath:
		c, status, refusal := k.cosign(r.Body)
		if refusal != nil {
			answer(status, refusal)
			return
		}
		answer(status, c)
	default:
		answer(404, map[string]any{"error": "not found"})
	}
}

// admit checks that the server signed the order, for this worker, just now and
// never before. It runs before anything else of the request is read.
func (k *Worker) admit(raw []byte) (*workOrder, error) {
	o := &workOrder{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(o); err != nil || o.Schema != orderSchema {
		return nil, errors.New("the order is malformed")
	}
	if d, err := o.digest(); err != nil || !checkSignature(k.Authority, d, o.Signature) {
		return nil, errors.New("the order is not signed by the server this worker serves")
	}
	now := time.Now()
	if o.WorkerID != k.ID {
		return nil, errors.New("the order is for another worker")
	}
	if now.After(o.Expires) || o.Expires.After(now.Add(2*orderValidity)) {
		return nil, errors.New("the order has expired, or the clocks of the two hosts differ")
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for n, until := range k.nonces {
		if now.After(until) {
			delete(k.nonces, n)
		}
	}
	if _, seen := k.nonces[o.Nonce]; seen {
		return nil, errors.New("the order was already carried out")
	}
	k.nonces[o.Nonce] = o.Expires
	return o, nil
}

func (k *Worker) handle(r *http.Request) (*Attestation, int, error) {
	form, err := r.MultipartReader()
	if err != nil {
		return nil, 400, errors.New("send the order as multipart/form-data")
	}
	part, err := form.NextPart()
	if err != nil || part.FormName() != "order" {
		return nil, 400, errors.New("the first part must be the order")
	}
	raw, err := io.ReadAll(io.LimitReader(part, maxOrder+1))
	if err != nil || len(raw) > maxOrder {
		return nil, 400, errors.New("the order is incomplete or too large")
	}
	o, err := k.admit(raw)
	if err != nil {
		return nil, 403, err
	}
	if o.Driver == "postgres" && k.Postgres == nil {
		return nil, 422, errors.New("this worker has no PostgreSQL server for copies")
	}
	if k.Profile != nil && (o.Driver == "postgres" || o.Replay != nil) {
		if err := k.Profile.Linked(); err != nil {
			return nil, 422, fmt.Errorf("this worker's sandbox profile has no network, and no relay for a replay or a PostgreSQL copy: %w", err)
		}
	}
	// One at a time: candidates share a user and could disturb each other.
	select {
	case k.busy <- struct{}{}:
		defer func() { <-k.busy }()
	case <-r.Context().Done():
		return nil, 503, r.Context().Err()
	}
	dir, err := os.MkdirTemp(k.Dir, "seigo-worker-*")
	if err != nil {
		return nil, 500, errors.New("cannot create a directory")
	}
	defer func() {
		if err := removeAll(dir); err != nil {
			fmt.Fprintf(k.Log, "seigo verifier: %s could not be removed and may hold a database copy: %v\n", dir, err)
		}
	}()
	if err := k.admitGroup(dir, 0o710); err != nil {
		return nil, 500, err
	}
	if err := os.Mkdir(filepath.Dir(k.file(dir, "database")), 0o700); err != nil {
		return nil, 500, errors.New("cannot create a directory")
	}
	for _, f := range []struct {
		name string
		want *blob
	}{{"tree", o.Tree}, {"database", o.Database}} {
		if f.want == nil {
			continue
		}
		part, err := form.NextPart()
		if err != nil || part.FormName() != f.name {
			return nil, 400, fmt.Errorf("the %s is missing", f.name)
		}
		if f.want.Size > k.MaxFile {
			return nil, 413, fmt.Errorf("the %s is larger than this worker accepts", f.name)
		}
		if err := receive(part, k.file(dir, f.name), *f.want); err != nil {
			return nil, 400, fmt.Errorf("the %s: %w", f.name, err)
		}
	}
	a, err := k.run(r.Context(), o, dir)
	if err != nil {
		return nil, 500, err
	}
	if err := k.sign(a); err != nil {
		return nil, 500, err
	}
	return a, 200, nil
}

// file is where a received file goes. The candidate may write next to the
// database copy, but has no business with the tar file.
func (k *Worker) file(dir, name string) string {
	if name == "database" {
		return filepath.Join(dir, "db", name)
	}
	return filepath.Join(dir, name)
}

// removeAll also removes directories that a candidate made read-only. It first
// closes dir to everybody else, and os.Root keeps it inside whatever links the
// candidate left. What it cannot remove stays closed.
func removeAll(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := root.Chmod(".", 0o700); err != nil {
		return err
	}
	testpaths.Unlock(root)
	return os.RemoveAll(dir) // removes links, not what they lead to
}

func receive(r io.Reader, file string, want blob) error {
	out, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return errors.New("cannot be stored")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(r, want.Size+1))
	if err = errors.Join(err, out.Close()); err != nil {
		return errors.New("is incomplete")
	}
	if n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256 {
		return errors.New("is not what the server signed")
	}
	return nil
}

// run carries out an admitted order. An error is the worker's problem; what
// the candidate did wrong is in the attestation.
func (k *Worker) run(ctx context.Context, o *workOrder, dir string) (*Attestation, error) {
	command, err1 := commandDigest(o.Command, o.Replay)
	order, err2 := o.digest()
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	a := &Attestation{Schema: attestationSchema, WorkerID: k.ID, Incarnation: k.Incarnation,
		PublicKey: base64.StdEncoding.EncodeToString(k.Key.Public().(ed25519.PublicKey)),
		SessionID: o.SessionID, Candidate: o.Candidate, CommandDigest: command, OrderDigest: order}
	r := &Report{}
	var env []string
	var access dbAccess
	switch {
	case o.Database == nil:
	case o.Driver == "sqlite":
		access = dbAccess{Driver: "sqlite", Database: k.file(dir, "database")}
	case o.Driver == "postgres":
		db, err := openDatabase(k.Postgres)
		if err != nil {
			return nil, err
		}
		suffix, err := randomHex(8)
		if err != nil {
			return nil, err
		}
		name := "seigo_worker_" + suffix
		if access, err = db.clone(ctx, k.file(dir, "database"), name); err != nil {
			return nil, err
		}
		defer func() {
			dropCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
			defer cancel()
			_ = db.drop(dropCtx, name)
		}()
	default:
		return nil, errors.New("unknown database driver")
	}
	if access.Driver != "" {
		env = access.env()
	}
	var link *databaseLink
	if k.Profile != nil && access.Driver == "postgres" {
		var err error
		if link, err = newDatabaseLink(access.Database); err != nil {
			return nil, err
		}
		env = nil // the profile adds the address inside the sandbox
	}
	// The command and the replay each get fresh files, as on the server.
	fresh := func(name string, files bool) (string, error) {
		work, tree := filepath.Join(dir, name), k.file(dir, "tree")
		err := os.Mkdir(work, 0o700)
		if err == nil && files && o.Tree != nil {
			// Without a sandbox, the command could have changed them.
			var now *blob
			if now, err = describeFile(tree); err == nil && *now != *o.Tree {
				err = errors.New("changed")
			}
			if err == nil {
				err = unpackTree(tree, work)
			}
		}
		if err != nil {
			return "", errors.New("the files cannot be unpacked")
		}
		return work, k.share(work)
	}
	if err := k.share(filepath.Join(dir, "db")); err != nil {
		return nil, err
	}
	if len(o.Command) > 0 {
		work, err := fresh("command", o.InTree)
		if err != nil {
			return nil, err
		}
		before := ""
		if access.Driver != "" {
			if before, err = contentDigest(ctx, access); err != nil {
				return nil, errors.New("the database copy cannot be read")
			}
		}
		out := &tail{}
		cmdCtx, cancel := context.WithTimeout(ctx, time.Duration(o.TimeoutMS)*time.Millisecond)
		code, err := withFrozenTests(o.Protected, work, env, r, func(env []string) (int, error) {
			if k.Profile != nil {
				return k.Profile.run(cmdCtx, o.Command, work, env, link, out)
			}
			return reconcile.RunVerification(cmdCtx, k.wrap(o.Command), work, env, out)
		})
		cancel()
		if errors.Is(err, errSandbox) {
			fmt.Fprintf(k.Log, "seigo verifier: %v\n", err)
			return nil, errSandbox
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if a.Output = out.text(); err != nil {
			r.fail("the verification command did not finish")
		} else {
			a.ExitCode = &code
		}
		if access.Driver != "" {
			if err := checkUntouched(ctx, &sqlSurface{}, &Copy{Driver: access.Driver, Address: access.Database}, r, before); err != nil {
				return nil, err
			}
		}
	}
	if o.Replay != nil {
		work, err := fresh("replay", true)
		if err != nil {
			return nil, err
		}
		scratch := filepath.Join(dir, "scratch")
		if err := os.Mkdir(scratch, 0o700); err != nil {
			return nil, err
		}
		if err := k.share(scratch); err != nil {
			return nil, err
		}
		out := &tail{}
		ctx, cancel := context.WithTimeout(ctx, replayTimeout)
		defer cancel()
		a.Replay, err = o.Replay.run(ctx, func(ctx context.Context) (*candidateServer, error) {
			if k.Profile != nil {
				return k.Profile.serve(ctx, o.Replay.Config.ServeCommand, work, env, link, out)
			}
			return serve(ctx, k.wrap(o.Replay.Config.ServeCommand), work, scratch, env, out)
		})
		if errors.Is(err, errSandbox) {
			fmt.Fprintf(k.Log, "seigo verifier: %v\n", err)
			return nil, errSandbox
		} else if candidateFailed(err) {
			r.fail(err.Error())
		} else if err != nil {
			return nil, err
		}
		if a.Replay == nil || a.Replay.Passed != a.Replay.Total {
			a.ServeOutput = out.text()
		}
	}
	a.Failures, a.IssuedAt = r.Failures, time.Now().UTC().Format(time.RFC3339Nano)
	return a, nil
}

func (k *Worker) wrap(command []string) []string { return append(slices.Clone(k.Sandbox), command...) }

// share gives Group access to one of the job's directories, and nobody else.
// What is in it belongs to the candidate. The directory itself comes last, so
// nobody of the group is inside while its content changes hands, and os.Root
// and Lstat keep the rest of the host out of reach of a link.
func (k *Worker) share(dir string) error {
	if k.Group == 0 {
		return nil // it was created for the worker's own user alone
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var paths []string
	if err := fs.WalkDir(root.FS(), ".", func(path string, _ fs.DirEntry, err error) error {
		paths = append(paths, path)
		return err
	}); err != nil {
		return err
	}
	for _, path := range slices.Backward(paths) {
		info, err := root.Lstat(path)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0o660)
		switch {
		case info.IsDir():
			mode = 0o770 | fs.ModeSetgid // new files belong to the group too
		case !info.Mode().IsRegular():
			continue
		case info.Mode()&0o100 != 0:
			mode = 0o770
		}
		if err := errors.Join(root.Lchown(path, -1, k.Group), root.Chmod(path, mode)); err != nil {
			return errors.New("the files cannot be given to the sandbox's group")
		}
	}
	return nil
}

// admitGroup lets Group pass through a directory of the worker, without
// listing it.
func (k *Worker) admitGroup(dir string, mode fs.FileMode) error {
	if k.Group == 0 {
		return nil
	}
	if err := errors.Join(os.Lchown(dir, -1, k.Group), os.Chmod(dir, mode)); err != nil {
		return errors.New("the work directory cannot be given to the sandbox's group")
	}
	return nil
}

// Prepare makes a directory in dir (default: the system's temporary directory)
// that only the worker can list, and puts all jobs there. The returned
// function removes it.
func (k *Worker) Prepare(dir string) (func() error, error) {
	own, err := os.MkdirTemp(dir, "seigo-verifier-*") // mode 0700
	if err != nil {
		return nil, err
	}
	if err := k.admitGroup(own, 0o710); err != nil {
		return nil, errors.Join(err, os.Remove(own))
	}
	k.Dir = own
	return func() error { return removeAll(own) }, nil
}

func contentDigest(ctx context.Context, access dbAccess) (string, error) {
	conn, err := access.open(ctx)
	if err != nil {
		return "", err
	}
	defer conn.close()
	if err := conn.begin(ctx); err != nil {
		return "", err
	}
	defer conn.rollback()
	st, err := conn.state(ctx, true)
	if err != nil {
		return "", err
	}
	return st.digest()
}

func verifierTLS(app config.ShadowApp) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if app.VerifierCAFile != "" {
		pem, err := os.ReadFile(app.VerifierCAFile)
		c.RootCAs = x509.NewCertPool()
		if err != nil || !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("verifier_ca_file cannot be read")
		}
	}
	return c, nil
}
