// Package shadow implements Shadow Production: an agent rehearses a change to
// code, a database and external APIs on isolated copies; the server verifies
// the combined result and signs a witness; an authorized steward promotes
// exactly what was verified. Each surface is optional, so an agent without a
// Git repository uses the same sessions.
package shadow

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/evidence"
	"github.com/sheringfords/seigo/internal/gitfence"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
)

var (
	ErrNotFound    = errors.New("shadow: no such app or session")
	ErrForbidden   = errors.New("shadow: not allowed")
	ErrStewardOnly = errors.New("shadow: only an authenticated steward of the app may promote, and never their own session")
	ErrInvalid     = errors.New("shadow: invalid request")
	ErrState       = errors.New("shadow: the session is not in a state that allows this")
	ErrBusy        = errors.New("shadow: another operation is running on this session")
	ErrConflict    = errors.New("shadow: another promotion, or an agent's own lease, holds an overlapping write scope")
	ErrQuota       = errors.New("shadow: too many live sessions")
	ErrRejected    = errors.New("shadow: verification failed")
	ErrWitness     = errors.New("shadow: the witness is missing, invalid or no longer matches; verify again")
	ErrEvidence    = errors.New("shadow: an external test engine has not passed this candidate")
	ErrChanged     = errors.New("shadow: the session was verified again since you looked at it; look at it again")
	ErrUnseen      = errors.New("shadow: say which verification you looked at: send the signature of its witness in X-Seigo-Seen-Witness (seigo approve shows it and asks, --witness names it)")
	ErrNotApplied  = errors.New("shadow: promotion refused; production is unchanged")
	// ErrLocalVerify and ErrVerifyRole guard the unsandboxed verify command.
	ErrLocalVerify = errors.New("shadow: running the verification command on this server is disabled (start it with --allow-local-shadow-verify; the command is not sandboxed)")
	ErrVerifyRole  = errors.New("shadow: the verification command is not sandboxed, so only an authenticated operator may run it")
	// ErrStewardRole guards what stewards alone decide besides promotion.
	ErrStewardRole = errors.New("shadow: only an authenticated steward of the app may do this")
	// ErrVerifier: an external verifier that is missing, unknown or lying.
	ErrVerifier   = errors.New("shadow: the external verifier gave no valid attestation; nothing is verified")
	ErrIncomplete = errors.New("shadow: promotion is not finished; promote again to resume, or settle it as it stands")
	// ErrDatabaseBusy: other transactions held the locks that the change needs.
	ErrDatabaseBusy = errors.New("shadow: production's database was busy, and the change gave way; promote again")
)

// Session states.
const (
	StateCreating  = "CREATING"
	StateOpen      = "OPEN"
	StateVerifying = "VERIFYING"
	StateVerified  = "VERIFIED"
	StatePromoting = "PROMOTING"
	StatePromoted  = "PROMOTED"
	// StatePartial: code and database are promoted, but the target definitively
	// refused an API call; it and the calls after it did not happen. Or a steward
	// settled the promotion, and the receipt says what is missing.
	StatePartial   = "PROMOTED_PARTIAL"
	StateDiscarded = "DISCARDED"
)

// Caller is the authenticated caller. The server fills it in; no field comes
// from a request body or an unverified header.
type Caller struct {
	Principal string
	Tenant    string
	Operator  bool
	Global    bool // operator of every tenant
	Enforced  bool // false when the server runs without authentication
	// Enrollment identifies the workload's current device enrollment, if any.
	Enrollment string
	// SeenWitness is the signature of the witness that a steward decided about.
	// Promote starts nothing without it, and refuses a candidate that was
	// verified since.
	SeenWitness string
}

// Surfaces says which parts of production a session shadows.
type Surfaces struct {
	Code     bool `json:"code"`
	Database bool `json:"database"`
	API      bool `json:"api"`
}

// Change is one database change: a migration file, or SQL sent by an agent
// that has no repository.
type Change struct {
	Name string `json:"name"`
	SQL  string `json:"sql"`
}

// Intent is one external API call that was rehearsed and not sent.
type Intent struct {
	Seq         int    `json:"seq"`
	Target      string `json:"target"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Query       string `json:"query,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body,omitempty"`
	// Key is the idempotency key that the real call will use.
	Key string `json:"idempotency_key"`
	// Explicit is true when the agent chose Key.
	Explicit bool `json:"explicit_key"`
}

func (i Intent) operation() (string, error) {
	return digest("seigo.shadow-operation.v1", []string{i.Target, i.Method, i.Path, i.Query, canonicalBody(i.Body)})
}

func canonicalBody(body string) string {
	if canon, err := canonjson.JCS([]byte(body)); err == nil {
		return string(canon)
	}
	return body
}

// Report is the result of one verification.
type Report struct {
	Passed   bool     `json:"passed"`
	Failures []string `json:"failures,omitempty"`
	// Observed is what rules in observe mode would have refused.
	Observed     []string      `json:"observed_rules,omitempty"`
	BaseSHA      string        `json:"base_sha,omitempty"`
	Candidate    string        `json:"candidate_sha,omitempty"`
	CombinedTree string        `json:"combined_tree_sha,omitempty"`
	Database     *DatabaseDiff `json:"database,omitempty"`
	// DatabaseCopy says which copy of the database was used, or why none was.
	DatabaseCopy *DatabaseCopy `json:"database_copy,omitempty"`
	// Migration is what PostgreSQL did for the changes on the copy. It informs
	// people: no check reads it, and it is not in the witness.
	Migration   *MigrationTelemetry `json:"migration_telemetry,omitempty"`
	API         []Intent            `json:"api_intents,omitempty"`
	ExitCode    *int                `json:"verify_exit_code,omitempty"`
	Output      string              `json:"verify_output,omitempty"` // the tail
	Replay      *ReplayReport       `json:"replay,omitempty"`
	ServeOutput string              `json:"serve_output,omitempty"` // the tail, after a failed replay
	// Attestation is what the external verifier signed, if one ran the candidate.
	Attestation *Attestation `json:"attestation,omitempty"`
	// Protected says which test files the candidate could not change.
	Protected *ProtectedTests `json:"protected_tests,omitempty"`
	At        string          `json:"at"`
}

func (r *Report) fail(msg string) { r.Failures = append(r.Failures, msg) }

// Witness is the server's signed statement that verification passed for
// exactly these inputs.
type Witness struct {
	Schema     string   `json:"schema"`
	SessionID  string   `json:"session_id"`
	App        string   `json:"app"`
	Tenant     string   `json:"tenant"`
	CreatedBy  string   `json:"created_by"`
	Surfaces   Surfaces `json:"surfaces"`
	Repository string   `json:"repo,omitempty"`
	TargetRef  string   `json:"target_ref,omitempty"`
	// In a session without code that was replayed, BaseSHA and CombinedTree are
	// the target's code at that time; promotion requires that it did not move.
	BaseSHA      string `json:"base_sha,omitempty"`
	CandidateSHA string `json:"candidate_sha,omitempty"`
	CombinedTree string `json:"combined_tree_sha,omitempty"`
	// Build is the build/test witness that reconcile.Promote requires.
	Build *reconcile.BuildTestWitness `json:"build_witness,omitempty"`
	// ShadowDBDigest covers schema and rows of the shadow after the changes.
	ShadowDBDigest string `json:"shadow_db_digest,omitempty"`
	SchemaBefore   string `json:"schema_before_digest,omitempty"`
	SchemaAfter    string `json:"schema_after_digest,omitempty"`
	// SchemaTx is the schema between the transaction and the index statements
	// that run after it, which Online lists. Both are empty without any.
	SchemaTx string        `json:"schema_after_transaction_digest,omitempty"`
	Online   []OnlineIndex `json:"online_indexes,omitempty"`
	// DatabaseSkipped says why no copy of the database was made. The digests
	// above are empty then, and the session has no database change.
	DatabaseSkipped string `json:"database_skipped,omitempty"`
	// Masking says what was masked in the copy that was verified, before the
	// changes and the verification command ran on it. AgentMasking says the same of
	// the copy that the agent got. DatabaseIsolation is the isolation_mode of the
	// copies, if it is not the default. The logins of the two copies could then
	// connect to OpenDatabases and AgentOpenDatabases.
	Masking            *MaskingRecord `json:"database_masking,omitempty"`
	AgentMasking       *MaskingRecord `json:"agent_copy_masking,omitempty"`
	DatabaseIsolation  string         `json:"database_isolation,omitempty"`
	OpenDatabases      []string       `json:"open_databases,omitempty"`
	AgentOpenDatabases []string       `json:"agent_copy_open_databases,omitempty"`
	// OwnersBefore covers the owners of production's routines and relations.
	OwnersBefore  string `json:"owners_before_digest,omitempty"`
	ChangesDigest string `json:"changes_digest"`
	IntentsDigest string `json:"api_intents_digest"`
	// ReplayDigest names the replay of recorded traffic that this candidate
	// passed. It is empty when replay does not apply.
	ReplayDigest string `json:"replay_digest,omitempty"`
	// RulesDigest covers the disengagement rules and registered fixtures that
	// were in force.
	RulesDigest string `json:"rules_digest,omitempty"`
	// VerifierTestsDigest covers the files that verifier_test_paths protected, in
	// the base and so in the candidate. It is empty if nothing was protected.
	VerifierTestsDigest string `json:"verifier_tests_digest,omitempty"`
	// Worker is the external verifier whose attestation this rests on.
	Worker *WorkerRef `json:"worker,omitempty"`
	// PolicyRev covers the app's configuration and the policy of its targets.
	PolicyRev string `json:"policy_rev"`
	// Destinations pins where promotion writes: a digest of the database's
	// address and of each API target's base URL.
	Destinations map[string]string `json:"destinations"`
	// CreatorEnrollment is the enrollment that the author's calls must still have.
	CreatorEnrollment    string `json:"creator_enrollment,omitempty"`
	AuthorityIncarnation uint64 `json:"authority_incarnation"`
	IssuedAt             string `json:"issued_at"`
	KeyID                string `json:"key_id"`
	Signature            string `json:"signature"`
}

// Receipt is the server's signed statement of what a promotion did.
type Receipt struct {
	Schema        string `json:"schema"`
	SessionID     string `json:"session_id"`
	App           string `json:"app"`
	Tenant        string `json:"tenant"`
	CreatedBy     string `json:"created_by"`
	Steward       string `json:"steward"`
	WitnessDigest string `json:"witness_digest"`
	// Complete is false when the target definitively refused an API call, or a
	// steward settled a promotion that could not finish.
	Complete bool `json:"complete"`
	// Settled says that a steward ended the promotion as it stood. NotApplied
	// then names what production lacks; API lists the calls.
	Settled    bool     `json:"settled,omitempty"`
	NotApplied []string `json:"not_applied,omitempty"`

	Code     *CodeResult  `json:"code,omitempty"`
	Database *DBResult    `json:"database,omitempty"`
	API      []CallResult `json:"api,omitempty"`
	// Evidence maps each external engine to the digest of its bundle.
	Evidence             map[string]string `json:"evidence,omitempty"`
	PromotedAt           string            `json:"promoted_at"`
	AuthorityIncarnation uint64            `json:"authority_incarnation"`
	KeyID                string            `json:"key_id"`
	Signature            string            `json:"signature"`
}

type CodeResult struct {
	TargetRef    string `json:"target_ref"`
	BaseSHA      string `json:"base_sha"`
	CombinedTree string `json:"combined_tree_sha"`
	Commit       string `json:"commit"`
}

type DBResult struct {
	ChangesDigest string   `json:"changes_digest"`
	SchemaAfter   string   `json:"schema_after_digest"`
	Changes       []string `json:"changes"`
}

// CallResult is what the admission kernel recorded for one intent.
type CallResult struct {
	Seq       int    `json:"seq"`
	Target    string `json:"target"`
	Operation string `json:"operation_digest"`
	Key       string `json:"idempotency_key"`
	RunID     string `json:"run_id,omitempty"`
	// Outcome is succeeded, failed, pending or not_sent.
	Outcome string `json:"outcome"`
	State   string `json:"run_state,omitempty"`
	Detail  string `json:"-"`
}

const (
	OutcomeSucceeded = "succeeded"
	OutcomeFailed    = "failed"
	OutcomePending   = "pending"
	OutcomeNotSent   = "not_sent"
)

// operation claims a session for one long step. A crashed step's claim expires.
type operation struct {
	Name    string    `json:"name"`
	From    string    `json:"from,omitempty"` // the state before
	Nonce   string    `json:"nonce"`
	Expires time.Time `json:"expires"`
}

// Session is the stored record of one shadow session.
type Session struct {
	ID        string   `json:"id"`
	App       string   `json:"app"`
	Tenant    string   `json:"tenant"`
	CreatedBy string   `json:"created_by"`
	State     string   `json:"state"`
	Surfaces  Surfaces `json:"surfaces"`
	TargetRef string   `json:"target_ref,omitempty"`
	BaseSHA   string   `json:"base_sha,omitempty"`
	Branch    string   `json:"branch,omitempty"`
	// GitRemote says that Branch arrives by git push. Candidate is the commit
	// that was pushed last.
	GitRemote   bool     `json:"git_remote,omitempty"`
	Candidate   string   `json:"candidate_sha,omitempty"`
	WriteScopes []string `json:"write_scopes,omitempty"`
	Changes     []Change `json:"changes,omitempty"`
	Intents     []Intent `json:"api_intents,omitempty"`
	Violations  []string `json:"violations,omitempty"`
	Report      *Report  `json:"last_verification,omitempty"`
	// Replay is the last replay that was run on its own.
	Replay  *ReplayReport `json:"last_replay,omitempty"`
	Witness *Witness      `json:"witness,omitempty"`
	// Evidence holds the last bundle of each external engine. One that is
	// about an earlier witness counts for nothing.
	Evidence map[string]evidence.Bundle `json:"evidence,omitempty"`
	Receipt  *Receipt                   `json:"receipt,omitempty"`
	// Head is the last head of Events that the external verifier has seen.
	Head *CosignedHead `json:"cosigned_head,omitempty"`
	// Steward and Results belong to a running or finished promotion.
	Steward string `json:"steward,omitempty"`
	// Dispatching is set before the first real API call: from then on
	// production may have changed.
	Dispatching bool `json:"dispatching,omitempty"`
	// PlannedCommit is the exact commit that promotion is about to put on the
	// target ref. Recovery accepts no other.
	PlannedCommit string `json:"planned_commit,omitempty"`
	// Committing is set before the database commit.
	Committing bool `json:"committing,omitempty"`
	// Destinations, DatabaseDriver and Owners describe production when the
	// session was created.
	Destinations   map[string]string `json:"destinations,omitempty"`
	DatabaseDriver string            `json:"database_driver,omitempty"`
	Owners         string            `json:"owners_digest,omitempty"`
	// Copies says what the database copies are made of and where they are. A
	// session of an earlier version has none: its copies were made with pg_dump.
	Copies *BranchBase `json:"database_copies,omitempty"`
	// Masking says what was masked in the copy that the agent got.
	Masking *MaskingRecord `json:"agent_copy_masking,omitempty"`
	// OpenDatabases are the other databases that the agent's login could connect
	// to when its copy was made. Copies has those of the last copy.
	OpenDatabases []string `json:"agent_copy_open_databases,omitempty"`
	// Unsure has the copies whose creation may have worked although it failed,
	// with the time of the attempt. Until they are removed, or long enough not
	// there, the session is not cleaned up.
	Unsure            map[string]string `json:"unsure_copies,omitempty"`
	CreatorEnrollment string            `json:"creator_enrollment,omitempty"`
	Results           []CallResult      `json:"api_results,omitempty"`
	Commit            string            `json:"promoted_commit,omitempty"`
	// CleanedUp is true once no shadow resource is left.
	CleanedUp bool          `json:"cleaned_up"`
	Events    []proof.Event `json:"events"`
	CreatedAt string        `json:"created_at"`
	UpdatedAt string        `json:"updated_at"`

	Op    *operation      `json:"op,omitempty"`
	Lease *gitfence.Lease `json:"lease,omitempty"`

	chain chain
}

func (s *Session) view() *Session {
	c := *s
	c.Op, c.Lease = nil, nil
	return &c
}

// Access is returned once, when the session is created. It holds only shadow
// credentials.
type Access struct {
	Repository string `json:"repository,omitempty"` // an independent clone
	Driver     string `json:"database_driver,omitempty"`
	Database   string `json:"database,omitempty"`
}

// errNoDigest is for a value without a canonical form. There is no fallback:
// other bytes could not be reproduced elsewhere, or two values would share them.
var errNoDigest = fmt.Errorf("%w: a value has no canonical JSON form, so it cannot be signed", ErrInvalid)

// digest hashes the RFC 8785 form of v. It fails for invalid UTF-8, for
// integers that a double cannot hold and for keys that differ only in case.
func digest(domain string, v any) (string, error) {
	if !validText(reflect.ValueOf(v)) { // encoding/json would replace the bytes
		return "", fmt.Errorf("%w: invalid UTF-8", errNoDigest)
	}
	raw, err := canonjson.JCSValue(v)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errNoDigest, err)
	}
	h := sha256.Sum256(append([]byte(domain+"\x00"), raw...))
	return hex.EncodeToString(h[:]), nil
}

// validText reports whether every string in v is valid UTF-8.
func validText(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String:
		return utf8.ValidString(v.String())
	case reflect.Pointer, reflect.Interface:
		return v.IsNil() || validText(v.Elem())
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() && !validText(v.Field(i)) {
				return false
			}
		}
	case reflect.Map:
		for it := v.MapRange(); it.Next(); {
			if !validText(it.Key()) || !validText(it.Value()) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return utf8.Valid(v.Bytes()) // raw JSON
		}
		for i := range v.Len() {
			if !validText(v.Index(i)) {
				return false
			}
		}
	}
	return true
}

// matches reports whether v has the digest want. A value without a digest
// matches nothing.
func matches(want, domain string, v any) bool {
	got, err := digest(domain, v)
	return err == nil && got == want
}

const (
	witnessSchema = "seigo.shadow-witness.v1"
	// ReceiptSchema marks the receipt of a promotion.
	ReceiptSchema = "seigo.shadow-promotion-receipt.v1"
)

// signWith signs a digest. It takes digest's results, and passes its error on.
func signWith(key crypto.Signer, digestHex string, err error) (string, error) {
	if err != nil {
		return "", err
	}
	raw, err := hex.DecodeString(digestHex)
	if err != nil || len(raw) != sha256.Size {
		return "", errNoDigest
	}
	sig, err := proof.SignEd25519(key, raw)
	return base64.StdEncoding.EncodeToString(sig), err
}

func checkSignature(pub ed25519.PublicKey, digestHex, sig string) bool {
	raw, err1 := hex.DecodeString(digestHex)
	b, err2 := base64.StdEncoding.Strict().DecodeString(sig)
	return err1 == nil && err2 == nil && len(raw) == sha256.Size && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, raw, b)
}

// Digest names the witness. It fails when a field has no canonical form.
func (w Witness) Digest() (string, error) {
	w.Signature = ""
	return digest(witnessSchema, w)
}

// Verify checks the signature with a key the caller already trusts.
func (w Witness) Verify(pub ed25519.PublicKey) error {
	d, err := w.Digest()
	if err != nil || w.Schema != witnessSchema || !checkSignature(pub, d, w.Signature) {
		return ErrWitness
	}
	return nil
}

// Digest names the receipt.
func (r Receipt) Digest() (string, error) {
	r.Signature = ""
	return digest(ReceiptSchema, r)
}

// Verify checks the signature with a key the caller already trusts.
func (r Receipt) Verify(pub ed25519.PublicKey) error {
	d, err := r.Digest()
	if err != nil || r.Schema != ReceiptSchema || !checkSignature(pub, d, r.Signature) {
		return errors.New("shadow: invalid promotion receipt")
	}
	return nil
}

// CheckReceipt verifies the session's receipt and witness with a trusted key,
// that both are about this session, and that the session's own fields say the
// same as they do. Of last_verification only the replay, the worker's attestation
// and the isolation of the copy are compared, and the events are not.
func (s *Session) CheckReceipt(pub ed25519.PublicKey) error {
	r, w := s.Receipt, s.Witness
	if r == nil || w == nil {
		return errors.New("shadow: the session has no receipt or no witness")
	}
	if err := errors.Join(r.Verify(pub), w.Verify(pub)); err != nil {
		return err
	}
	witness, err := w.Digest()
	if err != nil {
		return err
	}
	if r.SessionID != s.ID || r.App != s.App || r.Tenant != s.Tenant || r.WitnessDigest != witness ||
		w.SessionID != s.ID || w.App != s.App || w.Tenant != s.Tenant {
		return errors.New("shadow: the receipt or the witness belongs to another session")
	}
	same := func(a, b any) bool {
		want, err := digest("", b)
		return err == nil && matches(want, "", a)
	}
	results := func(r []CallResult) []CallResult { return append([]CallResult{}, r...) }
	commit, changes := "", w.ChangesDigest
	if r.Code != nil {
		commit = r.Code.Commit
		if r.Code.CombinedTree != w.CombinedTree || r.Code.BaseSHA != w.BaseSHA || r.Code.TargetRef != w.TargetRef {
			return errors.New("shadow: the receipt names other code than the witness")
		}
	}
	if r.Database != nil {
		changes = r.Database.ChangesDigest
	}
	if err := r.checkSettled(s); err != nil {
		return err
	}
	state := StatePartial
	if r.Complete {
		state = StatePromoted
	}
	switch {
	case s.CreatedBy != w.CreatedBy, s.CreatedBy != r.CreatedBy:
		return errors.New("shadow: the session names another author than the receipt")
	case !isChanges(w.ChangesDigest, s.Changes), changes != w.ChangesDigest, w.DatabaseSkipped != "" && len(s.Changes) > 0:
		return errors.New("shadow: the session lists other database changes than were verified")
	case !isIntents(w.IntentsDigest, s.Intents):
		return errors.New("shadow: the session lists other API calls than were verified")
	case !same(results(s.Results), results(r.API)):
		return errors.New("shadow: the session lists other API results than the receipt")
	case s.State != state, s.Steward != r.Steward, s.Commit != commit, s.Surfaces != w.Surfaces, !same(s.Destinations, w.Destinations):
		return errors.New("shadow: the session differs from its receipt or witness")
	}
	if !same(s.Masking, w.AgentMasking) {
		return errors.New("shadow: the session shows another masking of the agent's copy than the witness")
	}
	if !slices.Equal(s.OpenDatabases, w.AgentOpenDatabases) {
		return errors.New("shadow: the session shows other open databases for the agent's copy than the witness")
	}
	if w.Surfaces.Database && w.DatabaseSkipped == "" { // a copy was verified
		shown := []BranchBase{s.base()}
		if s.Report != nil && s.Report.DatabaseCopy != nil && s.Report.DatabaseCopy.Base != nil {
			shown = append(shown, *s.Report.DatabaseCopy.Base)
		}
		for _, b := range shown {
			if b.Isolation != w.DatabaseIsolation || !slices.Equal(b.OpenDatabases, w.OpenDatabases) {
				return errors.New("shadow: the session shows another isolation of the verified copy, or other open databases, than the witness")
			}
		}
	}
	for name, want := range r.Evidence {
		if got, err := s.Evidence[name].Digest(); err != nil || got != want {
			return fmt.Errorf("shadow: the session holds other evidence %q than was promoted", name)
		}
	}
	if rep := s.replayReport(); rep != nil && (!rep.is(w.ReplayDigest) || rep.Digest != w.ReplayDigest) || rep == nil && w.ReplayDigest != "" {
		return errors.New("shadow: the session shows another replay than was verified")
	}
	if w.Worker != nil && (s.Report == nil || s.Report.Attestation == nil || !s.Report.Attestation.is(w.Worker.Attestation)) {
		return errors.New("shadow: the session shows another worker attestation than was verified")
	}
	return nil
}

func (s *Session) replayReport() *ReplayReport {
	if s.Report == nil {
		return nil
	}
	return s.Report.Replay
}

// DatabaseDiff compares the shadow before and after the changes.
type DatabaseDiff struct {
	SchemaAdded   []string             `json:"schema_added,omitempty"`
	SchemaRemoved []string             `json:"schema_removed,omitempty"`
	Tables        map[string]TableDiff `json:"tables,omitempty"` // changed tables only
	Destructive   []string             `json:"destructive,omitempty"`
}

type TableDiff struct {
	RowsBefore int64 `json:"rows_before"`
	RowsAfter  int64 `json:"rows_after"`
}

// diffStates lists what changed. Destructive holds removed tables, columns and
// rows that allow does not cover, and those that were replaced by others of the
// same name: the name stays, and what production held in them is gone. An
// UPDATE that overwrites values shows only as a changed table: invariants are
// the guard for that.
func diffStates(before, after dbState, e effects, allow []string) *DatabaseDiff {
	d := &DatabaseDiff{Tables: map[string]TableDiff{}}
	for _, l := range after.Schema {
		if !slices.Contains(before.Schema, l) {
			d.SchemaAdded = append(d.SchemaAdded, l)
		}
	}
	for _, l := range before.Schema {
		if !slices.Contains(after.Schema, l) {
			d.SchemaRemoved = append(d.SchemaRemoved, l)
		}
	}
	destroy := func(table, what string) {
		if !slices.ContainsFunc(allow, func(a string) bool { return sameTable(a, table) }) {
			d.Destructive = append(d.Destructive, what+" "+table)
		}
	}
	for name, b := range before.Tables {
		a, ok := after.Tables[name]
		if !ok {
			destroy(name, "drops table")
			d.Tables[name] = TableDiff{RowsBefore: b.Rows}
			continue
		}
		replaced := a.id != b.id
		if replaced {
			destroy(name, "replaces table")
		}
		rebuilt := slices.ContainsFunc(e.rebuilt, func(t string) bool { return sameTable(t, name) })
		for _, col := range b.Columns {
			switch lost := b.values[col] - a.values[col]; {
			case !slices.Contains(a.Columns, col):
				destroy(name, "drops column "+col+" of")
			case !replaced && a.attnums[col] != b.attnums[col]:
				destroy(name, "drops column "+col+" and adds a new one of that name to")
			case lost > 0 && (rebuilt || a.types[col] != b.types[col]):
				destroy(name, fmt.Sprintf("loses %d values of column %s of", lost, col))
			}
		}
		for _, part := range b.parts {
			if !slices.Contains(a.parts, part) {
				_, child, _ := strings.Cut(part, " ")
				destroy(name, "drops or detaches partition "+child+" of")
			}
		}
		if a.Rows < b.Rows {
			destroy(name, "loses rows of")
		}
		if a.Rows != b.Rows || a.Content != b.Content {
			d.Tables[name] = TableDiff{RowsBefore: b.Rows, RowsAfter: a.Rows}
		}
	}
	for name, a := range after.Tables {
		if _, ok := before.Tables[name]; !ok {
			d.Tables[name] = TableDiff{RowsAfter: a.Rows}
		}
	}
	for name := range e.deleted { // even if other statements added rows back
		destroy(name, "deletes rows from")
	}
	for _, c := range e.dropped { // the column may be there again, and empty
		destroy(c[0], "drops column "+c[1]+" of")
	}
	slices.Sort(d.Destructive)
	d.Destructive = slices.Compact(d.Destructive)
	return d
}
