// Package authority numbers the lives of one Seigo store. Leases and approval
// tokens are signed, so they stay valid outside the database, while what was
// spent of them is only inside it. A database that is restored from a backup
// forgets what was spent, and a spent token would work again.
//
// Every lease and approval token therefore names the incarnation that issued
// it, and is good for that incarnation only. seigo serve begins a new one when
// it starts, unless it can show that the store is as a clean stop left it (see
// fleet.go), and when it leads the store after another server did. An
// incarnation is larger than the one before and not below the current time in
// milliseconds, so that a restored database does not number again what it has
// forgotten. A server whose clock is behind could still do so. Each incarnation
// therefore has a random nonce too, and is another one if that differs.
//
// The number is in the same database, so by itself it cannot show that the
// database went back. For that the operator keeps a checkpoint outside of it: a
// file with the last incarnation and a mark that the leader raises about once a
// minute. A database that is behind its checkpoint is refused. The checkpoint is
// also the only thing that shows when a database went back under a running
// server, as when a standby is promoted without the last transactions.
package authority

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/atomicfile"
	"github.com/sheringfords/seigo/internal/store"
)

// ErrRewound is returned when the database is older than something that is known
// about it.
var ErrRewound = errors.New("the database is older than its authority checkpoint")

const (
	rowName       = store.AuthorityLease // in leader_leases, or a key of kvNamespace
	kvNamespace   = "authority"
	markKey       = "mark"
	fileSchema    = "seigo.authority-checkpoint.v1"
	markInterval  = time.Minute
	maxCheckpoint = 4096
)

// Checkpoint is the content of the file outside the database.
type Checkpoint struct {
	Schema      string `json:"schema"`
	Incarnation uint64 `json:"incarnation"`
	Nonce       string `json:"nonce,omitempty"`
	Mark        uint64 `json:"mark"`
	// Server is the name of the server that keeps this file.
	Server string `json:"server,omitempty"`
	// Stopped is there after a clean stop, until the next start.
	Stopped   string `json:"stopped,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

// life is the incarnation of the checkpoint. A checkpoint of an older version has
// no nonce, and then the one of the store counts as right.
func (c *Checkpoint) life(of store.Life) store.Life {
	if c.Nonce == "" {
		return store.Life{Number: c.Incarnation, Nonce: of.Nonce}
	}
	return store.Life{Number: c.Incarnation, Nonce: c.Nonce}
}

// Authority reads and advances the incarnation of a store.
type Authority struct {
	be   store.Backend
	now  func() time.Time
	path string // of the checkpoint; "": none
	// Rotate makes Start begin a new incarnation whatever the last stop was like.
	Rotate bool

	mu       sync.Mutex
	seen     store.Life // the largest incarnation read or begun
	own      store.Life // the last one that this process began
	mark     uint64     // the last one that this process wrote
	markedAt time.Time
	epoch    uint64 // the leadership that was reported to Lead last
	entered  bool   // that leadership has not been compared with the store yet
	gap      bool   // somebody else may have led before it
	rewound  bool
	unsaved  bool // the checkpoint file is behind mark
	id       string
	kept     bool   // own was begun by another server or an earlier start
	why      string // of the new incarnation that Start began
	stopped  bool
}

// New returns the Authority of be. path is the checkpoint file, or "".
func New(be store.Backend, path string, now func() time.Time) *Authority {
	if now == nil {
		now = time.Now
	}
	return &Authority{be: be, path: path, now: now}
}

// Current returns the incarnation in force. It is 0 for a store that no server
// has started on. A store that is behind what this process has seen is
// ErrRewound, for good. While the checkpoint cannot be written there is no
// incarnation to go by: what is spent now would be missing from it.
func (a *Authority) Current(ctx context.Context) (uint64, error) {
	l, err := a.Life(ctx)
	return l.Number, err
}

// Life is Current with the nonce. What is issued carries both.
func (a *Authority) Life(ctx context.Context) (store.Life, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, err := a.current(ctx)
	switch {
	case err != nil:
	case a.own.Number != 0:
		l, err = a.enter(ctx, l, false)
	default:
		// A command, and no server. After a clean stop nothing may be spent, because
		// the next start relies on that.
		var f fleet
		if f, err = a.readFleet(ctx); err == nil && f.Stopped != "" {
			err = ErrStopped
		}
	}
	if err == nil && a.unsaved {
		err = a.write() // not left to the leader, which may be another server
	}
	if err != nil {
		return store.Life{}, err
	}
	return l, nil
}

// Started returns the incarnation after Start, and why it is a new one. The reason
// is empty if it was kept.
func (a *Authority) Started() (life store.Life, why string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.own, a.why
}

// enter makes sure that the other servers know of this one before anything is
// issued or spent in l. It returns the incarnation in force after that.
func (a *Authority) enter(ctx context.Context, l store.Life, lead bool) (store.Life, error) {
	f, err := a.readFleet(ctx)
	if err == nil {
		err = a.present(ctx, f, lead)
	}
	if errors.Is(err, errStopWord) {
		if err = a.begin(ctx, false); err == nil {
			l = a.own
			err = a.present(ctx, fleet{}, lead)
		}
	}
	return l, err
}

func (a *Authority) current(ctx context.Context) (store.Life, error) {
	if a.stopped {
		return store.Life{}, ErrStopped
	}
	if a.rewound {
		return store.Life{}, ErrRewound
	}
	l, err := a.read(ctx)
	if err != nil {
		return store.Life{}, err
	}
	if behind(l, a.seen) {
		a.rewound = true
		return store.Life{}, fmt.Errorf("%w: incarnation %s after %s", ErrRewound, l, a.seen)
	}
	a.seen = l
	return l, nil
}

// behind reports that a store in life l is not one that was in life seen before:
// its number is lower, or the number was given twice.
func behind(l, seen store.Life) bool {
	return l.Number < seen.Number || l.Number == seen.Number && l.Nonce != seen.Nonce
}

func (a *Authority) read(ctx context.Context) (store.Life, error) {
	if _, ok := a.be.(store.RelationalStore); ok {
		return a.be.Life(ctx)
	}
	raw, exists, err := a.be.GetKV(ctx, kvNamespace, rowName)
	if err != nil || !exists {
		return store.Life{}, err
	}
	return parseLife(raw)
}

func parseLife(raw []byte) (l store.Life, err error) {
	number, nonce, _ := strings.Cut(string(raw), "-")
	if l.Number, err = strconv.ParseUint(number, 10, 64); err != nil {
		return l, fmt.Errorf("corrupt authority %s: %w", rowName, err)
	}
	l.Nonce = nonce
	return l, nil
}

func (a *Authority) readKV(ctx context.Context, key string) (uint64, error) {
	raw, exists, err := a.be.GetKV(ctx, kvNamespace, key)
	if err != nil || !exists {
		return 0, err
	}
	n, err := strconv.ParseUint(string(raw), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("corrupt authority %s: %w", key, err)
	}
	return n, nil
}

// raise sets the mark to at least floor and above what it is.
func (a *Authority) raise(ctx context.Context, floor uint64) (uint64, error) {
	var next uint64
	err := a.be.UpdateKV(ctx, kvNamespace, markKey, func(cur []byte, exists bool) ([]byte, error) {
		next = floor
		if exists {
			n, err := strconv.ParseUint(string(cur), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("corrupt authority %s: %w", markKey, err)
			}
			next = max(next, n+1)
		}
		return strconv.AppendUint(nil, next, 10), nil
	})
	return next, err
}

// beginKV is BeginLife for a backend without tables of its own.
func (a *Authority) beginKV(ctx context.Context, now time.Time) (l store.Life, err error) {
	nonce, err := store.NewLifeNonce()
	if err != nil {
		return l, err
	}
	err = a.be.UpdateKV(ctx, kvNamespace, rowName, func(cur []byte, exists bool) ([]byte, error) {
		l = store.Life{Number: uint64(max(1, now.UnixMilli())), Nonce: nonce}
		if exists {
			old, err := parseLife(cur)
			if err != nil {
				return nil, err
			}
			l.Number = max(l.Number, old.Number+1)
		}
		return []byte(l.String()), nil
	})
	return l, err
}

// begin starts a new incarnation. alone is for a start: whoever else is on the list
// may be gone for good, and puts itself on it again if not. The list comes first, or
// a server that was taken off it could issue in the new incarnation.
func (a *Authority) begin(ctx context.Context, alone bool) error {
	err := a.updateFleet(ctx, func(f *fleet) error {
		if alone {
			*f = fleet{Servers: map[string]bool{}}
		}
		f.Stopped = ""
		f.Servers[a.id] = true
		return nil
	})
	if err != nil {
		return err
	}
	var l store.Life
	now := a.now()
	if rel, ok := a.be.(store.RelationalStore); ok {
		l, err = rel.BeginLife(ctx, rowName, now)
	} else {
		l, err = a.beginKV(ctx, now)
	}
	if err != nil {
		return fmt.Errorf("begin an authority incarnation: %w", err)
	}
	if l.Number <= a.seen.Number {
		a.rewound = true
		return fmt.Errorf("%w: a new incarnation is %s after %s", ErrRewound, l, a.seen)
	}
	a.seen, a.own, a.kept = l, l, false
	return nil
}

// Start compares the store with its checkpoint, begins a new incarnation, or keeps
// the one that a clean stop left, and writes it to the checkpoint. It returns ErrRewound, and changes nothing, when
// the store is behind, or was used with a checkpoint that is gone. accept is the
// operator's answer to that: the incarnation that the error names. It is good for
// this one start, because the next incarnation is another one.
func (a *Authority) Start(ctx context.Context, accept uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.path == "" && accept != 0 {
		return errors.New("--accept-restored-database needs an --authority-checkpoint")
	}
	known, err := a.load()
	if err != nil {
		return err
	}
	a.stopped = false
	if known != nil {
		a.id = known.Server
	}
	if a.id == "" {
		if a.id, err = store.NewLifeNonce(); err != nil {
			return err
		}
	}
	life, err := a.read(ctx)
	if err != nil {
		return err
	}
	n := life.Number
	a.mark, err = a.readKV(ctx, markKey)
	if err != nil {
		return err
	}
	switch {
	case a.path == "":
	case known == nil && a.mark > 0 && accept != n:
		return fmt.Errorf("the database was used with an authority checkpoint, but there is none at %s. Put it back. If it is lost, make sure that the database was not restored from a backup, and then start once with --accept-restored-database %d", a.path, n)
	case known == nil && a.mark == 0 && accept != 0:
		return fmt.Errorf("--accept-restored-database was given, but there is no authority checkpoint at %s and the database was never used with one; remove the flag", a.path)
	case known == nil:
	case behind(life, known.life(life)) || a.mark < known.Mark:
		if accept != known.Incarnation {
			return fmt.Errorf("%w (%s): it has incarnation %d and mark %d, the checkpoint has %d and %d. It was restored from a backup, or it is another database. "+
				"What happened after the backup is unknown to it: calls that were made can be made again under their old keys, and budgets, revocations and quarantines are as they were. "+
				"Settle that first, and then start once with --accept-restored-database %d",
				ErrRewound, a.path, n, a.mark, known.Incarnation, known.Mark, known.Incarnation)
		}
		a.mark = max(a.mark, known.Mark)
	case accept != 0:
		return errors.New("--accept-restored-database was given, but the database is not behind its authority checkpoint; remove the flag")
	}
	a.seen = life
	if known != nil && known.Incarnation > n {
		a.seen = known.life(life)
	}
	kept := false
	switch {
	case accept != 0:
		a.why = "the database was restored"
	case a.Rotate:
		a.why = "--rotate-incarnation"
	default:
		if kept, a.why, err = a.resume(ctx, known, life); err != nil {
			return err
		}
	}
	if kept {
		// Read again: the leader that answered may have begun one meanwhile.
		if life, err = a.current(ctx); err != nil {
			return err
		}
		a.own, a.kept = life, true
	} else if err := a.begin(ctx, true); err != nil {
		return err
	}
	return a.save(ctx)
}

// Lead is called by the leader of the store before it works, with the epoch of
// its leadership. A new incarnation begins if another server's is in force, or if
// another server may have led since this one did. An epoch follows directly on the
// last one of this process if nobody else led in between. That happens after every
// sweep that fails, and must not end the leases of all servers.
func (a *Authority) Lead(ctx context.Context, epoch uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.own.Number == 0 {
		return nil // not started: nothing here issues under an incarnation
	}
	// Noted before anything can fail, or the next epoch would look like a gap.
	if epoch != a.epoch {
		a.gap = a.gap || a.epoch != 0 && epoch != a.epoch+1
		a.epoch, a.entered = epoch, true
	}
	life, err := a.current(ctx)
	if err != nil {
		return err
	}
	servers, err := a.readFleet(ctx)
	if err != nil {
		return err
	}
	if a.entered {
		// In an incarnation that was kept, the last leader must have stopped cleanly.
		crashed := a.kept && servers.Leader != "" && servers.Leader != a.id
		if a.gap || life != a.own || crashed {
			if err := a.begin(ctx, false); err != nil {
				return err
			}
			life = a.own
		}
		a.entered, a.gap = false, false
		a.markedAt = time.Time{} // compare the mark now
	}
	if _, err := a.enter(ctx, life, true); err != nil {
		return err
	}
	asked := len(servers.Asking) > 0
	if a.path == "" || !asked && !a.unsaved && a.now().Sub(a.markedAt) < markInterval {
		return nil
	}
	if err := a.level(ctx); err != nil {
		return err
	}
	if a.unsaved {
		err = a.write()
	} else {
		err = a.save(ctx)
	}
	if err != nil || !asked {
		return err
	}
	return a.admit(ctx)
}

// level reports ErrRewound if the mark in the database is behind the last one that
// this process wrote.
func (a *Authority) level(ctx context.Context) error {
	mark, err := a.readKV(ctx, markKey)
	if err != nil {
		return err
	}
	if mark < a.mark {
		a.rewound = true
		return fmt.Errorf("%w: mark %d after %d", ErrRewound, mark, a.mark)
	}
	return nil
}

// save raises the mark in the database and then writes the checkpoint. A crash
// in between leaves the checkpoint behind, which is harmless.
func (a *Authority) save(ctx context.Context) error {
	if a.path == "" {
		return nil
	}
	mark, err := a.raise(ctx, a.mark+1)
	if err != nil {
		return err
	}
	a.mark, a.unsaved = mark, true
	return a.write()
}

// write puts what is known into the checkpoint.
func (a *Authority) write() error { return a.writeStopped("") }

func (a *Authority) writeStopped(word string) error {
	now := a.now()
	raw, err := json.Marshal(Checkpoint{Schema: fileSchema, Incarnation: a.seen.Number, Nonce: a.seen.Nonce, Mark: a.mark, Server: a.id, Stopped: word, UpdatedAt: now.UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	if err := atomicfile.Write(a.path, append(raw, '\n'), 0o600); err != nil {
		return fmt.Errorf("write the authority checkpoint: %w", err)
	}
	a.unsaved, a.markedAt = false, now
	return nil
}

func (a *Authority) load() (*Checkpoint, error) {
	if a.path == "" {
		return nil, nil
	}
	info, err := os.Stat(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxCheckpoint {
		return nil, fmt.Errorf("%s is not an authority checkpoint", a.path)
	}
	raw, err := os.ReadFile(a.path)
	if err != nil {
		return nil, err
	}
	var c Checkpoint
	if err := json.Unmarshal(raw, &c); err != nil || c.Schema != fileSchema || c.Incarnation == 0 {
		return nil, fmt.Errorf("%s is not an authority checkpoint", a.path)
	}
	return &c, nil
}
