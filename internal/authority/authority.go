// Package authority numbers the lives of one Seigo store. Leases and approval
// tokens are signed, so they stay valid outside the database, while what was
// spent of them is only inside it. A database that is restored from a backup
// forgets what was spent, and a spent token would work again.
//
// Every lease and approval token therefore names the incarnation that issued
// it, and is good for that incarnation only. seigo serve begins a new one when
// it starts, and when it leads the store after another server did. An
// incarnation is larger than the one before and not below the current time in
// milliseconds, so that a restored database does not number again what it has
// forgotten.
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
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/store"
)

// ErrRewound is returned when the database is older than something that is known
// about it.
var ErrRewound = errors.New("the database is older than its authority checkpoint")

const (
	rowName       = "authority" // in leader_leases, or a key of kvNamespace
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
	Mark        uint64 `json:"mark"`
	UpdatedAt   string `json:"updated_at"`
}

// Authority reads and advances the incarnation of a store.
type Authority struct {
	be   store.Backend
	now  func() time.Time
	path string // of the checkpoint; "": none

	mu       sync.Mutex
	seen     uint64 // the largest incarnation read or begun
	own      uint64 // the last one that this process began
	mark     uint64 // the last one that this process wrote
	markedAt time.Time
	epoch    uint64 // the leadership that was reported to Lead last
	entered  bool   // that leadership has not been compared with the store yet
	gap      bool   // somebody else may have led before it
	rewound  bool
	unsaved  bool // the checkpoint file is behind mark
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
	a.mu.Lock()
	defer a.mu.Unlock()
	n, err := a.current(ctx)
	if err == nil && a.unsaved {
		err = a.write() // not left to the leader, which may be another server
	}
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (a *Authority) current(ctx context.Context) (uint64, error) {
	if a.rewound {
		return 0, ErrRewound
	}
	n, err := a.read(ctx)
	if err != nil {
		return 0, err
	}
	if n < a.seen {
		a.rewound = true
		return 0, fmt.Errorf("%w: incarnation %d after %d", ErrRewound, n, a.seen)
	}
	a.seen = n
	return n, nil
}

func (a *Authority) read(ctx context.Context) (uint64, error) {
	if rel, ok := a.be.(store.RelationalStore); ok {
		row, exists, err := rel.GetLeaderLease(ctx, rowName)
		if err != nil || !exists {
			return 0, err
		}
		return row.AuthorityIncarnation, nil
	}
	return a.readKV(ctx, rowName)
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

// raise sets a number in the KV store to at least floor and above what it is.
func (a *Authority) raise(ctx context.Context, key string, floor uint64) (uint64, error) {
	var next uint64
	err := a.be.UpdateKV(ctx, kvNamespace, key, func(cur []byte, exists bool) ([]byte, error) {
		next = floor
		if exists {
			n, err := strconv.ParseUint(string(cur), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("corrupt authority %s: %w", key, err)
			}
			next = max(next, n+1)
		}
		return strconv.AppendUint(nil, next, 10), nil
	})
	return next, err
}

// begin starts a new incarnation.
func (a *Authority) begin(ctx context.Context) error {
	var n uint64
	var err error
	now := a.now()
	if rel, ok := a.be.(store.RelationalStore); ok {
		n, err = rel.BumpLeaderAuthorityIncarnation(ctx, rowName, now)
	} else {
		n, err = a.raise(ctx, rowName, uint64(max(1, now.UnixMilli())))
	}
	if err != nil {
		return fmt.Errorf("begin an authority incarnation: %w", err)
	}
	if n <= a.seen {
		a.rewound = true
		return fmt.Errorf("%w: a new incarnation is %d after %d", ErrRewound, n, a.seen)
	}
	a.seen, a.own = n, n
	return nil
}

// Start compares the store with its checkpoint, begins a new incarnation and
// writes it to the checkpoint. It returns ErrRewound, and changes nothing, when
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
	n, err := a.read(ctx)
	if err != nil {
		return err
	}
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
	case n < known.Incarnation || a.mark < known.Mark:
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
	a.seen = n
	if known != nil {
		a.seen = max(n, known.Incarnation)
	}
	if err := a.begin(ctx); err != nil {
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
	if a.own == 0 {
		return nil // not started: nothing here issues under an incarnation
	}
	// Noted before anything can fail, or the next epoch would look like a gap.
	if epoch != a.epoch {
		a.gap = a.gap || a.epoch != 0 && epoch != a.epoch+1
		a.epoch, a.entered = epoch, true
	}
	n, err := a.current(ctx)
	if err != nil {
		return err
	}
	if a.entered {
		if a.gap || n != a.own {
			if err := a.begin(ctx); err != nil {
				return err
			}
		}
		a.entered, a.gap = false, false
		a.markedAt = time.Time{} // compare the mark now
	}
	if a.path == "" || !a.unsaved && a.now().Sub(a.markedAt) < markInterval {
		return nil
	}
	mark, err := a.readKV(ctx, markKey)
	if err != nil {
		return err
	}
	if mark < a.mark {
		a.rewound = true
		return fmt.Errorf("%w: mark %d after %d", ErrRewound, mark, a.mark)
	}
	if a.unsaved {
		return a.write()
	}
	return a.save(ctx)
}

// save raises the mark in the database and then writes the checkpoint. A crash
// in between leaves the checkpoint behind, which is harmless.
func (a *Authority) save(ctx context.Context) error {
	if a.path == "" {
		return nil
	}
	mark, err := a.raise(ctx, markKey, a.mark+1)
	if err != nil {
		return err
	}
	a.mark, a.unsaved = mark, true
	return a.write()
}

// write puts what is known into the checkpoint.
func (a *Authority) write() error {
	now := a.now()
	raw, err := json.Marshal(Checkpoint{Schema: fileSchema, Incarnation: a.seen, Mark: a.mark, UpdatedAt: now.UTC().Format(time.RFC3339)})
	if err != nil {
		return err
	}
	if err := writeFile(a.path, append(raw, '\n')); err != nil {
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

func writeFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".authority-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(raw)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
