package store

import (
	"errors"
	"fmt"
	"net/url"
)

// What SQLite is asked to do about crashes, and what this store does when the
// disk does not do it. docs/operations.md has the contract for operators.
//
// A commit returns after SQLite has synced the write-ahead log
// (synchronous=FULL). On Linux that is fsync or fdatasync, which returns after
// the drive has flushed its cache. On macOS fsync only hands the data to the
// drive, which may keep it in its cache, so fullfsync=ON makes SQLite call
// fcntl(F_FULLFSYNC), for the log and for checkpoints. Other systems ignore the
// setting. If a file system does not know F_FULLFSYNC, SQLite falls back to
// fsync and does not say so.

// writerPragmas are the settings of the connection that writes. They belong to
// the connection and not to the file, so they are in the DSN: database/sql
// replaces a connection without asking, and SQLite's own defaults are no
// foreign keys, no wait for a lock and no F_FULLFSYNC.
func writerPragmas(synchronous string) []string {
	return []string{"busy_timeout(15000)", "synchronous(" + synchronous + ")", "fullfsync(1)", "foreign_keys(1)"}
}

func sqliteDSN(path string, pragmas ...string) string {
	return path + "?" + url.Values{"_pragma": pragmas}.Encode()
}

// ErrPoisoned is returned by every write, and by Ping, after a sync of the
// database failed.
var ErrPoisoned = errors.New("store: a sync to disk failed, so this process must not use the database any more; restart it")

// SQLite's codes for a sync that failed: of a file, and of a directory.
const (
	sqliteIOErrFsync    = 10 | 4<<8
	sqliteIOErrDirFsync = 10 | 5<<8
)

func isSyncFailure(err error) bool {
	var coded interface{ Code() int }
	return errors.As(err, &coded) && (coded.Code() == sqliteIOErrFsync || coded.Code() == sqliteIOErrDirFsync)
}

// poison ends the use of the database when err says that a sync failed. The
// kernel reports such an error once and may then drop the pages that it could
// not write, or mark them clean, so the next sync can succeed although the data
// is not on the disk. Only a new process that reads the log back from the disk
// knows what is there. It returns err, with ErrPoisoned if that is the reason.
//
// The writing connection stays open on purpose: closing the last one would run a
// checkpoint, which is one more write and sync of the same files.
func (s *Store) poison(err error) error {
	if !isSyncFailure(err) {
		return err
	}
	s.poisonOnce.Do(func() {
		close(s.poisoned)
		_ = s.rdb.Close() // reads could show what is not on the disk
	})
	return fmt.Errorf("%w (%w)", ErrPoisoned, err)
}

// Poisoned is closed when a sync of the database has failed. The program should
// stop then.
func (s *Store) Poisoned() <-chan struct{} { return s.poisoned }

func (s *Store) usable() error {
	select {
	case <-s.poisoned:
		return ErrPoisoned
	default:
		return nil
	}
}
