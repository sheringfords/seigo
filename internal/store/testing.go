package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// errNotATest is what OpenTestCopy returns in a program that is no test.
var errNotATest = errors.New("OpenTestCopy works only in a test binary")

// migratedTemplate returns the file of an empty database that this program
// migrated. It is made once per process, so it always has the current schema.
var migratedTemplate = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "seigo-template-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	st, err := Open(dir)
	if err != nil {
		return nil, err
	}
	if err := st.Close(); err != nil { // folds the WAL into the file
		return nil, err
	}
	return os.ReadFile(filepath.Join(dir, DBFilename))
})

// OpenTestCopy is Open for tests of what is built on the store. A new database
// starts as a copy of a migrated one and is not synced to the disk
// (synchronous=OFF). A crash of the operating system can damage it, so tests of
// crashes, the WAL, corruption, migrations and upgrades use Open.
//
// No other program can use it: outside of a test binary it returns an error and
// touches nothing.
func OpenTestCopy(stateDir string) (*Store, error) {
	if !testing.Testing() {
		return nil, errNotATest
	}
	template, err := migratedTemplate()
	if err != nil {
		return nil, fmt.Errorf("make the template: %w", err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(stateDir, DBFilename), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("copy the template: %w", err) // an existing database is for Open
	}
	_, err = f.Write(template)
	if err := errors.Join(err, f.Close()); err != nil {
		return nil, fmt.Errorf("copy the template: %w", err)
	}
	return openSQLite(stateDir, "OFF", false)
}
