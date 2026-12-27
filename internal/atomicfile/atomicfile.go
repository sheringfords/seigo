// Package atomicfile replaces and creates small state files so that a crash or a
// power loss leaves either the old content or the new one, never half of it.
// It imports nothing else of Seigo.
package atomicfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Write puts data at path in one step and replaces what is there: a temporary
// file in the same directory is written and synced, renamed over path, and the
// directory is synced so that the new name survives as well.
func Write(path string, data []byte, perm fs.FileMode) error {
	return commit(path, data, perm, os.Rename)
}

// Create does what Write does, but never replaces a file: if path exists, the
// error is fs.ErrExist and path is unchanged. Of several processes that create
// the same file, one succeeds, and the others then read a complete file.
func Create(path string, data []byte, perm fs.FileMode) error {
	return commit(path, data, perm, os.Link)
}

func commit(path string, data []byte, perm fs.FileMode, publish func(tmp, path string) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	// After a rename the temporary name is gone, and after a link it has to go.
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(data)
	if err = errors.Join(err, f.Chmod(perm), f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := publish(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}
