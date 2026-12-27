package atomicfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func only(t *testing.T, dir string, names ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != len(names) {
		t.Fatalf("want only %v, got %v %v", names, entries, err)
	}
	for i, e := range entries {
		if e.Name() != names[i] {
			t.Fatalf("want only %v, got %v", names, entries)
		}
	}
}

func content(t *testing.T, path, want string, perm fs.FileMode) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != want {
		t.Fatalf("%s: %q %v, want %q", path, b, err, want)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != perm {
		t.Fatalf("%s: mode %v %v, want %v", path, info.Mode(), err, perm)
	}
}

func TestWriteReplacesAndCreateDoesNot(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	for _, v := range []string{"one", "two"} {
		if err := Write(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		content(t, path, v, 0o600)
	}
	if err := Create(path, []byte("three"), 0o644); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("Create over a file: %v", err)
	}
	content(t, path, "two", 0o600)
	only(t, dir, "state.json")
	fresh := filepath.Join(dir, "a.pub")
	if err := Create(fresh, []byte("four"), 0o644); err != nil {
		t.Fatal(err)
	}
	content(t, fresh, "four", 0o644)
	only(t, dir, "a.pub", "state.json")
}

// A failure before the new name exists leaves the old file and no litter.
func TestFailedWriteKeepsTheOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	if err := Write(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("disk full")
	if err := commit(path, []byte("new"), 0o600, func(string, string) error { return fail }); !errors.Is(err, fail) {
		t.Fatalf("got %v", err)
	}
	content(t, path, "old", 0o600)
	only(t, dir, "state.json")
	if err := Write(filepath.Join(dir, "missing", "x"), nil, 0o600); err == nil {
		t.Fatal("a missing directory is not an error")
	}
}

func TestConcurrentCreateHasOneWinner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	var wg sync.WaitGroup
	won := make(chan string, 16)
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := string(rune('a' + i))
			switch err := Create(path, []byte(v), 0o600); {
			case err == nil:
				won <- v
			case !errors.Is(err, fs.ErrExist):
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	close(won)
	if len(won) != 1 {
		t.Fatalf("%d winners", len(won))
	}
	content(t, path, <-won, 0o600)
}
