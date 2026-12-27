package testpaths

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"reflect"
	"slices"
)

// Scan describes the content of the protected files in dir.
func (s Set) Scan(dir string) (map[string]Entry, error) {
	out := map[string]Entry{}
	err := s.walk(dir, func(root *os.Root, name string, info fs.FileInfo) error {
		e := Entry{Mode: info.Mode().String()}
		switch {
		case info.Mode().IsRegular():
			f, err := root.Open(name)
			if err != nil {
				return err
			}
			defer f.Close()
			h := sha256.New()
			if _, err := io.Copy(h, f); err != nil {
				return err
			}
			e.OID = fmt.Sprintf("%x", h.Sum(nil))
		case info.Mode().Type() == fs.ModeSymlink:
			var err error
			if e.OID, err = root.Readlink(name); err != nil {
				return err
			}
		}
		out[name] = e
		return nil
	})
	return out, err
}

func (s Set) walk(dir string, visit func(*os.Root, string, fs.FileInfo) error) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return fs.WalkDir(root.FS(), ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil || !s.Match(name) {
			return err
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		return visit(root, name, info)
	})
}

// Frozen are protected files on disk while a candidate's code runs beside them.
type Frozen struct {
	set    Set
	dir    string
	before map[string]Entry
}

// Freeze makes the protected files and directories in dir read-only and
// remembers which they are. The candidate's code may run as the user who owns
// them and undo that, so Changed must be asked afterwards.
func (s Set) Freeze(dir string) (*Frozen, error) {
	var names []string
	if err := s.walk(dir, func(root *os.Root, name string, info fs.FileInfo) error {
		names = append(names, name)
		if info.Mode().Type() == fs.ModeSymlink {
			return s.checkLink(root, name)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	for _, name := range names {
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if info.Mode().Type() == fs.ModeSymlink {
			continue
		}
		if err := root.Chmod(name, info.Mode()&^0o222); err != nil {
			return nil, err
		}
	}
	f := &Frozen{set: s, dir: dir}
	f.before, err = f.identities()
	return f, err
}

// checkLink refuses a protected link to a file that a candidate may change.
func (s Set) checkLink(root *os.Root, name string) error {
	to, err := root.Readlink(name)
	if err != nil {
		return err
	}
	if path.IsAbs(to) {
		return fmt.Errorf("the protected link %s %w", name, errLink)
	}
	to = path.Join(path.Dir(name), to)
	if info, err := root.Lstat(to); err != nil || info.Mode().Type() == fs.ModeSymlink || !s.Match(to) {
		return fmt.Errorf("the protected link %s %w", name, errLink)
	}
	for up := path.Dir(to); up != "."; up = path.Dir(up) {
		if info, err := root.Lstat(up); err != nil || !info.IsDir() {
			return fmt.Errorf("the protected link %s %w", name, errLink)
		}
	}
	return nil
}

func (f *Frozen) identities() (map[string]Entry, error) {
	out := map[string]Entry{}
	err := f.set.walk(f.dir, func(_ *os.Root, name string, info fs.FileInfo) error {
		out[name] = Entry{Mode: info.Mode().String(), OID: identity(info)}
		return nil
	})
	return out, err
}

// identity names a file and its last change of any kind. A program can set the
// time of the last write, but not that of the last change.
func identity(info fs.FileInfo) string {
	id := fmt.Sprint(info.Size(), info.ModTime().UnixNano())
	sys := reflect.Indirect(reflect.ValueOf(info.Sys()))
	if sys.Kind() != reflect.Struct {
		return id
	}
	for _, field := range []string{"Dev", "Ino", "Ctim", "Ctimespec"} { // Linux and macOS
		if v := sys.FieldByName(field); v.IsValid() {
			id += fmt.Sprint(" ", v.Interface())
		}
	}
	return id
}

// Changed lists the protected files that are not as they were: changed,
// replaced, removed, made writable, or new.
func (f *Frozen) Changed() []string {
	after, err := f.identities()
	if err != nil {
		return []string{"the protected files cannot be read"}
	}
	var out []string
	for name, was := range f.before {
		if now, ok := after[name]; !ok {
			out = append(out, name+" was removed")
		} else if now != was {
			out = append(out, name+" was touched")
		}
	}
	for name := range after {
		if _, ok := f.before[name]; !ok {
			out = append(out, name+" was added")
		}
	}
	slices.Sort(out)
	return out
}

// Thaw lets the owner remove the files again.
func (f *Frozen) Thaw() {
	if root, err := os.OpenRoot(f.dir); err == nil {
		defer root.Close()
		Unlock(root)
	}
}

// Unlock makes every directory in root writable for its owner, inside root
// whatever links there are.
func Unlock(root *os.Root) {
	_ = fs.WalkDir(root.FS(), ".", func(path string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() { // not a link to one
			_ = root.Chmod(path, 0o700)
		}
		return nil
	})
}
