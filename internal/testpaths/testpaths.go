// Package testpaths guards the files of a repository that decide whether a
// candidate passes: the operator's tests, not the author's.
package testpaths

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"unicode"
)

// Set is a parsed list of protected paths.
type Set struct {
	names    []string   // folded names that are protected wherever they stand
	anchored [][]string // folded paths from the root of the repository
}

// Parse reads a list such as tests/, conftest.py and /tools/check.sh. A name
// without a slash inside is protected in every directory, a path from the root
// of the repository. Both cover a file, or a directory with all it contains.
func Parse(list []string) (Set, error) {
	var s Set
	for _, p := range list {
		clean := strings.TrimSuffix(strings.TrimPrefix(p, "/"), "/")
		switch {
		case clean == "" || clean == "." || path.Clean("/"+clean) != "/"+clean || strings.HasPrefix(clean, "../"):
			return Set{}, fmt.Errorf("the path %q must be clean and inside the repository", p)
		case strings.ContainsFunc(clean, func(r rune) bool { return r <= ' ' || r > '~' }):
			return Set{}, fmt.Errorf("the path %q must be of printable ASCII characters without spaces", p)
		case strings.ContainsAny(clean, `*?[]{}!\`):
			return Set{}, fmt.Errorf("the path %q must be a name or a path, not a pattern", p)
		}
		parts := strings.Split(fold(clean), "/")
		if slices.Contains(parts, ".git") {
			return Set{}, fmt.Errorf("the path %q is not a part of the repository's files", p)
		}
		if len(parts) == 1 && !strings.HasPrefix(p, "/") {
			s.names = append(s.names, parts[0])
		} else {
			s.anchored = append(s.anchored, parts)
		}
	}
	return s, nil
}

// Empty reports whether nothing is protected.
func (s Set) Empty() bool { return len(s.names)+len(s.anchored) == 0 }

// Match reports whether a slash-separated path is protected or lies in a
// protected directory. A file system may take different spellings of a name for
// one, so Match does too.
//
// For X.py it also matches what Python would import in its place: the package
// X, a module X of another suffix, and the compiled X.
func (s Set) Match(name string) bool {
	parts := strings.Split(fold(name), "/")
	for i := range parts {
		for _, n := range s.names {
			if sameModule(parts, i, n) {
				return true
			}
		}
	}
	for _, a := range s.anchored {
		if last := len(a) - 1; len(parts) > last && slices.Equal(parts[:last], a[:last]) && sameModule(parts, last, a[last]) {
			return true
		}
	}
	return false
}

// sameModule compares the name at position i of a path with a protected name.
func sameModule(parts []string, i int, want string) bool {
	if parts[i] == want {
		return true
	}
	module, ok := strings.CutSuffix(want, ".py")
	if !ok || module == "" {
		return false
	}
	if parts[i] == "__pycache__" && i+1 < len(parts) {
		i++
	}
	return parts[i] == module || strings.HasPrefix(parts[i], module+".")
}

// Leads reports whether name is a directory above a protected path. A link
// there would put other files in the place of the protected ones.
func (s Set) Leads(name string) bool {
	parts := strings.Split(fold(name), "/")
	return slices.ContainsFunc(s.anchored, func(a []string) bool {
		return len(parts) < len(a) && slices.Equal(parts, a[:len(parts)])
	})
}

// fold maps the names that a case-insensitive or normalizing file system
// (APFS, HFS+) takes for the same ASCII name to one of them.
func fold(name string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x80:
			return unicode.ToLower(r)
		case r == '\u017f': // long s
			return 's'
		case r == '\u212a': // kelvin
			return 'k'
		case r == '\u037e':
			return ';'
		case r == '\u1fef':
			return '`'
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Variation_Selector, r), r == '\u034f':
			return -1 // ignored
		}
		return r
	}, ligatures.Replace(name))
}

var ligatures = strings.NewReplacer("\ufb00", "ff", "\ufb01", "fi", "\ufb02", "fl", "\ufb03", "ffi", "\ufb04", "ffl",
	"\ufb05", "st", "\ufb06", "st", "\u00df", "ss", "\u1e9e", "ss")

// Entry is a file of a Git tree.
type Entry struct{ Mode, OID string }

const (
	modeLink   = "120000"
	modeModule = "160000"
)

// Compare says what the candidate's tree does to the protected paths of the
// base: nil if it leaves them alone.
func (s Set) Compare(base, tree map[string]Entry) []string {
	var out []string
	for name, now := range tree {
		was, existed := base[name]
		switch {
		case s.Match(name) && !existed:
			out = append(out, name+" was added")
		case s.Match(name) && now != was:
			out = append(out, name+" was changed")
		case s.Leads(name) && now != was && (now.Mode == modeLink || now.Mode == modeModule):
			out = append(out, name+" became a link above a protected path")
		}
	}
	for name := range base {
		if _, ok := tree[name]; !ok && s.Match(name) {
			out = append(out, name+" was removed")
		}
	}
	slices.Sort(out)
	return out
}

// Count returns how many files of the tree are protected.
func (s Set) Count(tree map[string]Entry) int {
	n := 0
	for name := range tree {
		if s.Match(name) {
			n++
		}
	}
	return n
}

// Unmatched returns the entries of list that name no file of the tree.
func Unmatched(list []string, tree map[string]Entry) ([]string, error) {
	var out []string
	for _, p := range list {
		s, err := Parse([]string{p})
		if err != nil {
			return nil, err
		}
		if s.Count(tree) == 0 {
			out = append(out, p)
		}
	}
	return out, nil
}

// Summary shortens a list of findings.
func Summary(found []string) string {
	const shown = 10
	if len(found) > shown {
		found = append(slices.Clone(found[:shown]), fmt.Sprintf("and %d more", len(found)-shown))
	}
	return strings.Join(found, "; ")
}

var errLink = errors.New("leads to a file that is not protected itself")
