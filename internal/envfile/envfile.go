// Package envfile reads and extends the file that holds a user's tokens and
// credentials for Seigo, by default ~/.config/seigo/env.
package envfile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const maxBytes = 1 << 20

var name = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Default is ~/.config/seigo/env.
func Default() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "seigo", "env"), nil
}

// Var is one NAME=value line.
type Var struct{ Name, Value string }

// Read parses the file. It refuses one that others may read. No error holds a
// value.
func Read(path string) ([]Var, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return nil, fmt.Errorf("%s has permissions %04o, so others may read the secrets in it: chmod 600 %s", path, perm, path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxBytes {
		return nil, fmt.Errorf("%s is too large", path)
	}
	var vars []Var
	seen := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		n, v, ok := strings.Cut(strings.TrimSpace(strings.TrimPrefix(line, "export ")), "=")
		if !ok || !name.MatchString(n) {
			return nil, fmt.Errorf("%s line %d is not NAME=value", path, i+1)
		}
		if seen[n] {
			return nil, fmt.Errorf("%s line %d sets %s again", path, i+1, n)
		}
		if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		// A shell would expand these, and Seigo does not.
		if strings.ContainsAny(v, "`\x00") || strings.Contains(v, "$(") || strings.Contains(v, "${") {
			return nil, fmt.Errorf("%s line %d: %s needs a literal value, without shell expansions", path, i+1, n)
		}
		seen[n] = true
		vars = append(vars, Var{n, v})
	}
	return vars, nil
}

// Load puts the file into the environment. What is set already stays. It
// returns every name in the file.
func Load(path string) ([]string, error) {
	vars, err := Read(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(vars))
	for _, v := range vars {
		names = append(names, v.Name)
		if os.Getenv(v.Name) == "" {
			if err := os.Setenv(v.Name, v.Value); err != nil {
				return nil, fmt.Errorf("%s: %s cannot be set", path, v.Name)
			}
		}
	}
	return names, nil
}

// AddTokens appends a new random token for each name that the file does not
// have, and makes the file if there is none. It returns the names it added.
func AddTokens(path string, names []string) (added []string, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	have := map[string]bool{}
	vars, err := Read(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, v := range vars {
		have[v.Name] = true
	}
	var b strings.Builder
	for _, n := range names {
		if have[n] {
			continue
		}
		if !name.MatchString(n) {
			return nil, fmt.Errorf("%q is not a variable name", n)
		}
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		have[n], added = true, append(added, n)
		fmt.Fprintf(&b, "%s=%s\n", n, hex.EncodeToString(raw))
	}
	if len(added) == 0 {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	text := b.String()
	if info, serr := f.Stat(); serr == nil && info.Size() > 0 {
		last := make([]byte, 1)
		if _, rerr := f.ReadAt(last, info.Size()-1); rerr == nil && last[0] != '\n' {
			text = "\n" + text
		}
	}
	_, err = f.WriteString(text)
	return added, errors.Join(err, f.Close())
}
