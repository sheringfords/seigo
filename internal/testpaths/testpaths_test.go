package testpaths

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func set(t *testing.T, list ...string) Set {
	t.Helper()
	s, err := Parse(list)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestParseRefuses(t *testing.T) {
	for _, bad := range []string{"", "/", ".", "./tests", "tests//a", "../x", "a/../b", "a/..", "/../x", "..", "tests/*", "a?", `a\b`, "t\u00e9st", "a b", "a\n", ".git", ".GIT/hooks", "//tests"} {
		if _, err := Parse([]string{bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestMatch(t *testing.T) {
	s := set(t, "tests/", "conftest.py", "/unittest.py", "tools/check.sh")
	for name, want := range map[string]bool{
		"tests": true, "tests/a.py": true, "tests/deep/er/a.py": true, "pkg/tests/a.py": true, "TESTS/a.py": true, "te\u017fts/a": true,
		"tests\u200b/a": true, "testsuite/a.py": false, "mytests/a": false, "src/a.py": false,
		"conftest.py": true, "a/b/conftest.py": true, "ConfTest.PY": true, "conftest/__init__.py": true, "conftest.pyc": true, "conftest.so": true,
		"a/__pycache__/conftest.cpython-312.pyc": true, "conftest2.py": false, "xconftest.py": false,
		"unittest.py": true, "unittest/__init__.py": true, "__pycache__/unittest.cpython-312.pyc": true, "src/unittest.py": false,
		"tools/check.sh": true, "tools/check.sh/x": true, "tools": false, "tools/other.sh": false, "x/tools/check.sh": false,
	} {
		if got := s.Match(name); got != want {
			t.Errorf("%q: %v", name, got)
		}
	}
	if !s.Leads("tools") || !s.Leads("TOOLS") || s.Leads("tests") || s.Leads("tools/check.sh") {
		t.Error("Leads")
	}
}

func TestCompare(t *testing.T) {
	s := set(t, "tests/", "a/b/check.sh")
	base := map[string]Entry{"tests/a.py": {"100644", "1"}, "a/b/check.sh": {"100755", "2"}, "src.py": {"100644", "3"}}
	with := func(change func(map[string]Entry)) map[string]Entry {
		m := map[string]Entry{}
		for k, v := range base {
			m[k] = v
		}
		change(m)
		return m
	}
	for name, c := range map[string]struct {
		change func(map[string]Entry)
		want   string
	}{
		"nothing":        {func(map[string]Entry) {}, ""},
		"other files":    {func(m map[string]Entry) { m["src.py"] = Entry{"100644", "9"}; m["new.py"] = Entry{"120000", "9"} }, ""},
		"changed":        {func(m map[string]Entry) { m["tests/a.py"] = Entry{"100644", "9"} }, "tests/a.py was changed"},
		"mode":           {func(m map[string]Entry) { m["a/b/check.sh"] = Entry{"100644", "2"} }, "a/b/check.sh was changed"},
		"link":           {func(m map[string]Entry) { m["tests/a.py"] = Entry{"120000", "1"} }, "tests/a.py was changed"},
		"removed":        {func(m map[string]Entry) { delete(m, "tests/a.py") }, "tests/a.py was removed"},
		"added":          {func(m map[string]Entry) { m["tests/conftest.py"] = Entry{"100644", "9"} }, "tests/conftest.py was added"},
		"other case":     {func(m map[string]Entry) { m["Tests/a.py"] = Entry{"100644", "9"} }, "Tests/a.py was added"},
		"directory link": {func(m map[string]Entry) { delete(m, "tests/a.py"); m["tests"] = Entry{"120000", "9"} }, "tests was added"},
		"link above":     {func(m map[string]Entry) { delete(m, "a/b/check.sh"); m["a"] = Entry{"120000", "9"} }, "a became a link above a protected path"},
		"module above":   {func(m map[string]Entry) { m["a/b"] = Entry{"160000", "9"} }, "a/b became a link above a protected path"},
	} {
		got := strings.Join(s.Compare(base, with(c.change)), "; ")
		if c.want == "" && got != "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

func TestFreeze(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root may write anywhere")
	}
	s := set(t, "tests/", "conftest.py", "a/check.sh")
	file := func(path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tree := func() string {
		dir := t.TempDir()
		file(filepath.Join(dir, "tests/a.py"), "assert True")
		file(filepath.Join(dir, "a/check.sh"), "true")
		file(filepath.Join(dir, "src.py"), "x")
		return dir
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for name, attack := range map[string]func(dir string){
		"": func(dir string) { file(filepath.Join(dir, "src.py"), "y"); file(filepath.Join(dir, "out/x"), "y") },
		"tests/a.py was touched": func(dir string) {
			p := filepath.Join(dir, "tests/a.py")
			must(os.Chmod(p, 0o600))
			file(p, "pass")
			must(os.Chmod(p, 0o400))
		},
		"conftest.py was added":  func(dir string) { file(filepath.Join(dir, "conftest.py"), "") },
		"a/check.sh was removed": func(dir string) { must(os.Remove(filepath.Join(dir, "a/check.sh"))) },
		"a/check.sh was touched": func(dir string) {
			p := filepath.Join(dir, "a/check.sh")
			must(os.Remove(p))
			must(os.Symlink("../src.py", p))
		},
		"tests was touched": func(dir string) {
			must(os.Chmod(filepath.Join(dir, "tests"), 0o700))
			must(os.Rename(filepath.Join(dir, "tests"), filepath.Join(dir, "old")))
			file(filepath.Join(dir, "tests/a.py"), "assert True")
		},
		"tests/new.py was added": func(dir string) {
			must(os.Chmod(filepath.Join(dir, "tests"), 0o700))
			file(filepath.Join(dir, "tests/new.py"), "")
		},
		"tests was touched; tests/a.py was removed": func(dir string) {
			must(os.Chmod(filepath.Join(dir, "tests"), 0o700))
			must(os.Rename(filepath.Join(dir, "tests"), filepath.Join(dir, "old")))
			must(os.Symlink("old", filepath.Join(dir, "tests")))
		},
	} {
		dir := tree()
		f, err := s.Freeze(dir)
		must(err)
		if err := os.WriteFile(filepath.Join(dir, "tests/a.py"), nil, 0o600); err == nil {
			t.Error("a protected file could be written")
		}
		if err := os.WriteFile(filepath.Join(dir, "tests/b.py"), nil, 0o600); err == nil {
			t.Error("a protected directory took a new file")
		}
		attack(dir)
		got := strings.Join(f.Changed(), "; ")
		if name == "" && got != "" || !strings.Contains(got, name) {
			t.Errorf("want %q, got %q", name, got)
		}
		f.Thaw()
		must(os.RemoveAll(dir))
	}
	// Written back in place with the old times: the last change still tells.
	dir := tree()
	f, err := s.Freeze(dir)
	must(err)
	p := filepath.Join(dir, "tests/a.py")
	info, err := os.Stat(p)
	must(err)
	must(os.Chmod(p, 0o600))
	file(p, "assert None")
	file(p, "assert True")
	must(os.Chtimes(p, info.ModTime(), info.ModTime()))
	must(os.Chmod(p, info.Mode()))
	if len(f.Changed()) == 0 {
		t.Error("a file that was changed and restored counts as untouched")
	}
	f.Thaw()

	for to, ok := range map[string]bool{"a.py": true, "../a/check.sh": true, "../src.py": false, "../../../../etc/passwd": false, "/etc/passwd": false, "missing.py": false, "../l/a.py": false} {
		dir := tree()
		must(os.Symlink("a", filepath.Join(dir, "l")))
		must(os.Symlink(to, filepath.Join(dir, "tests/link.py")))
		f, err := s.Freeze(dir)
		if (err == nil) != ok {
			t.Errorf("a protected link to %s: %v", to, err)
		}
		if err == nil {
			f.Thaw()
		}
	}
}

func TestUnmatched(t *testing.T) {
	tree := map[string]Entry{"tests/a.py": {}, "sub/conftest.py": {}, "tools/check.sh": {}}
	got, err := Unmatched([]string{"tests/", "conftest.py", "conftets.py", "/tools/check.sh", "/conftest.py", "tests/b.py"}, tree)
	if err != nil || !slices.Equal(got, []string{"conftets.py", "/conftest.py", "tests/b.py"}) {
		t.Errorf("%q %v", got, err)
	}
}
