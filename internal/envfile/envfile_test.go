package envfile

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadRefusesWhatOthersCanRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	write := func(mode os.FileMode, text string) {
		t.Helper()
		_ = os.Remove(path)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for _, mode := range []os.FileMode{0o604, 0o640, 0o644, 0o666} {
		write(mode, "A=secret-value\n")
		if _, err := Read(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("%04o: %v", mode, err)
		}
	}
	write(0o600, "# comment\n\nexport A=one\nB=\"two words\"\nC='x=y'\nD=\n")
	vars, err := Read(path)
	if want := []Var{{"A", "one"}, {"B", "two words"}, {"C", "x=y"}, {"D", ""}}; err != nil || !slices.Equal(vars, want) {
		t.Fatalf("%v %v", vars, err)
	}
	for _, bad := range []string{"secret-value\n", "1A=secret-value\n", "A B=secret-value\n", "A=1\nA=secret-value\n", "A=$(secret-value)\n", "A=${secret-value}\n", "A=`secret-value`\n"} {
		write(0o600, bad)
		if _, err := Read(path); err == nil || strings.Contains(err.Error(), "secret-value") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if _, err := Read(filepath.Dir(path)); err == nil {
		t.Error("read a directory")
	}
}

func TestLoadKeepsWhatIsSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "env")
	if err := os.WriteFile(path, []byte("SEIGO_T_SET=file\nSEIGO_T_NEW=file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEIGO_T_SET", "shell")
	t.Setenv("SEIGO_T_NEW", "")
	names, err := Load(path)
	if err != nil || len(names) != 2 || os.Getenv("SEIGO_T_SET") != "shell" || os.Getenv("SEIGO_T_NEW") != "file" {
		t.Fatalf("%v %v %q %q", names, err, os.Getenv("SEIGO_T_SET"), os.Getenv("SEIGO_T_NEW"))
	}
}

func TestAddTokens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "seigo", "env")
	added, err := AddTokens(path, []string{"A_TOKEN", "B_TOKEN"})
	if err != nil || len(added) != 2 {
		t.Fatal(added, err)
	}
	for p, want := range map[string]os.FileMode{path: 0o600, filepath.Dir(path): 0o700} {
		if info, err := os.Stat(p); err != nil || info.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", p, info.Mode(), err)
		}
	}
	before, _ := Read(path)
	if before[0].Value == before[1].Value || len(before[0].Value) != 48 {
		t.Fatal("tokens are not random")
	}
	// The file may end without a line break.
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.TrimSpace(string(raw))), 0o600); err != nil {
		t.Fatal(err)
	}
	if added, err = AddTokens(path, []string{"A_TOKEN", "C_TOKEN"}); err != nil || !slices.Equal(added, []string{"C_TOKEN"}) {
		t.Fatal(added, err)
	}
	after, err := Read(path)
	if err != nil || len(after) != 3 || after[0] != before[0] || after[1] != before[1] {
		t.Fatal(after, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = AddTokens(path, []string{"D_TOKEN"}); err == nil {
		t.Error("added a token to a file that others read")
	}
	if _, err = AddTokens(filepath.Join(t.TempDir(), "env"), []string{"A=B\nC"}); err == nil {
		t.Error("accepted a name that is none")
	}
}
