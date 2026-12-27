package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// scripts/install.sh with a curl and a gh that this test plays: it installs only
// what the release workflow is shown to have built, unless it is told not to ask.
func TestInstallScript(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("the script is for macOS and Linux")
	}
	script, err := filepath.Abs("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	const binary = "#!/bin/sh\necho seigo\n"
	asset := "seigo-" + runtime.GOOS + "-" + runtime.GOARCH
	good := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(binary)), asset)
	wantGH := "attestation verify --repo sheringfords/seigo --signer-workflow sheringfords/seigo/.github/workflows/release.yml --source-ref refs/tags/v9.9.9 --deny-self-hosted-runners"
	for _, c := range []struct {
		name  string
		gh    int // its exit status; -1: not installed
		sums  string
		args  []string
		want  string
		fails bool
	}{
		{"verified", 0, good, []string{"--version", "v9.9.9"}, "SHA-256 and build attestation verified", false},
		{"the newest", 0, good, nil, "SHA-256 and build attestation verified", false},
		{"latest by name", 0, good, []string{"--version", "latest"}, "(v9.9.9)", false},
		{"no valid attestation", 1, good, []string{"--version", "v9.9.9"}, "no valid build attestation", true},
		{"no gh", -1, good, []string{"--version", "v9.9.9"}, "gh) is not installed", true},
		{"no gh, allowed", -1, good, []string{"--version", "v9.9.9", "--allow-unverified"}, "provenance NOT verified", false},
		{"another binary", 0, strings.Replace(good, good[:4], "0000", 1), []string{"--version", "v9.9.9"}, "SHA-256 mismatch", true},
		{"another binary, allowed", -1, strings.Replace(good, good[:4], "0000", 1), []string{"--version", "v9.9.9", "--allow-unverified"}, "SHA-256 mismatch", true},
		{"not in the list", 0, "", []string{"--version", "v9.9.9"}, "not found in SHA256SUMS", true},
	} {
		dir := t.TempDir()
		bin, served, dest := filepath.Join(dir, "bin"), filepath.Join(dir, "served"), filepath.Join(dir, "dest")
		write := func(path, content string, mode os.FileMode) {
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), mode); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(served, asset), binary, 0o600)
		write(filepath.Join(served, "SHA256SUMS"), c.sums, 0o600)
		write(filepath.Join(served, "latest"), `{"tag_name": "v9.9.9"}`, 0o600)
		// curl -fsSL <url> [-o <file>]
		write(filepath.Join(bin, "curl"), "#!/bin/sh\nif [ $# -gt 2 ]; then exec cat '"+served+"'/\"${2##*/}\" > \"$4\"; fi\ncat '"+served+"'/\"${2##*/}\"\n", 0o700)
		if c.gh >= 0 {
			write(filepath.Join(bin, "gh"), fmt.Sprintf("#!/bin/sh\nf=$3\nshift 3\necho \"attestation verify $*\" > '%s/asked'\ncmp -s \"$f\" '%s/%s' || exit 9\nexit %d\n", dir, served, asset, c.gh), 0o700)
		}
		for _, tool := range []string{"uname", "awk", "sed", "head", "mktemp", "mv", "mkdir", "chmod", "cat", "cmp", "sha256sum", "shasum"} {
			if path, err := exec.LookPath(tool); err == nil {
				write(filepath.Join(bin, tool), "#!/bin/sh\nexec '"+path+"' \"$@\"\n", 0o700)
			}
		}
		write(filepath.Join(bin, "rm"), "#!/bin/sh\n", 0o700) // t.TempDir cleans up
		cmd := exec.Command("/bin/sh", append([]string{script, "--install-dir", dest}, c.args...)...)
		cmd.Env = []string{"PATH=" + bin, "HOME=" + dir, "TMPDIR=" + dir}
		out, err := cmd.CombinedOutput()
		if (err != nil) != c.fails || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
		if _, err := os.Stat(filepath.Join(dest, "seigo")); (err != nil) != c.fails {
			t.Errorf("%s: installed: %v", c.name, err)
		}
		if asked, _ := os.ReadFile(filepath.Join(dir, "asked")); c.gh == 0 && !c.fails && strings.TrimSpace(string(asked)) != wantGH {
			t.Errorf("%s: gh was asked %q", c.name, asked)
		}
	}

	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"missing version value", []string{"--version"}, "--version requires a value"},
		{"empty version value", []string{"--version", ""}, "--version requires a value"},
		{"missing install-dir value", []string{"--install-dir"}, "--install-dir requires a value"},
		{"empty install-dir value", []string{"--install-dir", ""}, "--install-dir requires a value"},
	} {
		cmd := exec.Command("/bin/sh", append([]string{script}, c.args...)...)
		out, err := cmd.CombinedOutput()
		if err == nil || cmd.ProcessState.ExitCode() != 2 || !strings.Contains(string(out), c.want) || !strings.Contains(string(out), "Usage:") {
			t.Errorf("%s: err=%v code=%d out=%s", c.name, err, cmd.ProcessState.ExitCode(), out)
		}
	}
}
