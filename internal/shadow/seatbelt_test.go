package shadow

import (
	"slices"
	"strings"
	"testing"
)

// What macOS does with these rules is tested in TestSeatbeltProfileLive.
func TestSeatbeltArgv(t *testing.T) {
	p, err := NewSandboxProfile(SandboxSeatbelt, "", "darwin", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	odd := `/j/a") (allow default) ("`
	p.readable = []string{odd}
	a := p.argv("n", "/j/w", []string{"/j/db"}, nil, nil, []string{"python3", "-c", "x"})
	at := slices.Index(a, "-p")
	if at < 0 || a[0] != seatbeltProgram || !slices.Equal(a[at+2:], []string{"python3", "-c", "x"}) {
		t.Fatalf("%q", a)
	}
	rules := a[at+1]
	if !strings.HasPrefix(rules, "(version 1)\n(deny default)\n") {
		t.Errorf("not closed by default: %s", rules)
	}
	for _, no := range []string{"network", "mach", "ipc", "allow default", "job-creation", "/j/"} {
		if strings.Contains(rules, no) {
			t.Errorf("the rules name %q: %s", no, rules)
		}
	}
	// Only the job's directories can be written.
	var write []string
	for _, line := range strings.Split(rules, "\n") {
		if _, param, ok := strings.Cut(line, `file-write* process-exec file-map-executable (subpath (param "`); ok {
			param, _, _ = strings.Cut(param, `"`)
			for _, arg := range a[:at] {
				if v, ok := strings.CutPrefix(arg, param+"="); ok {
					write = append(write, v)
				}
			}
		}
	}
	if !slices.Equal(write, []string{"/j/w", "/j/db"}) || strings.Count(rules, "file-write*") != 2 {
		t.Errorf("can write %q", write)
	}
}
