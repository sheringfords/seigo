package shadow

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// inherited opens a file that the programs started by this one get, as if this
// process had it from whoever started it.
func inherited(t *testing.T) int {
	t.Helper()
	file := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(file, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(file, syscall.O_RDONLY, 0) // without O_CLOEXEC
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	return fd
}

func TestProgramsGetNoOpenFiles(t *testing.T) {
	fd := inherited(t)
	read := func() string {
		if _, err := syscall.Seek(fd, 0, 0); err != nil { // on macOS the program shares the position
			t.Fatal(err)
		}
		out, _ := exec.Command("sh", "-c", "cat /dev/fd/"+strconv.Itoa(fd)).Output()
		return string(out)
	}
	if got := read(); got != "secret" {
		t.Fatalf("control: %q", got)
	}
	if err := KeepFilesHere(); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != "" {
		t.Errorf("a program read %q", got)
	}
}
