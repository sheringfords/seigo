package reconcile

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What a command started in the background ends with it, whatever its result.
func TestVerificationEndsItsProcessGroup(t *testing.T) {
	for _, code := range []int{0, 3} {
		dir := t.TempDir()
		script := `(trap "" HUP TERM; while :; do sleep 0.1; done) >/dev/null 2>&1 & echo $! > pid; exit ` + strconv.Itoa(code)
		got, err := RunVerification(context.Background(), []string{"sh", "-c", script}, dir, nil, io.Discard)
		if err != nil || got != code {
			t.Fatalf("%d, %v", got, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "pid"))
		if err != nil {
			t.Fatal(err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("exit %d left process %d: %v", code, pid, err)
		}
	}
	start := time.Now()
	if _, err := RunVerification(context.Background(), []string{"/no/such/program"}, t.TempDir(), nil, nil); err == nil || time.Since(start) > time.Second {
		t.Errorf("a program that does not exist: %v", err)
	}
}
