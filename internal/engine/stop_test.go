package engine

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A process that left the group of a command keeps the command's output open. It
// must not hold the engine, neither after a timeout nor after a cancellation.
func TestCommandWithADetachedChildEnds(t *testing.T) {
	if _, err := os.Stat("/usr/bin/perl"); err != nil {
		t.Skip("no perl to leave the process group with")
	}
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	t.Cleanup(func() {
		raw, _ := os.ReadFile(pidFile)
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})
	command := `/usr/bin/perl -e 'use POSIX; if (fork == 0) { POSIX::setsid(); open(F, ">", "` + pidFile + `"); print F $$; close F; sleep 40 } ' ; echo started; sleep 40`
	began := time.Now()
	res := runShellCommand(context.Background(), dir, command, nil, 500*time.Millisecond)
	if took := time.Since(began); took > 15*time.Second || !res.TimedOut || !strings.Contains(res.Output, "started") {
		t.Fatalf("after %s: %+v", took, res)
	}
}
