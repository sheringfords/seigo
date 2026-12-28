package engine

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/capped"
	"github.com/sheringfords/seigo/internal/config"
)

type shellResult struct {
	ExitCode    int
	HasExitCode bool
	TimedOut    bool
	Signaled    bool
	Output      string
	ErrText     string
	DurationMS  int64
}

func (r shellResult) successful() bool {
	return r.HasExitCode && r.ExitCode == 0 && !r.TimedOut && !r.Signaled && r.ErrText == ""
}

// details are what the evidence says about a command.
func (r shellResult) details() map[string]any {
	return map[string]any{"exit_code": r.ExitCode, "timed_out": r.TimedOut, "signaled": r.Signaled, "duration_ms": r.DurationMS, "output": truncate(r.Output, 1024)}
}

// killTime is how long a command that was killed may keep its output open.
const killTime = 2 * time.Second

func runShellCommand(parentCtx context.Context, workDir, command string, extraEnv []string, timeout time.Duration) shellResult {
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	cmd := exec.Command("sh", "-c", command)
	if workDir != "" {
		cmd.Dir = workDir
	}
	// T11: never hand broker-held or control-plane secrets to a shell.
	cmd.Env = config.ChildEnviron(extraEnv...)
	// Put child in its own process group so timeouts terminate subshells cleanly.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// The pipe is ours, so that it can be closed: a process that left the group
	// keeps its end open, and then waiting for the output would never end.
	out := capped.New(maxCapturedOutput)
	start := time.Now()
	notStarted := func(err error) shellResult {
		return shellResult{ExitCode: -1, ErrText: err.Error(), DurationMS: time.Since(start).Milliseconds()}
	}
	read, write, err := os.Pipe()
	if err != nil {
		return notStarted(err)
	}
	defer read.Close()
	cmd.Stdout, cmd.Stderr = write, write
	err = cmd.Start()
	_ = write.Close()
	if err != nil {
		return notStarted(err)
	}

	done := make(chan error, 1)
	go func() {
		_, _ = io.Copy(out, read)
		done <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		stuck := time.AfterFunc(killTime, func() { _ = read.Close() })
		waitErr = <-done
		stuck.Stop()
	}

	durMS := time.Since(start).Milliseconds()
	output := out.Text("...[truncated]")

	if waitErr == nil {
		return shellResult{
			ExitCode:    0,
			HasExitCode: true,
			Output:      output,
			DurationMS:  durMS,
		}
	}

	res := shellResult{
		ExitCode:   -1,
		TimedOut:   timedOut,
		Output:     output,
		ErrText:    waitErr.Error(),
		DurationMS: durMS,
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				res.Signaled = true
				res.ExitCode = 128 + int(status.Signal())
				res.HasExitCode = true
			} else {
				res.ExitCode = status.ExitStatus()
				res.HasExitCode = true
			}
		} else {
			res.ExitCode = exitErr.ExitCode()
			res.HasExitCode = true
		}
	}
	return res
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "...[truncated]"
}
