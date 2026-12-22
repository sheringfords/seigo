package reconcile

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

// CmdDriver generalizes read-only shell probes:
//   - exit 0 (not signaled, not timed out) -> CONFIRMED_COMMITTED
//   - exit == AbsentExitCode (when configured) -> CONFIRMED_ABSENT
//   - any other exit code, signal, or timeout -> INCONCLUSIVE
type CmdDriver struct {
	Command        string
	AbsentExitCode *int
	Timeout        time.Duration
}

func (d *CmdDriver) Name() string { return "cmd" }

// Probe runs the configured read-only probe command with injection-safe input rendering.
func (d *CmdDriver) Probe(ctx context.Context, req ProbeRequest) ProbeResult {
	start := time.Now()
	if strings.TrimSpace(d.Command) == "" {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     "cmd probe command is empty",
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	rendered, err := config.RenderCommand(d.Command, req.Inputs)
	if err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("render probe command: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	timeout := effectiveTimeout(d.Timeout, req.Timeout)
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command("sh", "-c", rendered.Command)
	if req.WorkDir != "" {
		cmd.Dir = req.WorkDir
	}
	metaEnv := []string{
		"SEIGO_ACTION=" + req.ActionName,
		"SEIGO_RUN_ID=" + req.RunID,
		"SEIGO_IDEMPOTENCY_KEY=" + req.IdempotencyKey,
	}
	// T11: probes never inherit broker-held or control-plane secrets.
	cmd.Env = config.ChildEnviron(append(rendered.Env, metaEnv...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	if err := cmd.Start(); err != nil {
		return ProbeResult{
			Verdict:    VerdictInconclusive,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("start probe command: %v", err),
			DurationMS: time.Since(start).Milliseconds(),
		}
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-probeCtx.Done():
		timedOut = errors.Is(probeCtx.Err(), context.DeadlineExceeded)
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		waitErr = <-done
	}

	durMS := time.Since(start).Milliseconds()
	output := strings.TrimSpace(outBuf.String())
	if len(output) > 1024 {
		output = output[:1024] + "\n...[truncated]"
	}

	if timedOut {
		return ProbeResult{
			Verdict: VerdictInconclusive,
			Driver:  d.Name(),
			Reason:  fmt.Sprintf("probe command timed out after %s", timeout),
			Evidence: map[string]any{
				"timed_out": true,
				"output":    output,
			},
			DurationMS: durMS,
		}
	}

	if waitErr == nil {
		return ProbeResult{
			Verdict: VerdictConfirmedCommitted,
			Driver:  d.Name(),
			Reason:  fmt.Sprintf("probe command exited 0 in %dms (confirmed committed)", durMS),
			Evidence: map[string]any{
				"exit_code": 0,
				"output":    output,
			},
			DurationMS: durMS,
		}
	}

	exitCode := -1
	signaled := false
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		if status, ok := exitErr.Sys().(syscall.WaitStatus); ok {
			if status.Signaled() {
				signaled = true
				exitCode = 128 + int(status.Signal())
			} else {
				exitCode = status.ExitStatus()
			}
		} else {
			exitCode = exitErr.ExitCode()
		}
	}

	evidence := map[string]any{
		"exit_code": exitCode,
		"signaled":  signaled,
		"output":    output,
	}

	if !signaled && d.AbsentExitCode != nil && exitCode == *d.AbsentExitCode {
		return ProbeResult{
			Verdict:    VerdictConfirmedAbsent,
			Driver:     d.Name(),
			Reason:     fmt.Sprintf("probe command exited %d (configured absent_exit_code; confirmed absent)", exitCode),
			Evidence:   evidence,
			DurationMS: durMS,
		}
	}

	return ProbeResult{
		Verdict:    VerdictInconclusive,
		Driver:     d.Name(),
		Reason:     fmt.Sprintf("probe command exited %d (inconclusive)", exitCode),
		Evidence:   evidence,
		DurationMS: durMS,
	}
}
