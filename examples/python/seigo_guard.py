"""Minimal Python drop-in guard for LangGraph / OpenAI Agents / custom agents.

Routes consequential side-effect actions through the local `seigo` binary so
retries, crashes, and concurrent swarm workers never double-execute.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import subprocess
from typing import Mapping, Optional


class SeigoUncertainError(RuntimeError):
    """Raised when an action enters UNCERTAIN or blocks blind replay (exit 3)."""


class SeigoDuplicateError(RuntimeError):
    """Raised when an equal call without a key was already done (exit 5). Nothing was done again."""


class SeigoApprovalRequiredError(RuntimeError):
    """Raised when an action awaits human approval or is in flight (exit 4)."""


@dataclass
class SeigoResult:
    exit_code: int
    stdout: str
    stderr: str
    run_id: Optional[str] = None
    state: Optional[str] = None


def run_guarded(
    action: str,
    *,
    inputs: Optional[Mapping[str, str]] = None,
    key: Optional[str] = None,
    state_dir: Optional[str] = None,
    webhook_url: Optional[str] = None,
    seigo_bin: str = "seigo",
    timeout: float = 60.0,
) -> SeigoResult:
    """Invoke a configured Seigo action.

    - `key` names the intent: the same one for each attempt, a new one for each new intent.
      Without it the action needs `effect_identity` in seigo.yaml, and Seigo refuses it otherwise.
    - Raises `SeigoUncertainError` on exit 3 (uncertain / blind replay blocked).
    - Raises `SeigoApprovalRequiredError` on exit 4 (approval pending / in-flight).
    - Raises `SeigoDuplicateError` on exit 5 (an equal call without a key was already done).
    """
    cmd = [seigo_bin, "run", action]
    if key:
        cmd.extend(["--key", key])
    if state_dir:
        cmd.extend(["--state", state_dir])
    if webhook_url:
        cmd.extend(["--webhook", webhook_url])
    for k, v in (inputs or {}).items():
        cmd.extend(["--input", f"{k}={v}"])

    proc = subprocess.run(
        cmd,
        env=os.environ.copy(),
        text=True,
        capture_output=True,
        timeout=timeout,
    )

    run_id = _extract_field(proc.stdout, "Run ID:")
    state = _extract_field(proc.stdout, "State:")
    result = SeigoResult(
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        run_id=run_id,
        state=state,
    )

    if proc.returncode == 0:
        return result
    if proc.returncode == 3:
        raise SeigoUncertainError(proc.stderr.strip() or proc.stdout.strip())
    if proc.returncode == 4:
        raise SeigoApprovalRequiredError(proc.stdout.strip() or proc.stderr.strip())
    if proc.returncode == 5:
        raise SeigoDuplicateError(proc.stdout.strip() or proc.stderr.strip())
    raise RuntimeError(f"seigo run failed (exit {proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")


def _extract_field(output: str, label: str) -> Optional[str]:
    for line in output.splitlines():
        if line.startswith(label):
            return line.split(label, 1)[1].strip()
    return None
