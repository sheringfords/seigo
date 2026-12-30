/**
 * Minimal TypeScript drop-in guard for Vercel AI SDK / Node agent tools.
 *
 * Wraps any consequential side-effect action through the local `seigo` binary
 * so retries, crashes, and concurrent swarm workers never double-execute.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export class SeigoUncertainError extends Error {
  constructor(message: string, public readonly runId?: string) {
    super(message);
    this.name = "SeigoUncertainError";
  }
}

export class SeigoApprovalRequiredError extends Error {
  constructor(message: string, public readonly runId?: string) {
    super(message);
    this.name = "SeigoApprovalRequiredError";
  }
}

/** An equal call without a key was already done. Nothing was done again. */
export class SeigoDuplicateError extends Error {
  constructor(message: string, public readonly runId?: string) {
    super(message);
    this.name = "SeigoDuplicateError";
  }
}

export interface SeigoRunOptions {
  inputs?: Record<string, string>;
  /**
   * Names the intent: the same key for each attempt, a new one for each new intent.
   * Without it the action needs effect_identity in seigo.yaml.
   */
  key?: string;
  stateDir?: string;
  webhookUrl?: string;
  seigoBin?: string;
  timeoutMs?: number;
}

export interface SeigoRunResult {
  runId?: string;
  state?: string;
  stdout: string;
  stderr: string;
}

export async function runGuarded(
  action: string,
  opts: SeigoRunOptions = {},
): Promise<SeigoRunResult> {
  const args = ["run", action];
  if (opts.key) args.push("--key", opts.key);
  if (opts.stateDir) args.push("--state", opts.stateDir);
  if (opts.webhookUrl) args.push("--webhook", opts.webhookUrl);
  for (const [k, v] of Object.entries(opts.inputs ?? {})) {
    args.push("--input", `${k}=${v}`);
  }

  try {
    const { stdout, stderr } = await execFileAsync(opts.seigoBin ?? "seigo", args, {
      timeout: opts.timeoutMs ?? 60_000,
    });
    return {
      runId: extractField(stdout, "Run ID:"),
      state: extractField(stdout, "State:"),
      stdout,
      stderr,
    };
  } catch (err: unknown) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    const stdout = e.stdout ?? "";
    const stderr = e.stderr ?? "";
    const runId = extractField(stdout, "Run ID:");
    const detail = (stderr || stdout || e.message || "seigo run failed").trim();

    if (e.code === 3) {
      throw new SeigoUncertainError(detail, runId);
    }
    if (e.code === 4) {
      throw new SeigoApprovalRequiredError(detail, runId);
    }
    if (e.code === 5) {
      throw new SeigoDuplicateError(detail, runId);
    }
    throw new Error(`seigo run failed (exit ${e.code ?? "unknown"}): ${detail}`);
  }
}

function extractField(output: string, label: string): string | undefined {
  for (const line of output.split("\n")) {
    if (line.startsWith(label)) {
      return line.slice(label.length).trim();
    }
  }
  return undefined;
}
