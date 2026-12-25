export type Outcome = "done" | "awaiting_approval" | "retry" | "uncertain" | "failed" | "refused";
export type Directive = "complete" | "retry" | "wait" | "fail";
export interface Step { engine: string; namespace: string; workflowId: string; stepId: string }
export interface Connection { url: string; token?: string; headers?: Record<string, string>; timeoutMs?: number }
export type Call =
  | { target: string; tool: string; arguments?: Record<string, unknown> }
  | { target: string; method?: string; path: string; body?: unknown };
export interface StepResult { outcome: Outcome; directive: Directive; code: string; runId: string | null; value: unknown }
export declare function stepKey(step: Step): string;
export declare function classify(status: number, state: string, body: unknown, answerStatus?: string): { outcome: Outcome; code: string };
export declare function directive(outcome: string, code?: string): Directive;
export declare function runStep(connection: Connection, step: Step, call: Call): Promise<StepResult>;
