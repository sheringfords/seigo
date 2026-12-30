/** What is known about an effect. */
export type Outcome = "done" | "failed" | "refused" | "awaiting_approval" | "uncertain" | "retry";

export type ProblemKind = "approval" | "uncertain" | "in_flight" | "circuit" | "denied" | "refused" | "failed" | "other";

export declare const OUTCOMES: readonly Outcome[];
export declare function codeOf(data: Record<string, unknown>): string;
export declare function outcomeOf(data: Record<string, unknown>): Outcome | "";
export declare function classify(status: number, data: Record<string, unknown>): ProblemKind | "";
export declare function fromTarget(headers: Headers): boolean;
export declare function classifyProxy(status: number, headers: Headers, data: Record<string, unknown>): ProblemKind | "";
export declare function textOf(data: Record<string, unknown>, otherwise: string): string;
