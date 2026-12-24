// Client for code that a model wrote and a sandbox runs. No dependencies.
//
// Give the sandbox network access to the gateway only. It reads its address
// and the execution's token from SEIGO_CODEMODE_URL and SEIGO_CODEMODE_TOKEN.

/** The call has no result; `outcome` says why. Do not catch this to go on: let
 * the program end. The harness runs it again when the call can finish. */
export class CallStopped extends Error {
  constructor(answer) {
    super(`${answer.outcome}: ${answer.code ?? ''} ${answer.detail ?? ''}`);
    this.outcome = answer.outcome;
    this.answer = answer;
  }
}

let seq = 0;

async function send(request) {
  const body = JSON.stringify({ ...request, seq: ++seq }); // numbered in program order
  let answer;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const resp = await fetch(`${process.env.SEIGO_CODEMODE_URL.replace(/\/+$/, '')}/v1/call`, {
        method: 'POST', body,
        headers: { Authorization: `Bearer ${process.env.SEIGO_CODEMODE_TOKEN}`, 'Content-Type': 'application/json' },
      });
      answer = await resp.json();
    } catch (err) {
      answer = { outcome: 'retry', code: 'gateway_unreachable', detail: String(err) };
    }
    if (answer.outcome === 'done') return answer.value;
    if (answer.outcome !== 'retry') break;
    await new Promise((r) => setTimeout(r, 200 * 2 ** attempt)); // the same number again: no second effect
  }
  throw new CallStopped(answer);
}

/** Call an MCP tool. */
export const tool = (target, name, args = {}) => send({ target, tool: name, arguments: args });

/** Send a request to an HTTP target. */
export const http = (target, method, path, body) =>
  send({ target, method, path, ...(body === undefined ? {} : { body }) });
