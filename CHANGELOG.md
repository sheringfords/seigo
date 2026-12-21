# Changelog

## 0.7.1

Security fixes:

- **`seigo proxy` no longer lets the downstream MCP server classify its own
  tools.** Tools the operator has not classified (`--read-only-tools`,
  `--mutating-tools`, or `tool_effects` / `effect` in `seigo.yaml`) are now
  treated as effectful, as on the HTTP-MCP route. The downstream
  `readOnlyHint` annotation is honoured only with the new
  `--trust-tool-annotations` flag.
- **Ambiguous JSON-RPC envelopes are rejected.** On `/mcp/<target>` and in
  `seigo proxy`, a message containing an object with a duplicate key, or with
  keys that differ only in letter case, is rejected as a parse error (HTTP
  `400` / JSON-RPC `-32700`) before it is classified or forwarded.
- **`seigo proxy` refuses a `tools/call` sent without a request id.** Such a
  message is answered with JSON-RPC `-32600` and is not forwarded, because it
  would reach the tool without admission or a durable record. Other
  notifications pass through unchanged.

Upgrade note: a client that relied on the old behaviour must classify its
read-only tools explicitly, send messages with unique keys, and give every
`tools/call` an id.
