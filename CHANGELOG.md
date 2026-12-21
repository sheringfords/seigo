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

Upgrade note: a client that relied on either behaviour must classify its
read-only tools explicitly, or send messages with unique keys.
