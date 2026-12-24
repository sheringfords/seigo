# Governing a computer-use MCP server

An agent that can click and type can do whatever the signed-in user can. Here
Seigo stands between the agent and the computer-use server:

- **Sensitive apps are off limits.** Clicks and keystrokes in Terminal,
  Keychain Access and System Settings are denied. No approval can override it.
- **Destructive actions wait for a person.** Every click needs an
  approval, except on the harmless elements that `auto_approve_if` names. One
  without a named element, such as a click on bare coordinates, needs approval.
  Typing always does, because text can be a message or a command.
- **Work is budgeted.** Each action is paid from a lease with a fixed number of calls.
- **One command stops the agent**, screenshots included: `seigo quarantine`.

## Try it

Nothing here touches your desktop: `desktop_stub.py` only remembers the calls.

```bash
go build -o /tmp/seigo ./cmd/seigo
cd examples/computer-use-mcp
python3 desktop_stub.py &
/tmp/seigo serve --state /tmp/desktop-demo --agent-tokens agent:a-token --operator-tokens admin:o-token &

# The operator gives the agent ten actions.
LEASE=$(curl -s -H 'Authorization: Bearer o-token' 127.0.0.1:7700/v1/leases \
  -d '{"allowed_actions":["mcp-http:desktop:click","mcp-http:desktop:type"],"max_calls":10,"ttl_seconds":600}')

act() { curl -s -H 'Authorization: Bearer a-token' -H "X-Seigo-Lease: $LEASE" -H "X-Seigo-Key: $1" \
  -H 'Content-Type: application/json' 127.0.0.1:7700/mcp/desktop \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"$2\",\"arguments\":$3}}"; echo; }

act k1 click '{"app":"Safari","element":"Search field"}'                  # runs
act k1b type '{"app":"Safari","element":"Search field","text":"seigo"}'   # approval_required
act k2 click '{"app":"Terminal","element":"Search field"}'                # policy_denied
act k3 click '{"app":"Mail","element":"Delete"}'                          # approval_required, with a run_id
curl -s -X POST -H 'Authorization: Bearer o-token' 127.0.0.1:7700/v1/runs/<run_id>/approve

/tmp/seigo quarantine agent --state /tmp/desktop-demo --reason "clicking wildly"
act k4 click '{"app":"Safari","element":"Search field"}'                  # quarantined
curl -s 127.0.0.1:7811/log                                                # what really happened
```

`internal/server/computer_use_example_test.go` runs this configuration against
the stub, through the real server.

## What this does not do

- Seigo judges what the agent **says** it will click. The MCP server must act on
  exactly the `app` and `element` that it is given, and refuse names that it
  does not know. If it clicks on coordinates whatever the arguments say, no
  rule here can tell what is under the pointer.
- Rules compare names exactly. For anything serious, allow one app
  (`deny_if: ["app != Safari"]`) rather than listing the forbidden ones.
- Screenshots of any app pass, and can show secrets. Leave `screenshot` out of
  `tool_effects` to put it under the same rules as the rest.
- The agent must have no other way to reach the MCP server or the desktop.
