# Rules from interventions

When a steward stops an agent, the reason can become a rule. The rule then holds for every later
[shadow session](../README.md#shadow-production) of the app, and for live calls through `/proxy` and `/mcp`.
A steward writes each rule. Seigo infers none.

A rule can only refuse a call or take note of it. It allows nothing that a policy, a grant or an approval
would stop.

## Make a rule

```bash
export SEIGO_TOKEN=<steward token>
seigo shadow disengage --app billing --run <run> --reason transfer_too_large
echo '{"target":"bank","tool":"transfer","args":[{"arg":"amount","op":"gt","value":1000}]}' > rule.json
seigo shadow rule --kind mcp_tool --mode observe --spec rule.json <disengagement>
```

A rule must catch what the steward stepped in on. If it does not, Seigo refuses the rule.

| Kind | Looks at | Live calls |
|---|---|---|
| `sql` | Table, operation and pattern of a database change | No |
| `api` | Target, method, path and predicates such as `amount > 1000` | Yes |
| `mcp_tool` | Target, tool name and arguments | Yes |
| `replay` | The recorded answer to one request | No |

Without `--spec`, an `api` or `mcp_tool` rule forbids the whole call that was recorded: the same method and
path, or the same tool.

### Arguments of an MCP tool

`args` lists predicates that must all hold. `arg` is a name, or a path such as `card.type`.

| `op` | `value` |
|---|---|
| `eq`, `ne` | A string, a number or a boolean |
| `prefix` | A string |
| `regex` | An [RE2](https://github.com/google/re2/wiki/Syntax) pattern |
| `gt`, `gte`, `lt`, `lte` | A number |

What cannot be decided counts as forbidden: a missing argument, one of another type, arguments that are
not an object, and a body that cannot be read. A body that cannot be read is refused even if it may be for
another tool. So `amount gt 1000` also refuses a `transfer` without an amount.

The body decides which tool a call is for. The same rule therefore holds on `/mcp/bank`, on `/proxy/bank` and
in a session. Computer-use servers are MCP servers, so clicks and typing work the same way:

```json
{"target":"desktop","tool":"click","args":[{"arg":"app","op":"eq","value":"Banking"}]}
```

The target must be listed under `api` of the app.

## Try it first

A rule in the mode `observe` refuses nothing and counts what it would have refused. `enforce` refuses. Without
`--mode`, a rule enforces.

```bash
seigo shadow catches <rule>                       # what it matched, newest first
seigo shadow rule-mode --mode enforce <rule>
```

The new mode holds from the next call on, on every server that shares the store. A session that was verified
before has to be verified again, because the rules it was judged by have changed. `replay` rules always enforce.

Agents are not told that an observed rule matched. For a refused call they get the code `rule_denied`,
and the rule's ID only if the target sets `agent_feedback.disclosure` to `rule_id` or `rule_text`. They never
get its content.

## Where a rule applies

- Rules belong to a tenant. A live call obeys the rules of all apps of its caller's tenant, and no others.
- So does a call that a promotion sends. A session is verified against the `sql` and `replay` rules of its own app, and
  against the `api` and `mcp_tool` rules that any app of the tenant has for a target that the session's app uses. If one of these rules
  is added or changes mode, the session has to be verified again.
- A rule is asked when a call arrives, when somebody approves it, and right before it is sent. A call that waited
  for an approval is refused if a rule forbids it by then, and goes on waiting.
- Reads are asked too, once.
- The stdio proxy (`seigo proxy`, `seigo wrap`) asks the rules of the default tenant. Its `--scope` stands for the target.
- If the rules cannot be read, the call is refused with `rules_unavailable`. The same call may be sent again.
- An agent can neither make, change nor retire a rule. Only stewards of the app can.
- A rule holds until a steward retires it, also after its app was taken out of `seigo.yaml`. Then nobody
  can list, change or retire it, because the app names its stewards. To end such a rule, put the app back and
  retire the rule, or retire it before you remove the app.
- Every proxied call therefore reads the rules from the store, also of a tenant without a shadow app.

A refused call stays refused under its key, also after the rule was retired. To send it then, use a new
idempotency key, or for an MCP tool a new occurrence.

## How well the rules do

```bash
seigo shadow rules --app billing          # where each rule comes from, its mode and its counters
seigo shadow rule-summary --app billing
seigo shadow false-reject --catch <id> <rule>
```

| Counter | Meaning |
|---|---|
| `blocked` | Refused in `enforce` |
| `observed` | Matched in `observe`, and not refused |
| `catch_count` | Both together |
| `false_reject_count` | Catches that a steward called wrong |
| `interventions_per_100_promotions` | How often people stepped in, for each 100 promotions. `null` while nothing was promoted |

Seigo keeps the last 1000 catches of a rule (`catches_kept_per_rule`). While its catch is among them, a call, session
or read counts once for that rule, however often it is tried, and `false-reject` can mark it, once. If it is tried
again after 1000 others, it counts a second time. This makes the counters larger at most, and does not change what a rule
refuses. `false-reject` only counts: it sends nothing, and the rule stays as it is.

The rate is for the whole app and for each month. It shows whether people have to step in less often over
time. It does not show that the rules are the reason.

Live calls do not wait for the counters. If the server ends abruptly or falls far behind, some catches are not
counted. `catches_not_counted` says how many this server had to drop since it started, but not those that were lost when it
ended. The stdio proxy waits up to 2 seconds for its counters when a session ends, and writes to stderr how many it
lost. Every refused write is also a run in the signed event log.

## Tests that the candidate cannot change

An agent that is judged by tests can change the tests. `verifier_test_paths` prevents that:

```yaml
shadow:
  apps:
    billing:
      stewards: [release-manager]
      repository: /srv/billing
      target_ref: refs/heads/main
      verify_command: ["python3", "-m", "pytest"]
      verifier_test_paths: [tests/, pytest.ini]
      verifier_absent_test_paths: [conftest.py, unittest.py]
```

A name without a slash inside is protected in every directory. `/tools/check.sh` or `tools/check.sh` is a path from the root.
Both cover a directory with everything in it. There are no patterns. For `conftest.py`, Seigo also protects what
Python would import in its place, such as a package `conftest/`.

Each entry of `verifier_test_paths` must name something in `target_ref`. If one does not, every verification of the app fails until an
operator corrects it, so that a typing error cannot leave the tests open. `verifier_absent_test_paths` is for files that the
repository does not have and that no candidate may add. A `unittest.py` for example would replace Python's own.
Seigo cannot see a typing error there.

- A candidate that adds, changes, removes, renames or links a protected path is rejected before any of its
  code runs. So is one that puts a link above it, or that changes it through `.gitattributes`.
- While `verify_command` runs, the files are read-only. If one was touched, replaced or added in the end, the
  verification fails. This also holds on an [external verifier](remote-worker-profile.md).
- People change these tests with a normal commit to the target branch, not in a session.

`seigo config explain` shows the paths, and warns about an app with a repository that has none. The report of a
verification says how many files they cover.

**What this does not do.** Code under test often runs inside the test program, and can change that program in
memory or end it with status 0. No file check sees that. List every file that selects or configures tests
(`pytest.ini`, `pyproject.toml`, `package.json`, a `Makefile`), and the script that `verify_command` starts. For a judge that
the candidate cannot reach, use `invariants`, [replayed traffic](../README.md#shadow-production) or
[external test evidence](adapters/test-evidence.md). While the command runs, a file that is not protected yet
could also be put in place and removed again unseen.
