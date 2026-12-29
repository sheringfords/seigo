# Security

## Report a vulnerability

Please report it privately: open the [Security tab](https://github.com/sheringfords/seigo/security) of this
repository and choose **Report a vulnerability**. If that button is missing, open an issue that says only
that you have found a vulnerability and want a private channel. Put no details, proof of concept or credentials into
an issue, a pull request or a discussion.

Helpful in a report: the version (`seigo --version`), the surface (`/proxy`, `/mcp`, the stdio proxy and so on),
a small `seigo.yaml` without secrets, what you sent, what happened, and what you expected.

Seigo is maintained by a small project. There is no guaranteed response time and no bounty. You
will be asked before you are named in an advisory.

## Supported versions

Fixes go into the newest release. Older ones get no backports, so upgrade to get a fix. The
[changelog](CHANGELOG.md) says what to look at before you do.

## What counts

A vulnerability is a way to make Seigo break what it promises. For example:

- a write reaches a target although the policy, a missing grant, a missing approval, a quarantine or
  a spent budget should have stopped it, or it reaches the target twice under one key;
- a caller gets another role, another principal or another tenant;
- a secret that only the server should hold reaches an agent, a log or a record;
- a receipt, proof or witness that Seigo did not sign verifies with a pinned key;
- a released binary or its attestation does not come from this repository's release workflow.

Not a vulnerability by itself, because Seigo does not promise otherwise:

- what somebody can do who controls the server's host, OS user, store, signing key or `seigo.yaml`, or who
  holds an operator token;
- what an agent does with a credential of its own, without going through Seigo;
- what happens with `--insecure-local-dev`, `--allow-shell-actions`, `--allow-local-shadow-verify` or another
  flag that says it takes a protection away, as long as it takes away no more than it says;
- a rule in `seigo.yaml` that allows too much. `seigo policy test` looks for such gaps.

Reports about [experimental surfaces](docs/security-model.md#what-is-hardened-and-what-is-experimental) are welcome too.

## Trust boundaries when you run it

- **The server is the trust anchor.** `seigo serve`, its store, its Ed25519 key and `seigo.yaml` decide
  everything. Run them as an OS user or on a host that no agent can use.
- **Files with mode 0600 do not separate programs of one user.** An agent with a shell under the server's
  user can read its tokens, its key and its environment. Seigo cannot see which OS user sends a request. It
  warns at startup, and compares only the user that you name with `--agent-uid`.
- **The signing key can be encrypted**, or stay in a KMS. An anchor outside of the server shows a history that somebody
  rewrote with a stolen key. Both are off by default: see [signing keys and anchors](docs/keys-and-anchors.md).
- **An operator token approves.** Give an agent its own agent token and nothing else. The [playbook](PLAYBOOK.md)
  keeps the two apart.
- **Tokens need TLS.** Off loopback, Seigo asks for `--tls-cert` and `--tls-key`. With `--trust-upstream-tls`
  you vouch that a proxy ends TLS and that nothing else reaches the address. Seigo cannot check it, and
  no `X-Forwarded-*` header counts.
- **Secrets on a command line are public** on that machine. Use the environment, or a file with mode 0600.

[The security model](docs/security-model.md) has the design, and [the evidence file](docs/conformance/evidence-v1.0.md) what is
tested and what is not. No outside party has audited Seigo.

## Check a release

Releases after v1.4.0 carry a [build attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
for each binary and for `SHA256SUMS`. With the GitHub CLI, signed in:

```bash
gh release download v1.5.0 --repo sheringfords/seigo --pattern seigo-linux-amd64
gh attestation verify seigo-linux-amd64 --repo sheringfords/seigo \
  --signer-workflow sheringfords/seigo/.github/workflows/release.yml \
  --source-ref refs/tags/v1.5.0 --deny-self-hosted-runners
```

Use the version that you want in both places. `scripts/install.sh` does the same, and installs nothing if it fails.

What this shows: this repository's release workflow built exactly this file from that tag, on a GitHub
runner. What it does not show: that the source is free of mistakes, or that nobody took over the repository or a
maintainer's account. You also trust GitHub, Sigstore and your copy of `gh`.

`SHA256SUMS` alone finds a damaged download. It lies beside the binaries, so whoever can replace one can
replace both. Releases up to v1.4.0 have only that; `scripts/install.sh --allow-unverified` installs them.
To trust no binary at all, build the tag yourself: `go install github.com/sheringfords/seigo/cmd/seigo@<tag>`.
