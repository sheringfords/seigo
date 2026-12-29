# The Git quarantine remote

With `git_remote: true` in a shadow app, `seigo serve` is a Git remote for it.
Agents clone, commit and push with ordinary `git` and their Seigo token. They need
no deploy key and no token of a Git host, and they never see one. A push goes into a
[shadow session](shadow-production.md), not to a branch of production.

```yaml
shadow:
  apps:
    billing:
      repository: /srv/git/billing.git   # stays on the server
      target_ref: refs/heads/main
      git_remote: true
      stewards: [release-steward]
      verify_command: ["go", "test", "./..."]
```

```bash
git clone http://agent@127.0.0.1:7700/git/billing.git   # password: the agent's Seigo token
cd billing && git switch -c fix-rounding
git commit -am "Round half up"
git push origin fix-rounding
# remote: seigo: nothing was promoted: refs/heads/fix-rounding is in quarantine
# remote: seigo: shadow session 4a8bded46bcaf2cc
# remote: seigo: candidate commit cfc34bbc595811034ac7bf18bbafea7c0561e7ea

SEIGO_TOKEN=<operator token> seigo shadow verify 4a8bded46bcaf2cc
SEIGO_TOKEN=<steward token> seigo approve 4a8bded46bcaf2cc   # shows what was verified, and asks
git fetch                                               # origin/main has moved
```

A header works too, and does not put the token into a credential store:
`git -c http.extraHeader="Authorization: Bearer $SEIGO_TOKEN" push ...`. Git's own
credential helper may save a password that worked; use a short-lived token or
`-c credential.helper=` if it should not. Use TLS off the local machine.

## Rules

- **A push never moves a ref of production.** The target branch and every other
  branch that production has are refused, as are tags, other refs, deletions, and more
  than one ref at a time.
- **A new branch name starts a session**, with the code and, if the app has
  `migrations_dir`, the database. Pushing the branch again adds to the session and
  voids its witness. History that was pushed cannot be rewritten: use another name.
- **Branches belong to the agent that pushed them.** Two agents can use the same name
  and get two sessions.
- **Fetching shows the target branch and nothing else**, whatever else the repository
  holds. Seigo checks each request before Git sees it: a client can only ask for commits
  in the history of the target branch, and an object that is hidden gives the same answer
  as one that does not exist. Shallow clones work; `--shallow-exclude` and partial
  clones (`--filter`) do not. An app of another tenant, one without `git_remote` and one that does not exist
  give the same answer, 404.
- A quarantined agent can neither push nor fetch. A server without authentication does
  not serve the remote.
- For a session with other surfaces, create it first with `seigo shadow create --app
  billing --git-remote` and push to the branch that the answer names.

A push is limited to 512 MiB and 15 minutes, an agent to 8 transfers at once and the
server to 64. All pushes of one session together may take 1 GiB; a session that is full
has to be discarded. A push that is refused leaves no objects behind. The server checks every object (`receive.fsckObjects`) and runs no hook.
The session limits (`shadow.limits`) count pushed sessions like any other.

## Limits

- The credential is the bearer token, or a client certificate. Capability leases are not
  Git credentials, and `git` cannot make DPoP proofs, so the remote does not work with
  `--require-dpop`.
- Turning it on shows the whole history of the target branch to every agent of the app's
  tenant.
- The quarantine borrows production's objects. An agent that already knows the ID of an
  object on a hidden branch can refer to it in a commit. It cannot fetch it, but a verify
  command can print it.
- Each session has a repository of its own. A branch built on another branch of yours
  that is not promoted yet is refused with "missing necessary objects", because Git
  leaves out what it believes the remote has. Put both into one branch, or wait for the
  promotion.
- Seigo does not mirror a Git host. The operator keeps `repository` up to date and
  publishes what was promoted.
- Git LFS, shallow production repositories, signed pushes and push options are not
  supported.
