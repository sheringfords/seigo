# Unattended remote workers

This is a set of settings for agents that work on other machines with nobody
watching. `seigo doctor --remote` checks a running server against it.

The idea: agents hold no production credential, the Seigo server runs none of
their code, and another machine, the **verifier**, runs it and holds nothing
worth stealing.

| Machine | Holds | Runs agents' code |
| :--- | :--- | :--- |
| Agent's machine | its own Seigo token, copies | yes |
| Seigo server | signing key, production credentials, the ledger | **never** |
| Verifier | its own key, the server's *public* key, a copy of the database during a job | yes, in your sandbox |

## 1. The server

```yaml
# seigo.yaml
targets:
  stripe: { base_url: https://api.stripe.com, effect: idempotent, dedupe_retention: 24h, policy: { default: allow } }
shadow:
  apps:
    billing:
      stewards: [release-manager]            # required: who may promote
      repository: /srv/billing
      target_ref: refs/heads/main
      verify_command: ["python3", "-m", "unittest"]   # runs on the verifier
      verifier_url: https://verifier.internal:7800
      verifier_worker_id: verifier-1
      verifier_ca_file: /etc/seigo/verifier-ca.pem    # optional: a private CA
      api:
        - { target: stripe, allow: ["POST /v1/refunds"], max_calls: 1, exclusive: true }
```

Start it with authentication, and without `--allow-shell-actions` and
`--allow-local-shadow-verify`. Once `verifier_url` is set, Seigo never runs
that app's candidate itself, not even when the verifier is down.

## 2. The verifier

```bash
# On the verifier. It prints the public key.
seigo verifier keygen --key-file /etc/seigo-verifier/worker.key

# On the Seigo server. It prints the incarnation, here 1.
seigo verifier enroll --worker-id verifier-1 --public-key <key> --state <dir>

# On the verifier, with a copy of the server's .seigo/signing.pub.
seigo verifier serve --worker-id verifier-1 --incarnation 1 \
  --key-file /etc/seigo-verifier/worker.key --authority-key /etc/seigo-verifier/signing.pub \
  --listen 0.0.0.0:7800 --tls-cert cert.pem --tls-key key.pem \
  --sandbox-profile docker --sandbox-image candidate-tests:1
```

**`--sandbox-profile docker` or `podman`** starts a new container for every
command: no network, no capabilities, a read-only image, 256 processes, 512 MB
of memory, this worker's own user, and only the job's directory and database
copy from this machine. The image needs the tools that `verify_command` uses,
and must be on the machine already: it is never pulled. The container is removed
when the command ends or is out of time. The worker must not run as root, and
tries the profile before it starts to listen.

**Replays and PostgreSQL copies work without a network.** For a command that needs
one, the verifier makes a directory with Unix sockets that only this command sees.
A second helper (Seigo again) runs beside the command, as the same user, and
connects them to the sandbox's own loopback:

- `SEIGO_SHADOW_DATABASE` is an address on `127.0.0.1:25432`. It leads to the
  server in `--postgres-dsn-env`, and only with the login and to the database of
  this copy. The verifier does the TLS to that server, if the address asks for it.
  A client can state the usual session settings when it connects, but not `options`.
  Requests to cancel a query are refused; set `statement_timeout` instead. After the
  first 16 connections, 20 more can open per second; others wait.
- `SEIGO_SHADOW_ADDR` is `127.0.0.1:28080`. The app can listen there, or on another
  loopback port that it writes to `SEIGO_SHADOW_ADDR_FILE`.

A container gets the helper as a read-only file, so the verifier must run on Linux
and `seigo` must be a static build, like those of `make build`. Otherwise the
profile refuses replays and PostgreSQL copies, `check-sandbox` says why, and
`serve` does not start with `--postgres-dsn-env`. A socket's path is limited to 103
characters, so keep `--work-dir` short.

**`--sandbox-profile unshare`** (Linux, no image, needs `unshare` of util-linux)
gives each command new user, PID, mount, IPC and network namespaces, and ends
all its processes. The network namespace has no way out:

- `--sandbox-network none` (default): no interface is up.
- `--sandbox-network loopback`: `127.0.0.1` works, but only between the
  processes of one command, for tests that start a server of their own. The
  verifier's own loopback is another one.

A replay and a PostgreSQL copy turn loopback on for their commands, with either
setting.

Before every command, a small helper inside the namespaces (Seigo itself) checks
that nothing but loopback is up, gives up all capabilities and forbids new ones.
If something is wrong, the command does not run.

**Files.** On a kernel with Landlock (5.13 and later, unless it is switched off)
the helper also takes away every file except these:

- to read and write: the job's directory, its database copy, and an empty
  directory of its own, which is `HOME` and `TMPDIR`;
- to read and execute: `/usr`, `/bin`, `/sbin`, `/lib*`, `/nix/store`, and the
  parts of `/etc` that programs need to start, such as `/etc/passwd` and the
  public certificates;
- `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom`.

So `/tmp`, `/opt`, `/dev/shm`, home directories and the rest of `/etc` are out of
reach. If a test needs tools from elsewhere, name their directory with
`--sandbox-read /opt/go` (repeatable). At start, the verifier tries to read its
own key, its chain and its TLS key from inside, and does not start if it can. It
does not look for sockets.

Without Landlock, candidates can read whatever the worker's user can, the
worker's key included, and `verifier serve` refuses to start. If you accept
that, add `--allow-files-exposed` and `--allow-sockets-exposed`.

Landlock is not a container:

- it does not control `chmod`, `chown`, `touch` or `stat`. The candidate runs as
  the worker's user, so it can change the mode of a file that it cannot open;
- before kernel 6.2, a file that is out of reach can still be emptied with
  `truncate`;
- **below Landlock ABI 9 it does not control connecting to a Unix socket**, and
  most kernels are below: Ubuntu 24.04 with Linux 6.8 has ABI 4. What listens
  there is outside the sandbox and acts for whoever connects. The user's service
  manager (`/run/user/<uid>/bus`), Docker (`/run/docker.sock`) or an SSH agent is
  then a way out, **also to the worker's key**. So `verifier serve` refuses to
  start there. If you want it, run the verifier as a user of its own, with no login
  session and no lingering (`loginctl disable-linger`), and in no group that opens
  such a socket, and add `--allow-sockets-exposed`. `check-sandbox` names the ABI
  and calls the profile `partly confined`. From ABI 9 on, Landlock blocks these
  connections.

For code that you do not trust, use a container.

It needs a kernel that lets ordinary users create user namespaces. Ubuntu 23.10
and later stop that with AppArmor; allow it with an AppArmor profile for
`unshare`, or for the whole machine with `sysctl
kernel.apparmor_restrict_unprivileged_userns=0`.

**See what a machine can do** before you choose. This tries the profiles and
exits with 1 if none works, or if the one you name does not. On macOS, `unshare`
is reported as unavailable, and `verifier serve` refuses to start with it.

```bash
seigo verifier check-sandbox --sandbox-image candidate-tests:1
seigo verifier check-sandbox --sandbox-profile unshare --sandbox-network loopback
```

### Your own sandbox

`--sandbox "/usr/local/bin/run-candidate"` takes the place of a profile. **It
should start a fresh container for every command**, or give it
its own PID namespace and cgroup, with no network. Seigo puts these words before
the command and starts it in the job's directory. `run-candidate` is yours to
write. It has to:

- mount only what the command needs: the current directory, and the directories
  of the paths in `SEIGO_SHADOW_DATABASE` and `SEIGO_SHADOW_ADDR_FILE`, at the
  same paths;
- pass on the `SEIGO_SHADOW_*` variables and the exit code;
- end every process of the container when the command ends or is killed;
- for a replay, let the verifier reach the candidate on the host's loopback
  address, for example by joining a network namespace that both share.

**Why changing the user is not enough.** With `setpriv --reuid=1001`, all
candidates are the same user, one after the other. Seigo kills a command's
process group when it ends, but a program can leave its group (`setsid`). Such a
process stays, and as the same user it can read the next candidate's files and
database copy, stop its processes, or answer for it. A PID namespace or a
container ends with everything in it.

If the sandbox runs as another user who opens the files itself, add
`--sandbox-group <gid>` with that user's group, and make the verifier a member
of it. The job's files are then open to that group. Without it, only the
verifier's own user can open them. Nobody else ever can.

Files go to a private directory in `--work-dir`, or in the system's temporary
directory. Others cannot list it. It is removed on shutdown, but not if the
verifier is killed.

For a PostgreSQL app, the verifier also needs a throwaway PostgreSQL server of
its own to restore copies on: `--postgres-dsn-env <name>`, and `--pg-bin-dir` if
`pg_restore` is not on the `PATH`. Never point it at production's cluster.

`verifier serve` refuses to start when it finds a Seigo signing key or a Seigo
credential in its environment. It cannot recognize other secrets: keep the
machine empty.

**Replace a verifier** when it may be compromised, or was cloned or restored
from a snapshot: enroll it again with `--replaces <current incarnation>` and
start the new one with the new number. The old process is refused from then on,
and what it verified before can no longer be promoted. If somebody may have read its
key, make a new key too. `seigo verifier revoke` ends one, and `seigo quarantine
verifier-1` stops one at once.

### Copies of a verifier

A copy has the same key and the same incarnation, so its signature is genuine.
Its history is not. Every attestation has a number (`chain_seq`) and names the
chain of all that its verifier signed before (`prev_attestation_digest`). Seigo
keeps the last link. When a verifier and its copy have **both** answered, the
second one continues from a link that Seigo does not have. Then Seigo refuses
both, sends them no more database copies, and promotes nothing that this
incarnation verified. Find out what happened, and enroll with `--replaces`.

- The verifier keeps its end of the chain next to its key (`<key file>.chain`,
  or `--chain-file`). It must be able to write there. If the file is lost or the
  machine is restored from a snapshot, Seigo sees a copy: enroll it again.
- Lost answers, answers in another order and restarts are not mistaken for a
  copy. After more than 64 lost answers in a row, it has to be enrolled again.
- **A copy that answers alone is not detected**, because the original never
  contradicts it. Whoever has the key and the chain and can also redirect
  `verifier_url` is the verifier. Protect the key.
- Update Seigo and its verifiers together: attestations without a chain are
  refused.

## 3. Check it

```bash
SEIGO_TOKEN=<operator token> seigo doctor --remote --server https://seigo.internal:7700
```

It exits with 0 only if all of this holds:

- authentication is on;
- shell actions and local verification are off;
- every shadow app names its stewards, and at least one can sign in as an operator;
- every app that runs a command or a replay uses an enrolled external verifier;
- every API target of a shadow app has `exclusive: true`.

The running server answers, because its flags are visible nowhere else. If it
cannot be reached, the check fails.

## What a verdict proves

The server sends a signed order: the merged files, a copy of the changed
database, the command and the recorded traffic. The verifier refuses orders
that this server did not sign, that are older than five minutes or that it has
already carried out. It answers with a signed attestation of its ID and
incarnation, the session, the candidate, the command, the exit code and the
replay report. The server checks all of these, and that the key and the
incarnation are the ones enrolled now, before it signs a witness. Anything else
ends in `502 verifier_failed` with no witness.

## What it does not do

- **Seigo is not the sandbox.** A profile asks Docker, Podman or the kernel for
  isolation. Apart from the look at the interfaces and at the worker's own keys
  in the `unshare` profile, it does not test that it holds. `--sandbox` is only
  the words put before each command. A
  candidate that can read the worker's key can sign its own passing result, and
  one that leaves a process behind can tamper with later jobs. `--allow-unsandboxed` accepts exactly that risk.
- **Network access is yours to block.** A candidate that reaches the internet
  can send away the database copy. Give the verifier no route out, and none to
  production.
- **The database copy holds real data**, unmasked, on the verifier for the
  length of a job.
- **The verifier is trusted for its verdict.** Someone who controls it can
  attest that anything passed. The steward's decision, the invariants, the SQL
  and API rules and the scope checks do not depend on it: the server does those.
- Candidates run one at a time, so a slow one delays the others.
- The list of orders already carried out is in memory. After a restart, one that
  is less than five minutes old could be run again. The server accepts no answer
  to it twice.
- The `exclusive: true` check does not find a second target with the same address.
