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
  stripe: { base_url: https://api.stripe.com, effect: idempotent, dedupe_retention: 24h }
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

**A profile cannot run a replay or use a PostgreSQL copy**, because both need a
network. It refuses such orders. Use `--sandbox` for them, or for other limits.

**`--sandbox-profile unshare`** (Linux, no image) gives each command namespaces
of its own, without network, and ends all its processes. It hides **no files**:
the candidate runs as the worker's user and can read the worker's key. It needs
a kernel that lets ordinary users create user namespaces.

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
and what it verified before can no longer be promoted. If somebody may have
read its key, make a new key too: a clone that has the same key and learns the
new number is the same worker to Seigo. `seigo verifier revoke` ends one, and
`seigo quarantine verifier-1` stops one at once.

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
  isolation and does not test that it holds. `--sandbox` is only the words put
  before each command. A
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
