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
  --sandbox "setpriv --reuid=1001 --regid=1001 --clear-groups --no-new-privs"
```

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

- **Seigo brings no sandbox.** `--sandbox` is only the words put before each
  command. You choose what they do. The candidate must run as another user than
  the verifier: one that can read the worker's key can sign its own passing
  result. `--allow-unsandboxed` accepts exactly that risk.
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
