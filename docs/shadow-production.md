# Shadow Production

*[Experimental](security-model.md#what-is-hardened-and-what-is-experimental).* An agent works on copies of your code, your database and your APIs. Production changes only after the checks pass and a steward promotes the result. Each of the three surfaces is optional, so an app without a Git repository works too.

![A session goes from create to work, verify and promote. A failed check sends it back to work.](shadow-session.svg)

- **Work.** The agent commits code and migrations, and calls APIs that answer with simulated replies. Nothing reaches a real target.
- **Verify.** Seigo merges the work with the current `main`, runs the migrations on a fresh copy, runs your tests and SQL invariants, and replays recorded traffic. If all of it passes, Seigo signs a witness.
- **Promote.** Seigo checks the witness and the live state again, runs the migration in one transaction, moves the branch, and sends each recorded API call once.

`python3 examples/shadow-prod/demo.py` shows all three surfaces with a real Git repository (it needs Go, Git and Python 3). A session for a billing app ([full example](../examples/shadow-prod/seigo.yaml)):

```yaml
shadow:
  apps:
    billing:
      stewards: [release-manager]
      repository: /srv/billing
      target_ref: refs/heads/main
      migrations_dir: migrations
      verify_command: ["python3", "-m", "unittest"]
      verifier_test_paths: [tests/]
      verifier_absent_test_paths: [unittest.py]
      database:
        driver: postgres
        dsn_env: BILLING_DSN
        promotion_dsn_env: BILLING_APP_DSN
        invariants:
          - { name: no negative invoice, query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", equals: "0" }
      api:
        - { target: stripe, allow: ["POST /v1/refunds"], max_calls: 1, exclusive: true }
      replay:
        capture: [billing-api] # a target; list the reads to record in its read_only_routes
        serve_command: ["python3", "server.py"]
        ignore_json_paths: ["$..generated_at"]
        sensitive_fields: [email]
```

```bash
export SEIGO_TOKEN=<agent token>
seigo shadow create --app billing
SEIGO_TOKEN=<operator token> seigo shadow verify <session>
SEIGO_TOKEN=<steward token> seigo show <session>          # what was verified, and its witness
SEIGO_TOKEN=<steward token> seigo shadow promote --witness <signature> <session> > receipt.json
seigo shadow check-receipt --public-key .seigo/signing.pub receipt.json
```

## More that you can do with it

- **Change a large table.** `CREATE INDEX CONCURRENTLY` runs after the commit, a lock that does not come within 2 seconds ends the attempt, and a dropped column does not pass because one of the same name comes back. See [database changes](shadow-databases.md).
- **Copy a large database fast.** Copies come from `pg_dump`, from a golden template that PostgreSQL 18 can clone, or from a Neon branch. The report shows the locks, rewrites and rows of the migration. See [how the copies are made](shadow-databases.md#how-the-copies-are-made).
- **Hide sensitive columns.** `masking` replaces e-mail addresses and other columns before an agent gets a copy, and a table with the label `sensitive` is not copied without it. See [hide sensitive columns](shadow-databases.md#hide-sensitive-columns).
- **Use a managed PostgreSQL server.** `isolation_mode: managed_postgres` works where you cannot close every database to `PUBLIC`. See [what it checks](shadow-databases.md#a-managed-postgresql-server).
- **Use another database.** A build of your own can register a surface for a database that is neither PostgreSQL nor SQLite. See [a database of another kind](shadow-databases.md#a-database-of-another-kind).
- **Push with plain Git.** With `git_remote: true`, agents on any machine clone from Seigo and push back to it. A push starts a session and never moves a production branch. See [the Git remote](git-remote.md).
- **Keep what a steward learned.** `seigo shadow disengage` records why a session or call was stopped, and `seigo shadow rule` turns that into a rule for later sessions and for live calls through `/proxy` and `/mcp`. Rules can watch before they refuse, and count what they catch; operators can also list rules, switch their mode and mark false rejects with `seigo shadow`. A steward writes each rule: Seigo infers none. See [rules](shadow-rules.md).
- **Protect the tests.** With `verifier_test_paths`, a candidate that changes the tests that judge it is rejected. See [protected tests](shadow-rules.md#tests-that-the-candidate-cannot-change).
- **Verify on another machine.** `seigo verifier serve` runs untrusted code in Docker, Podman or a Linux namespace, on a host without Seigo keys or production credentials. See [remote verifiers](remote-worker-profile.md).
- **Hand over the proof.** `seigo witness export` writes a signed file about a run or a promotion that anyone can check offline. See [Execution Witness v1](witness-v1.md).
