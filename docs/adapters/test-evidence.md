# Test evidence

Shadow verification runs your own checks. If a fuzzer, a property-test runner, a
static analyzer or a testing agent should have a say as well, make its signed
result a condition of promotion.

## Require it

On the machine of the test engine:

```bash
seigo evidence keygen --key-file fuzz.key      # prints the public key
```

In `seigo.yaml` on the server:

```yaml
shadow:
  apps:
    billing:
      # ...
      evidence:
        - name: fuzz
          public_key: <the public key>
          min_cases: 10000
          max_age: 24h
        - name: codeql
          public_key: <another public key>
```

Keep the private key where the agents that write the changes cannot read it.
Otherwise they can sign their own results.

## Provide it

```bash
seigo shadow verify <session>
seigo shadow status <session> > session.json

# on the engine's machine: test exactly that candidate, then
pytest --junitxml=report.xml
seigo evidence sign --key-file fuzz.key --session session.json --name fuzz --kind property \
  --engine hypothesis --format junit --report report.xml > bundle.json

seigo shadow evidence <session> bundle.json
seigo approve <session>   # as a steward; shows what was verified, and asks
```

`--format` reads `junit`, `sarif` and `go-test-json`. For anything else give
`--cases` and `--failures`. A cut-off report, a crashed analyzer or an empty run
does not pass.

`session.json` names the candidate: the tree of the code, the database changes
and the API calls. This works the same for an agent without a Git repository.

## The rules

- A bundle is about one witness. Change the candidate, the configuration or the
  rules, or verify again, and the engines have to run again.
- A failure is final for that witness. A later pass does not replace it.
- Too few cases, an old result or a missing one stops promotion with
  `409 evidence_required`. Production and the witness stay as they are.
- The receipt names the digest of each bundle. `seigo shadow check-receipt`
  compares them.

## Limits

- Seigo checks who signed, not whether the engine is good, or whether it really
  tested the tree that it names. The report itself stays with the engine; only its
  digest is signed.
- An engine's failure counts only if somebody submits it. Let the engine's own
  pipeline do that, not the author.
- To revoke a key, change `public_key`. That also voids open witnesses.
