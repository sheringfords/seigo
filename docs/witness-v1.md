# Execution Witness v1

An Execution Witness is one JSON file that says what Seigo saw of one effect:
what was allowed, what was sent, how it ended, and what is **not** claimed. It
is signed. Anyone with the issuer's public key can check it offline, without
Seigo. The usual file name is `.seigo-witness.json`; the schema is
`seigo.execution-witness.v1`.

Two verifiers exist and share no code: `seigo witness verify` (Go) and
[`tools/execution-witness-verify.mjs`](../tools/execution-witness-verify.mjs)
(Node 18 or later, no packages). Both pass the same
[vectors](../protocol/vectors/witness/v1/README.md).

## Use it

```bash
seigo witness key                      # <key_id>=<base64>: give this to whoever verifies
seigo witness export --run <run-id> --out .seigo-witness.json
seigo witness export --session <session-id>             # the promotion of a shadow session
seigo witness export --run <run-id> --session <session-id>   # one API call of that promotion
seigo witness export --run <run-id> --format in-toto    # in-toto Statement in a DSSE envelope

seigo witness verify .seigo-witness.json --key <key_id>=<base64>
node tools/execution-witness-verify.mjs .seigo-witness.json --key <key_id>=<base64>
```

| Exit code | Meaning |
|---|---|
| 0 | Intact, and signed by a key that you pinned with `--key` |
| 1 | Invalid |
| 2 | Wrong usage, for example a `--key` whose ID is not that of its key |
| 3 | Intact, but **not** signed by a pinned key |

**Never treat 3 as success.** The file contains a public key, and anyone can make
a file that agrees with the key inside it. Get the pin from the operator, not
from the file.

In CI, keep the pin and the verifier where the author of a pull request cannot
change them: a repository variable, and the base branch.

```yaml
- uses: actions/checkout@v4
  with: { ref: "${{ github.event.pull_request.base.sha }}", path: trusted }
- uses: actions/checkout@v4
  with: { path: candidate }
- run: |
    node trusted/tools/execution-witness-verify.mjs candidate/.seigo-witness.json \
      --key "$SEIGO_WITNESS_KEY" | tee result.json
    test "$(jq -r .finality result.json)" = confirmed
  shell: bash # with pipefail
  env: { SEIGO_WITNESS_KEY: "${{ vars.SEIGO_WITNESS_KEY }}" }
```

A witness says that an effect happened. It does not say that it is the effect
this pull request is about: compare `run_id`, `target` and the digests with what
you expect, and remember that an old witness stays valid.

## The file

| Field | Content |
|---|---|
| `schema` | `seigo.execution-witness.v1` |
| `witness_id` | 64 hex digits, see below |
| `issued_at` | UTC time of the export |
| `issuer` | `key_id`, `alg` (`ed25519`), `public_key` (base64 of 32 bytes) |
| `subject` | `kind` (`effect`, `run`, `promotion`, `session`), `run_id`, `action`, `tool`, `target`, `effect_class` (`read_only`, `idempotent`, `non_idempotent`, `pivot`), `idempotency_key`, `args_digest`, `intent_digest`; optional `session_id`, `tenant`, `attempt` |
| `authorization` | `decision` (`allow`, `deny`, `approval_required`), `policy_digest`, `taint`; optional `policy_rev` |
| `execution` | `finality`, `events`, `root`; optional `assurance` (`reported`, `probed`, `independently_verified`) |
| `evidence` | List, may be empty, of `kind`, `verdict`, `artifact_digest`, `at` |
| `claim_boundary` | `observed`, `verified`, `not_claimed`: lists of text. `not_claimed` is never empty |
| `signature` | `alg`, `key_id`, `value` (base64 of 64 bytes), and nothing else |

Every field is required unless it says optional. An unknown top-level field is an
error. An unknown nested field is allowed and signed like the rest, except in
`signature`, which nothing signs.

Digests are `sha256:` and 64 lowercase hex digits. Times are RFC 3339 in UTC with
`Z`. Base64 is the standard alphabet with padding.

### JSON

[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) with a smaller number domain.
Numbers are integers from -(2^53-1) to 2^53-1, written as `0` or without a
leading zero. `1.0`, `1e3` and `-0` are errors, not other spellings. Amounts
belong in strings. Duplicate keys, lone surrogates, invalid UTF-8, a byte order
mark, more than 128 levels and more than 16 MiB are errors. White space is free.

A parser that quietly repairs any of these must not be used to verify.

### Hashes and signature

`JCS(x)` is the canonical form of `x`, `\0` a zero byte, `||` concatenation.

- `key_id` = `sha256:` + hex(SHA-256(the 32 bytes of the public key)).
- Event: `hash` = hex(SHA-256(`seigo.event.v1\0` || JCS(event without `hash`))).
  `seq` counts from 0 without a gap. `prev` is the `hash` of the event before, and
  `""` in the first.
- `root` is the RFC 6962 tree hash over the events in order. A leaf is
  SHA-256(`0x00` || the 32 bytes of `hash`), a node SHA-256(`0x01` || left ||
  right), and a list is split at the largest power of two below its length.
- `witness_id` = hex(SHA-256(`seigo.execution-witness.v1\0` || JCS(witness
  without `witness_id` and `signature`))).
- `signature.value` is the Ed25519 signature of the 32 bytes of `witness_id`.

### Outcome

| `finality` | Needs |
|---|---|
| `confirmed` | `target_reported`, `independently_verified` or `probe_confirmed_committed`, and no `failed`, `uncertain`, `verification_failed` or `probe_confirmed_absent` after it |
| `failed` | None of those three after the last `failed` event |
| `uncertain` | Nothing. It is an honest answer, not an error |
| `reconciled_committed`, `reconciled_absent` | `reconciled`, and no `dispatched` or `uncertain` after it |

A witness with both `probe_confirmed_committed` and `probe_confirmed_absent`
needs `reconciled` after them, unless it is `uncertain`. `assurance` needs an event
of its kind. Verifiers check all of this: a signature does not excuse a claim that
the events contradict. Other event types are allowed and prove nothing.

`target_reported` is what the target said. It is no independent proof.

### in-toto

With `--format in-toto` the witness, unchanged, is the `predicate` of an in-toto
Statement v1, in a DSSE envelope signed by the same key.

- `predicateType` is `https://seigo.dev/attestation/execution-witness/v1`. The one
  subject has the digest `sha256: <witness_id>`: it is the witness itself, not a
  build artifact.
- `payloadType` is `application/vnd.in-toto+json`, `keyid` is `key_id`, and there is
  exactly one signature.

Both verifiers find out the format themselves and check both signatures.

## What an export contains

`seigo witness export` reads the store, so it runs where `seigo serve` does. It
verifies the signed events again and refuses if they do not support the outcome.
A run that is not finished has no witness.

- Events carry type, time, and the type, number, hash and key of the signed event
  they come from. Summaries, inputs and outputs stay out, because they can hold
  secrets. Names and keys pass the same redaction as proofs do.
- `args_digest` is the digest that the run was admitted with.
- `policy_digest` is SHA-256(`seigo.policy.v1\0` || JCS(`policy_rev`)). A command of
  `seigo run` does not record its policy: `policy_rev` is then `unrecorded`, and
  `not_claimed` says so.
- `effect_class` is not on record for a run. It is taken from the configuration if
  that is still the one of the admission, and is otherwise `pivot`, the most
  restrictive. `compensatable` and unclassified effects are `non_idempotent`.
- `taint` holds the labels that the caller presented, not those that Seigo keeps for
  its session.
- A shadow session is exported once it was promoted. A partial promotion is
  `uncertain`. The digests of the session's witness and receipt are in `evidence`.
- A run that was reconciled as `rolled_back` cannot be exported: v1 has no word for
  it.
- After the server's key changed, `--event-key <old signing.pub>` lets old events
  verify. The witness is signed with the new key.

What it does not show: that the target did what it said, that the effect happened
only once, or that nothing happened that Seigo did not see. There is no way to see
that a witness was withheld.

The witness itself does not say whether its key was stolen. `seigo verify --key-history` refuses
the witness of a key that the operator marked. With `--anchor`, `--anchor-proof` and `--bundle` it also checks
that the events of a run are in the [anchor log](keys-and-anchors.md#check-a-run-against-the-anchor). The format has not changed: v1 is Ed25519 only.

## Mod proofs

The witness of a promotion, and of each API call in it, carries a mod proof if the app protects tests with
`verifier_test_paths` and the session changed code. It is one entry of `evidence` with the kind
`seigo.mod-proof.v1`. It says which patch was promoted, what the patch added to production, and which tests the candidate could not change.
v1 allows and signs an extra nested field, so both verifiers accept the witness, and an older one does too.

| Field of the entry | Content |
|---|---|
| `artifact_digest` | `sha256:` + hex(SHA-256(`seigo.mod-proof.v1\0` \|\| JCS(`mod_proof`))) |
| `mod_proof.schema` | `seigo.mod-proof.v1` |
| `mod_proof.patch_digest` | Covers the base, the candidate, the combined tree, the database changes and the API calls |
| `mod_proof.capability_diff` | `added` and `removed`, sorted: `code:<ref>`, `database:change`, `api:<target>`. A promotion only adds, so `removed` is empty |
| `mod_proof.verifier_test_paths_digest` | Covers the configured paths, and the name, mode and Git blob of each protected file |

`seigo witness verify <file> --key <pin> --mod-proof` also requires exactly one mod proof, checks its digest and form, and
prints it. The code of a refusal is then `mod_proof`, or one of those below. The check works offline. The Node verifier checks the
signature over the entry, but not the digest inside it.

The proof does not say that the tests are good, or that the patch is safe.

## Error codes

Both verifiers print a JSON object on standard output, with `error` if the file is
invalid. A file with several faults may give any one of their codes.

| Code | Meaning |
|---|---|
| `too_large` | More than 16 MiB |
| `invalid_utf8` | Not UTF-8 |
| `malformed_json` | Not JSON |
| `too_deep` | More than 128 levels |
| `bad_number` | Not a canonical integer within 2^53-1 |
| `duplicate_key` | An object has a key twice |
| `lone_surrogate` | Half of a UTF-16 pair |
| `unsupported_schema` | Another schema or version |
| `unsupported_alg` | Not Ed25519 |
| `unknown_field` | A field that v1 does not have |
| `missing_field` | A required field is absent |
| `bad_field` | A field has a wrong type or value |
| `key_id_mismatch` | A key ID is not that of the public key |
| `event_seq` | No events, or not numbered from 0 |
| `event_prev` | An event does not follow the one before it |
| `event_hash` | An event was changed |
| `merkle_root` | The root is not that of the events |
| `witness_id_mismatch` | The witness was changed |
| `bad_signature` | The signature does not verify |
| `claim_boundary` | `not_claimed` is empty |
| `finality` | The events contradict the outcome |
| `assurance` | No event of the claimed kind |
| `envelope` | The DSSE envelope or the Statement is wrong |
| `bad_pin` | A pinned key does not have the ID it was given under |
