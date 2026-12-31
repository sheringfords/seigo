# Signing keys and anchors

A server signs its records with one key. This page says how to protect the key, change it,
and limit what a thief can do with it. The commands are run as tests with the real program
(`TestKeyRotationAndAnchors`, `TestEncryptedKeyOfAServer`, `TestSignerCommand`).

A signature shows who had a key, and not when. Whoever steals the key can write a new history
with old dates. An **anchor** is a copy of the signed log roots in a place that the server cannot
change. With it, a rewritten history shows.

## The files

| File in `<state>` | Content |
| :--- | :--- |
| `signing.key` | The private key, in plain PKCS#8 or encrypted |
| `signing.pub` | Its public key |
| `keys.json` | The key history: every key with its version, and which ones were stolen |
| `signing.v<N>.key` | The private key of an old version. Destroy it when no backup needs it |
| `signing.next.key` | Only there while a change is open. No server starts then: run `seigo key rotate` again |

## Encrypt the key

Stop every server first. The passphrase has at least 12 bytes. It stands in a file that only its
owner can read (mode 0600 or 0400).

```bash
seigo key encrypt --passphrase-file /run/secrets/seigo-passphrase
export SEIGO_KEY_PASSPHRASE_FILE=/run/secrets/seigo-passphrase
seigo serve
```

- The file format is `seigo.encrypted-key.v1`: PBKDF2-HMAC-SHA-256 with 600,000 rounds, and AES-256-GCM. The
  parameters and the key ID are authenticated too.
- A wrong passphrase and a changed file give the same error. Seigo never makes a new key in their place.
- If the variable is set and the key is plain, Seigo refuses the key. If the key is encrypted and the
  variable is not set, it refuses as well.
- To change the passphrase, run `seigo key encrypt` again with the old one in the variable.
- Encryption protects a copy of the file, such as a backup. It does not protect against somebody who can also
  read the passphrase file or the memory of the server.
- Old backups and disk blocks can still have the plain key. If somebody may have read them, change the key.

## Change the key

[Operations](operations.md#change-the-signing-key) has the whole runbook. The command is:

```bash
seigo key rotate
```

The new key gets the next version in `keys.json`. An encrypted key gives an encrypted new key with the same
passphrase. If the machine stops half way, run the command again: it completes the change with the same new key.

Give `keys.json` to everyone who verifies, in place of single public keys:

```bash
seigo verify p.json --key-history keys.json
```

**`keys.json` has no signature.** Treat it like a public key: get it from the operator over a channel that you trust.

## Anchor the log

```bash
seigo serve --anchor-file /mnt/worm/seigo-anchor.log
seigo serve --anchor-url https://anchor.example/seigo --anchor-interval 1m
```

The server puts all new signed events of its runs into an *epoch*, every 5 minutes by default and when it stops. An epoch is a Merkle tree
(RFC 6962). The server signs its root together with the digest of the epoch before. It writes one line of
`seigo.anchor.v1` to the anchor. The record holds hashes, counts and times, and no inputs or names of runs.

- **A file** must be outside of the state directory. Use storage that the server can only append to.
- **A URL** gets each record by `POST`, signed like a [callback](operations.md#let-seigo-call), with the store and epoch in
  `X-Seigo-Idempotency-Key`. It must be HTTPS on a public address. The receiver must keep the first
  record of each epoch and refuse another one.
- An anchor that does not answer stops nothing. The server prints a warning and sends the missing epochs later.
- `seigo anchor publish --file <log>` does the same once, without a server.

If the anchor holds another root than the store, the server stops publishing to it and prints a warning at each try. One of
the two was changed, or a backup was restored. After a restore that you know of, keep the old file and start
a new one: `seigo anchor publish --new-log --file <new file>`.

### Check a run against the anchor

The operator prints the proof. The check needs no server:

```bash
seigo proof <run> --format json > p.json
seigo anchor prove <run> > p.anchor.json
seigo anchor check anchor.log --key-history keys.json
seigo verify p.json --key-history keys.json --anchor anchor.log --anchor-proof p.anchor.json
```

Get `anchor.log` from the anchor, and not from the server. Give `--anchor` more than once for copies from several
places. Two copies with different roots for one epoch are an equivocation: the server showed two histories.
Such a log is refused.

An [Execution Witness](witness-v1.md) names its events by hash. To check it too, add the bundle:

```bash
seigo verify w.json --key-history keys.json --anchor anchor.log --anchor-proof p.anchor.json --bundle p.json
```

### Move old runs to bundles

`seigo anchor export` writes runs that are over, with the epochs that hold their events, into files of the form `seigo.epoch-bundle.v1`.
Anybody with the public key can check such a file without a server:

```bash
seigo verify epochs-1-12-3fa9c1d07b2e.json --key-history keys.json --anchor anchor.log
```

The check covers the signature of the file, the signed root of each epoch, the signed chain of each run, and that each event is in one of the epochs.
Without `--anchor` it does not show that the epochs are the ones that you anchored. As in a proof, secrets are redacted, and the answers
of targets are there as digests only.

`seigo anchor prune` deletes the runs of a bundle from the store. [Operations](operations.md#move-old-runs-to-bundles) has the steps. Afterwards
`seigo anchor prove <run>` no longer works for those runs: the bundle has the proof. Fetch the log to a file first if your anchor is a URL.

## If a key was stolen

1. Stop every server.
2. Find the earliest time at which somebody else may have had the key. Choose an early one.
3. Mark the key. The last epoch before that time becomes the *checkpoint* of the key:

   ```bash
   seigo key history
   seigo key compromised <key-id> --at 2026-12-24T18:00:00Z --anchor anchor.log
   ```

4. If it is the key in use, run `seigo key rotate`. No server starts with a marked key.
5. Give the new `keys.json` to everyone who verifies. An old copy still trusts the stolen key.
6. Continue with the [runbook](operations.md#change-the-signing-key) from its step 5.

From then on an event of that key counts only if both are true:

- its time is before `--at`;
- it is in an anchored epoch up to the checkpoint.

The second one does the work, because a thief can write any time into an event. Without `--anchor` there is no
checkpoint, and nothing that the key signed counts any more. A second mark can only move the time and the
checkpoint back.

A witness, a receipt and a Merkle attestation have one signature and no place in the log. Those of a stolen key count for
nothing. Check the proof bundle with its anchor proof in their place.

## Keep the key somewhere else

`SEIGO_SIGNER_COMMAND` names a program that signs, such as an adapter for a KMS or an HSM. It is an absolute path without
arguments. Seigo starts it for each request without a shell, writes one JSON object to its input and reads one from its output:

| Request | Answer |
| :--- | :--- |
| `{"schema":"seigo.signer.v1","op":"public-key"}` | `{"algorithm":"ed25519","public_key":"<base64>"}` |
| `{"schema":"seigo.signer.v1","op":"sign","message":"<base64>"}` | `{"signature":"<base64>"}` |

- The program has 10 seconds. If it fails, the event is not signed and the change of the run is not stored.
- Seigo checks each signature before it uses it.
- The program does not get Seigo's tokens and other secrets in its environment.
- Seigo signs inside of transactions. A slow signer makes every change of a run slow, and on SQLite it holds up all writers.
- Before the KMS gets a new key, run `seigo key history` once. Then change the key there and run `seigo key rotate`.

## Algorithms

Every signature is checked with the algorithm of the key that the verifier trusts, and never with one that the record names.

| Algorithm | Used for |
| :--- | :--- |
| `ed25519` | Everything. A server signs only with it |
| `ed25519+ml-dsa-65` (RFC 10073) | The Go interface can sign events, epoch roots, heads and leases with it, in a build with Go 1.27 or later. `seigo serve` refuses such a signer |

`seigo.execution-witness.v1` stays Ed25519 for good. Records of a server are therefore not protected against a quantum
computer yet. Connections are: see [TLS](operations.md#start-the-server).

## Interfaces for a build of your own

These are Go interfaces that use only the standard library in their signatures or Seigo's own types. They are in
`internal/`, so they need a build inside of this repository. Only the signer and the anchor have a flag or a variable of `seigo`.

| Interface | What it does | Rules |
| :--- | :--- | :--- |
| `proof.Signer` | Signs in place of `signing.key` | A bad signature is an error |
| `server.Authenticator` | Identifies callers of an identity provider | Its principals start with its name, as in `oidc:alice`. `principal_tenants` decides the tenant. DPoP mode refuses them |
| `store.AuditSink` | Gets a copy of every signed event, in order | At least once. The copy has the details that the API redacts |
| `store.Replicator` | Reads events and epochs for a follower | Read only. A follower cannot take over |
| `notify.Anchor` | Keeps epoch roots | `Append` returns only when the record is durable |

## What anchors do not show

- That the end of a log is missing. A verifier sees the epochs that it was given. Compare the head that `seigo anchor check` prints with
  that of another copy.
- Events that no epoch has yet, up to `--anchor-interval` long. A thief who has the key at that time can change them.
- What happened at a target. The log has what Seigo recorded.
- Shadow sessions and transactions. Their events are not in the log.
- That the inputs, target and policy in a witness are true. The anchor covers its events.
- Who is right when two roots contradict each other. A thief who can append to the anchor can cause such a conflict. They cannot
  make a false history pass.
