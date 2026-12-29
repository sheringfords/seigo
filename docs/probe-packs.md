# Probe Packs

A probe pack is a YAML file that tells Seigo how to ask one API about one run. It holds data
and no code. Use it when no built-in driver fits your API and the `http` driver believes too
much: that driver reads one status or one field, and a pack must prove its answer.

A pack gives one of three verdicts: `CONFIRMED_COMMITTED`, `CONFIRMED_ABSENT` or
`INCONCLUSIVE`. Every answer that leaves room for doubt is `INCONCLUSIVE`, and the run stays
`UNCERTAIN`.

## Use a pack

1. Write the pack.
2. Run `seigo probe verify <pack.yaml>`. It checks the file and tries it on a lying server on
   this machine. It sends nothing to your API.
3. Run it again with `--attest <file>`. Seigo signs the result with the key of the server.
4. Name the pack, the attestation and the printed key in `seigo.yaml`.

```bash
seigo probe verify refunds.pack.yaml
seigo probe verify refunds.pack.yaml --attest refunds.pack.json
```

```yaml
probe:
  pack:
    pack_file: /etc/seigo/refunds.pack.yaml
    pack_attestation: /etc/seigo/refunds.pack.json
    pack_key: <base64 of the 32-byte public key>
    secret_refs: [{ name: acme, provider: env, ref: ACME_KEY, header: Authorization, format: "Bearer {{secret}}" }]
```

`seigo serve` refuses a pack without an attestation, with a signature of another key, or with
one changed byte. After an upgrade that changes the cases, run `seigo probe verify` again.

| Exit code | Meaning |
|---|---|
| 0 | Every case passed |
| 1 | The pack was refused. Nothing was signed |
| 2 | Wrong usage, or the file cannot be read |

`--json` prints the report as JSON.

## The file

```yaml
schema: seigo.probe-pack.v0
name: acme-refunds
request:
  method: GET
  origin: https://api.acme.example
  path: /v1/refunds
  query: { reference: "{{.idempotency_key}}" }
  headers: { Accept: application/json }
  timeout: 10s
correlation: { token: "{{.idempotency_key}}", pointer: /metadata/reference }
items: /data
pagination: { has_more: /has_more, link: true }
created: { pointer: /created, format: unix, clock_skew: 5m }
present_when: [{ pointer: /status, in: [succeeded, pending] }]
absent_when: [{ pointer: /data, empty: true }]
max_body_bytes: 65536
```

| Field | Rule |
|---|---|
| `request.method` | `GET` or `HEAD` |
| `request.origin` | A literal scheme and host. `http` only for a loopback IP address |
| `request.path`, `query` | May hold `{{.run_id}}` and `{{.idempotency_key}}`, and no other placeholder |
| `request.headers` | `Accept`, `Accept-Language`, `User-Agent` and `*-Version` |
| `request.redirects` | Only `refuse`, which is the default |
| `request.timeout` | At most 30 seconds. The default is 10 seconds |
| `correlation` | `token` must hold the run ID or the key, and the request must ask for exactly that token. `pointer` is where a record repeats it |
| `items` | Where the list of records is. `""` is the whole answer. Without `items` the answer is one record |
| `pagination` | Required with `items`: where the answer says that there are more pages, `link` for the header `Link`, or both |
| `created` | When the record was made: `rfc3339`, `unix`, `unix_ms` or `http_date`. `clock_skew` is at most 1 hour. The default is 5 minutes |
| `present_when`, `absent_when` | Lists of matchers. All of a list must hold |
| `max_body_bytes` | 1 KiB to 8 MiB. The default is 1 MiB. A larger answer is `INCONCLUSIVE` |

A matcher has a `pointer` and one of `equals`, `in` and `empty: true`. Pointers are JSON
Pointers (RFC 6901). They are exact: a missing field, another type or another spelling of a number
matches nothing and refutes nothing. In a list the pointers of `correlation`, `created` and
`present_when` start at the record. Those of `absent_when` start at the whole answer.
With `HEAD` a pointer is `/` and the name of a header in lower case.

A pack holds no credentials. Put them into `secret_refs`. Seigo sends them in a header, to the
origin of the pack only.

## What a verdict needs

All answers need the status 200, one JSON value without duplicate keys, no `Age` from a cache, and no sign of
another page.

- **`CONFIRMED_COMMITTED`** needs a record with the token of the run, byte for byte. Its time must not be before
  the run began, less `clock_skew`, and `present_when` must hold.
- **`CONFIRMED_ABSENT` in a list** needs an empty list. A list with the records of others means that the
  API did not filter by the token, so the record may be missing for that reason.
- **`CONFIRMED_ABSENT` for one record** needs a record that repeats the token and says that nothing happened.
  `absent_when` must want another value than `present_when` in the same field.

A 404 never proves absence: an API also answers 404 to a key that may not see the record.

An absent verdict does not show that the first request cannot arrive later. The
[timing assumption](provider-contracts.md#the-timing-assumption-of-a-retry-after-absent) holds for packs too.

## The gate

`seigo probe verify` sends the real requests of the pack to a server on `127.0.0.1`. Each of these must be `INCONCLUSIVE`:

| Case | Answer |
|---|---|
| `redirect` | 301 and 302 to an answer that looks right |
| `hidden_404`, `server_error_500`, `rate_limited_429` | The right body with the wrong status |
| `empty_200` | No body, `{}`, `null` or `[null]` |
| `has_more_truncation`, `link_next_truncation` | One page of several |
| `near_miss_id` | A token that is longer, shorter or in another case |
| `pre_run_timestamp` | A record from before the run, or without a time |
| `malformed_json` | Cut off, repeated or wrapped JSON |
| `timeout` | An answer that does not end |
| `oversized_body` | Valid JSON over the limit |

`sanity_present` must be `CONFIRMED_COMMITTED` and `sanity_absent` must be `CONFIRMED_ABSENT`, so a pack that settles
nothing fails. In each case the driver must send exactly one request, to the URL of the pack.

The gate tests the pack against answers that Seigo makes from the pack. It does not know your API. If the
documentation of the API is wrong about a field, the gate cannot find that.

## What a pack cannot say

- Pages that only a cursor marks, without `has_more` or `Link`.
- Inputs of the call, such as an amount. An agent chooses them.
- A search through several pages, or two requests.
