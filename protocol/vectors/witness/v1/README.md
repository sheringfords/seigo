# Execution Witness v1 vectors

`vectors.json` holds the expected results for every verifier of
`seigo.execution-witness.v1`; [the specification](../../../../docs/witness-v1.md)
explains the codes. All data is made up. The keys come from seeds of 32 equal bytes
and must never be trusted outside these tests.

- `canonical`: JSON text in `input`, and either its `canonical` form or the `error`.
- `witnesses`: a file in `input` (or `input_base64`), the `pins` in the form of
  `--key`, and either the `error` or `trusted` (absent means false), `format`,
  `witness_id` and `finality`.

```
go test ./internal/witness
node tools/execution-witness-verify_test.mjs
```

The Go test generates the file again and fails if it differs. After a change that is
meant, run it with `SEIGO_UPDATE_VECTORS=1`. Results of v1 that were published must
not change: that needs a new schema version.
