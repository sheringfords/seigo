# RFC-005: Deterministic Simulation Testing of the Real Kernel

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.6.0) |
| Implementation | `internal/dst/` (`clock.go`, `rng.go`, `fault.go`, `oracle.go`, `backend.go`, `sched.go`, `env.go`), `internal/sim/dst_harness.go` (`sim.RunDST`), `internal/sim/dst_harness_test.go`, `cmd/seigo-sim/main.go` (`--dst --seed --steps`), `internal/server/server.go` (`Options.HTTPClient`, `Options.Now`, `Options.OwnerID`) |
| Depends on | RFC-001 (oracles are the TLA+ invariants) |

## 1. Summary

`internal/dst/` provides the deterministic primitives and `internal/sim/dst_harness.go`
(`sim.RunDST`, invoked via `go run ./cmd/seigo-sim --dst --seed <s> --steps <n>`)
drives the real compiled `server.Server`, `engine.Engine`, `reconcile.HTTPDriver`,
`guard.Kernel`, and SQLite `store.Store` through `dst.FaultyBackend`, `dst.SimClock`,
`dst.SimRNG`, `dst.SimTransport`, and `dst.EffectOracle` with bit-for-bit seed
reproducibility (`TestRunDSTReproducibilityBitForBit`).

`make sim` already runs 5,000 seeded fault schedules. Most of those schedules
drive *re-implementations* of the protocol, such as hand-written CAS sequences
against the store. They do not run the compiled `engine`, `server` and `tx`
code paths under fault.

RFC-005 adopts the FoundationDB / TigerBeetle discipline:

> The production protocol code runs, unmodified, inside a simulator that owns
> every source of non-determinism. Any failing seed reproduces bit-for-bit.

## 2. Sources of non-determinism

| Source | Production | Simulation |
| :--- | :--- | :--- |
| Clock | `time.Now()` | `dst.SimClock`: virtual time that advances only through `Advance(d)` or the scheduler's timers |
| Randomness | `crypto/rand` (run IDs, owner IDs, lease IDs) | `dst.RNG`: seeded PCG stream. IDs are derived from it |
| Network | `net/http` client, stdio pipes | `dst.Network`: in-memory transport with seeded drop-before-write, drop-after-write (TCP EOF after commit), late delivery with a heavy tail (`dst.WirelessProfile`), duplicate and reorder |
| Storage | SQLite WAL / PostgreSQL | `dst.FaultyBackend`: wraps a real `store.Backend` and injects `fail_before`, `fail_after_commit` ("crash after write, before ack") and latency at named points |
| Process crash | `SIGKILL` | `dst.FaultyBackend.KillAt` freezes an instance before or after a durable operation. Every later operation fails, including finalization. Recovery uses a fresh instance on the same store. Context cancellation alone models graceful shutdown, not process death |
| Signing key | random Ed25519 | `ed25519.NewKeyFromSeed(seed)`, so event hashes are reproducible |

The proposed integration supplies these through narrow interfaces injected at
construction time (`engine.Engine.Clock`, `server.Options.Clock`,
`tx.Coordinator.Clock`, `guard.Kernel` managers' `now` functions,
`store.Backend` wrappers). Each interface defaults to the real
implementation, so production behaviour does not change.

```go
type Clock interface { Now() time.Time; After(d time.Duration) <-chan time.Time }
type RNG   interface { Uint64() uint64; Intn(n int) int }
type Fault interface { Should(point string) bool } // seeded per point
```

## 3. Harness

The proposed DST harness (`sim.RunDST(seed, steps)`) must:

1. Build the **real** `engine.Engine`, `server.Server` (via `httptest`
   handlers on the in-memory network), `tx.Coordinator` and `guard.Kernel` on
   a `FaultyBackend` over a temporary SQLite store.
2. A seeded scheduler picks the next step from a weighted menu:
   - submit a run (CLI, HTTP or MCP);
   - duplicate-submit the same key;
   - approve;
   - advance the clock past a lease TTL;
   - crash and restart an instance;
   - run a probe;
   - compensate a saga;
   - reopen the database.
3. The external target is a deterministic in-memory model that counts *applied*
   effects per operation key. This is the ground truth the TLA+ spec calls
   `applied[r]`.
4. After every step the harness checks the oracles below. On a violation `seigo-sim`
   shrinks the run: it takes out steps, faults and heal rounds as long as the same kind of
   violation stays (`sim.ShrinkDST`). Then it prints the schedule that is left as a command:
   `go run ./cmd/seigo-sim --dst --seed <s> --replay pay1+storage_crash@12`. In such a schedule
   `pay1+storage_crash@12` is a payment with key 1, in which the 12th decision about the store
   is a crash. No step depends on the random numbers of another one.

## 4. Oracles

| Oracle | Checks | Source |
| :--- | :--- | :--- |
| Effect count | `applied[key] ≤ 1` for non-idempotent classes; ≤ 1 *distinct* application for `idempotent` (dedupe at target) | `NoDoubleExecution` |
| Transition legality | Every observed `(from, to)` state change of every run is in `store.LegalRunTransitions` | `OnlyLegalTransitions` |
| Terminal immutability | Once terminal, a run's state, disposition and output never change | `TerminalImmutability` |
| Policy | Every dispatched run has `authorized` (and `approved` when required) events before `dispatched` | `NoPolicyBypass` |
| Lease monotonicity | `dispatch_generation` never decreases. No two owners complete the same generation | `MonotonicLeaseOwnership` |
| Compensation | Inverse effects applied ≤ 1 per step | `NoUnreconciledCompensationReplay` |
| Linearizability of the run register | The history of `CreateRunIfNotExists` / CAS calls per key is linearizable against a sequential single-register model (Wing & Gong / Porcupine-style check over the recorded history) | Jepsen-style |
| Honest outcome | No run is `FAILED` whose write is at the target, and none says success whose write is not there | §2.43 of the evidence |
| Proof integrity | Every run's event chain verifies, and a one-byte mutation is detected | existing |

## 5. Reproducibility contract

- **Same seed ⇒ same trace.** The harness hashes the ordered sequence of
  `(step, decision, resulting state, event hash)`. A test runs each seed twice
  and asserts equal hashes.
- No wall-clock reads, no `map` iteration in decision paths (sorted keys), no
  goroutine-scheduling dependence (the harness serialises steps; concurrency
  is simulated by interleaving steps, not threads).
- Real SQLite is kept, rather than an in-memory fake, so that the simulation
  also exercises WAL, `BEGIN IMMEDIATE` and reopen paths. SQLite is
  deterministic for single-connection serialised access.

## 6. Integration with `make sim`

Currently, `make sim` runs the existing 5,000-schedule harness. It has no
`dst_kernel` subsystem. Neither the `--dst` and `--steps` flags shown in the
proposed replay command nor a `make dst` target exists.

Completion requires wiring the simulated environment into production components,
implementing `RunDST` and its replay flags, and adding the `dst_kernel`
subsystem to `make sim`. The production harness must prove repeated-seed trace
equality and the oracles in section 4 before this RFC is marked implemented.

## 7. References

- W. Wilson, "Testing Distributed Systems w/ Deterministic Simulation" (FoundationDB), Strange Loop 2014.
- TigerBeetle, "VOPR: Viewstamped Operation Replicator" simulator design notes.
- J. Wing, C. Gong, "Testing and Verifying Concurrent Objects", JPDC 1993.
- A. Athalye, Porcupine linearizability checker.
- K. Kingsbury, Knossos / Elle (Jepsen checkers).
