# Seigo RFCs

| RFC | Title | Status | Implementation |
| :--- | :--- | :--- | :--- |
| [RFC-001](RFC-001-formal-state-machine.md) | Formal state machine (`spec/SeigoKernel.tla`, `spec/SeigoSaga.tla`) | Implemented (`v0.6.0`) | `internal/store/statemachine.go`, `internal/tx/statemachine.go`, `internal/effectkernel/` |
| [RFC-002](RFC-002-fencing-and-effect-taxonomy.md) | Effect taxonomy & the boundary of fencing | Implemented (`v0.6.0`) | `internal/config/effect.go` + enforcement in `internal/effectkernel/` |
| [RFC-003](RFC-003-capabilities-and-zero-secret-broker.md) | Attenuated capabilities & zero-secret broker | Implemented (`v0.6.0`) | `internal/broker/`, `internal/lease/` |
| [RFC-004](RFC-004-ifc-and-airlock-taint-tracking.md) | IFC & airlock taint containment | Implemented (`v0.6.0`) | `internal/ifc/`, `internal/airlock/` |
| [RFC-005](RFC-005-deterministic-simulation-testing.md) | Deterministic simulation testing | Implemented (`v0.6.0`) | `internal/dst/`, `internal/sim/dst_harness.go` (`sim.RunDST`, `seigo-sim --dst`) |
| [RFC-006](RFC-006-seigo-effect-wire-protocol.md) | Seigo Effect Wire Protocol v1 | Implemented (`v0.6.0`) | `internal/protocol/`, `seigo connect` |
| [RFC-007](RFC-007-zero-trust-mesh.md) | Multi-Machine Zero-Trust Mesh | Implemented (`v0.7.0`) | `internal/server/mtls.go`, `internal/lease/dpop.go`, `internal/notify/`, `internal/store/leader.go` |
| [RFC-008](RFC-008-verifiable-agent-memory.md) | Verifiable, Rollback-Safe Agent Memory | Implemented (`v0.7.0`) | `internal/memory/` (`/v1/memory/*`) |
| [RFC-009](RFC-009-inference-aware-speculation.md) | Inference-Aware Execution & Safe Speculation | Implemented (`v0.7.0`) | `internal/speculate/` |
| [RFC-010](RFC-010-transactional-multi-agent-git.md) | Transactional Multi-Agent Git & Deploy Probes | Implemented (`v0.7.0`) | `internal/gitfence/`, `internal/reconcile/git.go`, `internal/reconcile/deploy.go` |
| [RFC-011](RFC-011-conformance-and-inspector.md) | Cross-Language Wire Conformance & Read-Only Inspector | Implemented (`v0.7.0`) | `protocol/vectors/v1/`, `sdk/python/test_vectors.py`, `sdk/ts/test_vectors.mjs`, `cmd/seigo-inspect/` |

RFCs are numbered in dependency order. The Status column records the version in which each RFC was first implemented (several have since been updated through v1.5.x). Each RFC names the invariants it relies on
from RFC-001 so that changes to the kernel state machine can be traced to every
dependent design.
