# Seigo RFCs

| RFC | Title | Implementation |
| :--- | :--- | :--- |
| [RFC-001](RFC-001-formal-state-machine.md) | Formal state machine (`spec/SeigoKernel.tla`) | `internal/store/statemachine.go`, `internal/tx/statemachine.go` |
| [RFC-002](RFC-002-fencing-and-effect-taxonomy.md) | Effect taxonomy & the boundary of fencing | `internal/config/effect.go` + enforcement in engine/server/proxy |
| [RFC-003](RFC-003-capabilities-and-zero-secret-broker.md) | Attenuated capabilities & zero-secret broker | `internal/broker/`, `internal/lease/` |
| [RFC-004](RFC-004-ifc-and-airlock-taint-tracking.md) | IFC & airlock taint containment | `internal/ifc/`, `internal/airlock/` |
| [RFC-005](RFC-005-deterministic-simulation-testing.md) | Deterministic simulation testing | `internal/dst/`, `internal/sim/dst_harness.go` (`sim.RunDST`, `seigo-sim --dst`) |
| [RFC-006](RFC-006-seigo-effect-wire-protocol.md) | Seigo Effect Wire Protocol v1 | `internal/protocol/`, `seigo connect` |

RFCs are numbered in dependency order. Each RFC names the invariants it relies on
from RFC-001 so that changes to the kernel state machine can be traced to every
dependent design.
