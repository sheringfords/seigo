#!/usr/bin/env bash
# Model-check the TLA+ specs with TLC and validate runtime traces against them.
#
#   1. TLC over spec/SeigoKernel.tla, spec/SeigoMultiAgent.tla and
#      spec/APPALedger.tla (their .cfg).
#   2. Real-kernel traces: internal/conformance exports run-state traces of the
#      RFC-005 DST and multi-agent action traces of the multi-agent DST as TLA+
#      modules (KernelTrace_*, MultiAgentTrace_*); TLC checks each one.
#   3. Negative controls, each of which MUST fail: a SeigoMultiAgent mutant
#      without the resource-frontier gate, a SeigoKernel mutant without
#      Idempotency-Key dedupe or without the global run binding, an APPALedger
#      mutant that forks without a check or refunds on close, a kernel trace with an illegal transition and a
#      multi-agent trace that dispatches an abandoned intent.
#
# Needs Java 11+ and Go. TLA2TOOLS may point at a tla2tools.jar; otherwise the
# pinned release is downloaded and its SHA-256 checked.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TLA_VERSION="v1.7.4"
TLA_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
JAVA="${JAVA:-java}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/seigo-tlc.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

JAR="${TLA2TOOLS:-$WORK/tla2tools.jar}"
if [ ! -f "$JAR" ]; then
  curl -fsSL -o "$JAR" "https://github.com/tlaplus/tlaplus/releases/download/${TLA_VERSION}/tla2tools.jar"
fi
if [ "$(sha256 "$JAR")" != "$TLA_SHA256" ]; then
  echo "tla2tools.jar checksum mismatch (want ${TLA_VERSION} ${TLA_SHA256})" >&2
  exit 1
fi

# tlc DIR MODULE CFG LOG -> TLC exit status; output in LOG.
tlc() {
  local dir="$1" module="$2" cfg="$3" log="$4"
  (cd "$dir" && "$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers auto -cleanup \
    -metadir "$WORK/meta-$module" -config "$cfg" "$module" >"$log" 2>&1)
}

pass=0
fail=0
expect_ok() { # NAME DIR MODULE CFG
  local log="$WORK/$1.log"
  if tlc "$2" "$3" "$4" "$log" && grep -q "Model checking completed. No error has been found" "$log"; then
    echo "PASS  $1: $(grep -Eo '[0-9]+ distinct states found' "$log" | tail -1)"
    pass=$((pass + 1))
  else
    echo "FAIL  $1 (expected no error)"; tail -40 "$log"
    fail=$((fail + 1))
  fi
}
expect_violation() { # NAME DIR MODULE CFG PATTERN
  local log="$WORK/$1.log"
  if tlc "$2" "$3" "$4" "$log"; then
    echo "FAIL  $1: negative control was NOT rejected"; tail -20 "$log"
    fail=$((fail + 1))
  elif grep -Eq "$5" "$log"; then
    echo "PASS  $1: rejected ($(grep -Eo "$5" "$log" | head -1))"
    pass=$((pass + 1))
  else
    echo "FAIL  $1: failed for an unexpected reason"; tail -40 "$log"
    fail=$((fail + 1))
  fi
}

SPEC="$WORK/spec"
mkdir -p "$SPEC"
cp "$ROOT"/spec/*.tla "$ROOT"/spec/*.cfg "$SPEC"/

echo "== 1. Specifications"
expect_ok SeigoKernel "$SPEC" SeigoKernel.tla SeigoKernel.cfg
expect_ok SeigoMultiAgent "$SPEC" SeigoMultiAgent.tla SeigoMultiAgent.cfg
expect_ok APPALedger "$SPEC" APPALedger.tla APPALedger.cfg

echo "== 2. Runtime traces (real kernel, DST)"
TRACES="$WORK/traces"
mkdir -p "$TRACES"
(cd "$ROOT" && SEIGO_TLA_TRACE_DIR="$TRACES" go test ./internal/conformance -count=1 \
  -run '^(TestKernelDSTTracesConformToSpec|TestMultiAgentDSTTracesConformToSpec|TestExportNegativeTLATraces)$' >"$WORK/export.log" 2>&1) \
  || { cat "$WORK/export.log"; exit 1; }
cp "$SPEC"/SeigoKernel.tla "$SPEC"/SeigoMultiAgent.tla "$TRACES"/
n=0
for f in "$TRACES"/KernelTrace_*.tla "$TRACES"/MultiAgentTrace_*.tla; do
  m="$(basename "$f" .tla)"
  expect_ok "$m" "$TRACES" "$m.tla" "$m.cfg"
  n=$((n + 1))
done
[ "$n" -gt 0 ] || { echo "no traces exported" >&2; exit 1; }

echo "== 3. Negative controls (must fail)"
MUT="$WORK/mutants"
mkdir -p "$MUT"
cp "$SPEC"/*.cfg "$MUT"/
grep -v '/\\ runEpoch\[r\] >= frontier' "$SPEC/SeigoMultiAgent.tla" >"$MUT/SeigoMultiAgent.tla"
cmp -s "$SPEC/SeigoMultiAgent.tla" "$MUT/SeigoMultiAgent.tla" && { echo "frontier mutant did not apply" >&2; exit 1; }
expect_violation mutant-no-frontier "$MUT" SeigoMultiAgent.tla SeigoMultiAgent.cfg "Invariant NoReordering is violated"
sed 's/^Apply(r) == IF r \\in DedupeRuns \/\\ applied\[r\] > 0 THEN applied\[r\] ELSE applied\[r\] + 1$/Apply(r) == applied[r] + 1/' \
  "$SPEC/SeigoKernel.tla" >"$MUT/SeigoKernel.tla"
cmp -s "$SPEC/SeigoKernel.tla" "$MUT/SeigoKernel.tla" && { echo "dedupe mutant did not apply" >&2; exit 1; }
expect_violation mutant-no-dedupe "$MUT" SeigoKernel.tla SeigoKernel.cfg "Invariant [A-Za-z]+ is violated"
grep -v '/\\ \\A other \\in Steps : stepRun\[other\] # r' "$SPEC/SeigoKernel.tla" >"$MUT/SeigoKernel.tla"
cmp -s "$SPEC/SeigoKernel.tla" "$MUT/SeigoKernel.tla" && { echo "binding mutant did not apply" >&2; exit 1; }
expect_violation mutant-run-backs-two-steps "$MUT" SeigoKernel.tla SeigoKernel.cfg "Invariant StepRunInjective is violated"
grep -v '/\\ c <= granted - spent' "$SPEC/APPALedger.tla" >"$MUT/APPALedger.tla"
cmp -s "$SPEC/APPALedger.tla" "$MUT/APPALedger.tla" && { echo "budget mutant did not apply" >&2; exit 1; }
expect_violation mutant-uncharged-fork "$MUT" APPALedger.tla APPALedger.cfg "Invariant [A-Za-z]+ is violated"
sed "s/UNCHANGED spent .*no refund/spent' = spent - cost[s]/" "$SPEC/APPALedger.tla" >"$MUT/APPALedger.tla"
cmp -s "$SPEC/APPALedger.tla" "$MUT/APPALedger.tla" && { echo "refund mutant did not apply" >&2; exit 1; }
expect_violation mutant-refund-on-close "$MUT" APPALedger.tla APPALedger.cfg "(Invariant|Action property) .*violated"
expect_violation trace-illegal-transition "$TRACES" NegKernelTrace.tla NegKernelTrace.cfg "Assumption .* is false|assumption .* is false|Assumption .* is violated"
expect_violation trace-abandoned-dispatch "$TRACES" NegMultiAgentTrace.tla NegMultiAgentTrace.cfg "Deadlock reached"

echo "== TLC summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
