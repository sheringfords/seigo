#!/usr/bin/env bash
# Model-check the TLA+ specs with TLC and validate runtime traces against them.
#
#   1. TLC over spec/SeigoKernel.tla, spec/SeigoMultiAgent.tla,
#      spec/APPALedger.tla and spec/SeigoSaga.tla (their .cfg). The *Live*.cfg
#      check liveness under fairness, on smaller bounds.
#   2. Real traces: internal/conformance runs the server and the kernel and
#      explains what the database recorded as steps of SeigoKernel (KernelTrace_*),
#      and the multi-agent DST as steps of SeigoMultiAgent (MultiAgentTrace_*). TLC
#      checks that each step is enabled, is a step of Next and leaves the values
#      that were recorded. SEIGO_TEST_PG_DSN adds the traces of several replicas on
#      PostgreSQL.
#   3. Negative controls, each of which MUST fail: a spec without one of its
#      guards (or without one fairness condition), and a trace with a false step.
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
  (cd "$dir" && "$JAVA" -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -workers auto -lncheck final -cleanup \
    -metadir "$WORK/meta-$cfg" -config "$cfg" "$module" >"$log" 2>&1)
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
expect_ok SeigoKernelCallback "$SPEC" SeigoKernel.tla SeigoKernelCallback.cfg
expect_ok SeigoKernelIntent "$SPEC" SeigoKernel.tla SeigoKernelIntent.cfg
expect_ok SeigoKernelIntentMixed "$SPEC" SeigoKernel.tla SeigoKernelIntentMixed.cfg
expect_ok SeigoMultiAgent "$SPEC" SeigoMultiAgent.tla SeigoMultiAgent.cfg
expect_ok SeigoMultiAgentFifo "$SPEC" SeigoMultiAgent.tla SeigoMultiAgentFifo.cfg
expect_ok APPALedger "$SPEC" APPALedger.tla APPALedger.cfg
expect_ok SeigoSaga "$SPEC" SeigoSaga.tla SeigoSaga.cfg
expect_ok SeigoSagaPivot "$SPEC" SeigoSaga.tla SeigoSagaPivot.cfg
expect_ok SeigoSagaLive "$SPEC" SeigoSaga.tla SeigoSagaLive.cfg
expect_ok SeigoKernelLive "$SPEC" SeigoKernel.tla SeigoKernelLive.cfg
expect_ok SeigoKernelLiveUndo "$SPEC" SeigoKernel.tla SeigoKernelLiveUndo.cfg
expect_ok SeigoMultiAgentLive "$SPEC" SeigoMultiAgent.tla SeigoMultiAgentLive.cfg

echo "== 2. Runtime traces (server, kernel, DST)"
TRACES="$WORK/traces"
mkdir -p "$TRACES"
(cd "$ROOT" && SEIGO_TLA_TRACE_DIR="$TRACES" go test ./internal/conformance -count=1 \
  -run '^(TestServerRefinesKernelSpec|TestReplicasRefineKernelSpec|TestTimeoutsRefineKernelSpec|TestCommitWithoutAnswer|TestRefinementRejectsWhatTheSpecForbids|TestMultiAgentDSTTracesConformToSpec|TestExportNegativeTLATraces)$' >"$WORK/export.log" 2>&1) \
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
VIOLATION="Invariant [A-Za-z]+ is violated"
control() { # NAME MODULE CFG SED-SCRIPT [PATTERN]
  local dir="$MUT/$1"
  mkdir -p "$dir"
  cp "$SPEC/$3" "$dir"/
  sed -E "$4" "$SPEC/$2" >"$dir/$2"
  if [ "$(diff "$SPEC/$2" "$dir/$2" | grep -c '^<')" -ne 1 ]; then
    echo "FAIL  $1: the control has to change one line of $2"
    fail=$((fail + 1))
    return
  fi
  expect_violation "mutant-$1" "$dir" "$2" "$3" "${5:-$VIOLATION}"
}
control no-dedupe SeigoKernel.tla SeigoKernel.cfg 's/^Apply\(r\) == IF .*/Apply(r) == applied[r] + 1/'
control run-backs-two-steps SeigoKernel.tla SeigoKernel.cfg '/A other .in Steps : stepRun\[other\] # r/d' "Invariant StepRunInjective is violated"
control key-forgotten SeigoKernel.tla SeigoKernel.cfg 's/IF r .in DedupeRuns THEN keyLive\[r\]/IF r \\in DedupeRuns THEN TRUE/' "Invariant NoDoubleExecution is violated"
control probe-too-early SeigoKernel.tla SeigoKernel.cfg 's/^Quiet\(r\) == .*/Quiet(r) == Quiescent(r)/' "Invariant (NoDoubleExecution|SoundDisposition) is violated"
control heartbeat-ends-quiescence SeigoKernel.tla SeigoKernel.cfg 's/^Quiescent\(r\) == .*/Quiescent(r) == late[r] = 0/' "Invariant SoundDisposition is violated"
control sent-after-the-lease SeigoKernel.tla SeigoKernel.cfg '/~over\[r\] +.. read in the database/d' "Action property SendsUnderALease is violated"
control used-counts-as-unused SeigoKernel.tla SeigoKernel.cfg '/sent\[r\] < gen\[r\] +.. read in the same transaction/d' "Invariant FailedIsHarmless is violated"
control any-answer-is-a-success SeigoKernel.tla SeigoKernel.cfg '/outcome\[r\] = "applied" +.. what the target answered/d' "Invariant SoundDisposition is violated"
control error-means-nothing SeigoKernel.tla SeigoKernel.cfg '/r .in AtomicRuns +.. atomic_errors/d' "Invariant FailedIsHarmless is violated"
control error-of-the-retry SeigoKernel.tla SeigoKernel.cfg '/gen\[r\] = 1 .*nobody asked about the attempt before/d' "Invariant FailedIsHarmless is violated"
control silent-replay SeigoKernel.tla SeigoKernelIntent.cfg 's/IF i .in opened THEN "answer" ELSE "duplicate"/"answer"/' "Invariant NoSilentReplay is violated"
control key-of-an-open-run-ends SeigoKernel.tla SeigoKernelIntent.cfg '/an open run keeps its key/d' "Invariant OpenRunKeepsItsKey is violated"
control undo-sent-again SeigoKernel.tla SeigoKernelLiveUndo.cfg '/~compLate\[s\] +.. else a second undo/d' "Invariant (NoUnreconciledCompensationReplay|CompensatedIsUndone) is violated"
control no-recovery SeigoKernel.tla SeigoKernelLive.cfg '/WF_vars\(Only\(LeaseExpire\(r\) .*ClaimUnused\(r\)\)/d' "Temporal properties were violated"
control nobody-looks SeigoKernel.tla SeigoKernelLive.cfg '/WF_vars\(Only\(Look\(r\)\)/d' "Temporal properties were violated"
control callback-sends-again SeigoKernel.tla SeigoKernelCallback.cfg "s/^    .. UNCHANGED <<runVars, gateVars, compVars>>  .*the outbox only/    \/\\\\ applied' = [applied EXCEPT ![r] = @ + 1] \/\\\\ UNCHANGED <<state, gen, owner, held, sent, inflight, outcome, late, disposition, retries, lag, keyLive, over, gateVars, compVars>>/" "Invariant CallbackNeverMutatesEffect is violated"
control callback-approves SeigoKernel.tla SeigoKernelCallback.cfg "s/^    .. UNCHANGED <<runVars, gateVars, compVars>>  .*the outbox only/    \/\\\\ approved' = [approved EXCEPT ![r] = TRUE] \/\\\\ UNCHANGED <<runVars, policyOK, needsApproval, admitted, fence, compVars>>/" "Invariant CallbackNeverMutatesEffect is violated"
control no-frontier SeigoMultiAgent.tla SeigoMultiAgent.cfg '/runEpoch\[r\] >= frontier/d' "Invariant NoReordering is violated"
control contract-by-version SeigoMultiAgent.tla SeigoMultiAgent.cfg 's/^SameContract\(a, b\) == a = b .*/SameContract(a, b) == Announced(a) = Announced(b)/' "Invariant NoPhantomTool is violated"
control cancelled-stays SeigoMultiAgent.tla SeigoMultiAgentLive.cfg '/WF_vars\(FailCancelled\(r\)\)/d' "Temporal properties were violated"
control locks-unsorted SeigoMultiAgent.tla SeigoMultiAgentFifo.cfg 's/^Order\(ks\) == .*/Order(ks) == ks/' "Invariant NoDeadlock is violated"
control line-jumped SeigoMultiAgent.tla SeigoMultiAgentFifo.cfg '/Head\(line\[k\]\) = q +.. the first in line/d' "Invariant FirstComeFirstServed is violated"
control zombie-commits SeigoMultiAgent.tla SeigoMultiAgentFifo.cfg 's/^Holds\(q, k\) == .*/Holds(q, k) == TRUE/' "Invariant StrictFenceMonotonicity is violated"
control epoch-used-twice SeigoMultiAgent.tla SeigoMultiAgentFifo.cfg "s/fence' = \[fence EXCEPT !\[k\] = @ \+ 1\]/fence' = [fence EXCEPT ![k] = IF @ = 0 THEN 1 ELSE @]/" "Invariant StrictFenceMonotonicity is violated"
control open-key SeigoSaga.tla SeigoSaga.cfg '/s .notin closed +.. read by the claim/d'
control late-inverse SeigoSaga.tla SeigoSaga.cfg '/~undoOnWay\[s\] +.. S2/d'
control undo-order SeigoSaga.tla SeigoSaga.cfg '/A d .in Dependents\(s\) .cap ToUndo/d' "Invariant DependentsGoFirst is violated"
control pivot-undone SeigoSaga.tla SeigoSagaPivot.cfg 's/^Blocked\(s\) == .*/Blocked(s) == MayHaveActed(s)/' "Invariant PivotIsKept is violated"
control acted-ignored SeigoSaga.tla SeigoSaga.cfg 's/^Blocked\(s\) == .*/Blocked(s) == PivotStands(s)/'
control orphan SeigoSaga.tla SeigoSaga.cfg '/orphan # \{\} => accept$/d' "Invariant DependentsGoFirst is violated"
control inverse-not-tried SeigoSaga.tla SeigoSagaLive.cfg 's/SF_vars\(StartInverse\(s\)\)/TRUE/' "Temporal properties were violated"
control uncharged-fork APPALedger.tla APPALedger.cfg '/c <= granted - spent/d'
control refund-on-close APPALedger.tla APPALedger.cfg "s/UNCHANGED spent .*no refund/spent' = spent - cost[s]/" "(Invariant|Action property) .*violated"
control unbounded-label APPALedger.tla APPALedger.cfg '/c <= LabelBudget - labelSpent/d' "Invariant LabelSpentLeqBudget is violated"
control label-pays-for-another APPALedger.tla APPALedger.cfg 's/IF l .in ls THEN (labelSpent\[l\] \+ c) ELSE labelSpent\[l\]\] .*only these/\1]/' "Invariant LabelIsolation is violated"
control free-slot-answer APPALedger.tla APPALedger.cfg 's/Book\(SlotDue, ls\) .*the answer alone/Book(0, ls)/' "Invariant (LeakedLeqSpent|AnswersCharged) is violated"
control label-learned-for-free APPALedger.tla APPALedger.cfg 's/Book\(c \+ SlotDue, ls\) .*its answer/Book(c + SlotDue, {})/' "Invariant (LabelLeakedLeqLabelSpent|LabelIsolation) is violated"
for m in NegKernelTrace_generation NegKernelTrace_no_send NegKernelTrace_in_flight NegMultiAgentTrace; do
  expect_violation "$m" "$TRACES" "$m.tla" "$m.cfg" "Deadlock reached"
done

echo "== TLC summary: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
