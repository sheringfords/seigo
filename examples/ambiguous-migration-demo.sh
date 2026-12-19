#!/usr/bin/env bash
set -euo pipefail

# 60-Second Seigo Demo: Ambiguous Database Migration -> Blocked Blind Replay ->
# Human Reconciliation -> Signed GitHub PR Proof Card + Offline Tamper Verification.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_DIR="$(mktemp -d "${TMPDIR:-/tmp}/seigo-demo.XXXXXX")"
trap 'rm -rf "$DEMO_DIR"' EXIT

BIN="$DEMO_DIR/seigo"
echo "==> Building single-binary seigo..."
(cd "$REPO_ROOT" && go build -o "$BIN" ./cmd/seigo)

cd "$DEMO_DIR"

echo ""
echo "==> 1. Initializing local Seigo workspace (zero Docker, zero signup)..."
"$BIN" init

# Configure a migration action that times out mid-flight (ambiguous external state).
cat > seigo.yaml <<'EOF'
version: 1
actions:
  migrate.database:
    description: "Apply SQL migration 0042_add_ledger_index (simulates mid-flight timeout)"
    command: "echo 'BEGIN; CREATE INDEX CONCURRENTLY idx_ledger_created ON ledger(created_at);' && sleep 3"
    timeout: "300ms"
    require_approval: true
    required_inputs: ["database", "migration"]
EOF

echo ""
echo "==> 2. Agent requests migrate.database without approval (fails closed -> AWAITING_APPROVAL)..."
"$BIN" run migrate.database \
  --key "mig:prod:0042" \
  --input database=prod_ledger \
  --input migration=0042_add_ledger_index && exit 1 || test "$?" -eq 4

echo ""
echo "==> 3. Operator approves & dispatches — command times out mid-flight (-> UNCERTAIN)..."
set +e
RUN_OUT="$("$BIN" run migrate.database \
  --key "mig:prod:0042" \
  --input database=prod_ledger \
  --input migration=0042_add_ledger_index \
  --approve 2>&1)"
RUN_EXIT=$?
set -e
test "$RUN_EXIT" -eq 3
echo "$RUN_OUT"
echo "(exit code: $RUN_EXIT)"

RUN_ID="$(printf '%s\n' "$RUN_OUT" | awk '/^Run ID:/ {print $3; exit}')"

echo ""
echo "==> 4. Agent attempts a blind retry with the same key — Seigo BLOCKS blind replay..."
set +e
"$BIN" run migrate.database \
  --key "mig:prod:0042" \
  --input database=prod_ledger \
  --input migration=0042_add_ledger_index \
  --approve
RETRY_EXIT=$?
set -e
test "$RETRY_EXIT" -eq 3
echo "(blind retry exit code: $RETRY_EXIT — blocked as expected)"

echo ""
echo "==> 5. Human inspects primary DB, confirms index exists, and reconciles explicitly..."
"$BIN" reconcile "$RUN_ID" \
  --disposition succeeded \
  --actor "sre@example.com" \
  --reason "Confirmed idx_ledger_created is VALID in pg_index on prod_ledger primary"

echo ""
echo "==> 6. Generating ready-to-paste GitHub PR Proof Card..."
echo "------------------------------------------------------------"
"$BIN" proof "$RUN_ID" --format markdown
echo "------------------------------------------------------------"

echo ""
echo "==> 7. Exporting JSON proof and verifying Ed25519 signatures + hash chain offline..."
"$BIN" proof "$RUN_ID" --format json > proof.json
"$BIN" verify proof.json

echo ""
echo "==> 8. Tampering with 1 word in proof.json — offline verifier must fail loudly..."
sed 's/Confirmed idx_ledger_created/Tampered idx_ledger_created/' proof.json > proof_tampered.json
set +e
"$BIN" verify proof_tampered.json
TAMPER_EXIT=$?
set -e
test "$TAMPER_EXIT" -eq 1
echo "(tampered verify exit code: $TAMPER_EXIT — rejected as expected)"

echo ""
echo "Demo complete!"
