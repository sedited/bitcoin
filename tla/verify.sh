#!/usr/bin/env bash
# Verify all TLA+ specifications, inductive invariants, and regression
# counterexample checks for the concurrent protocols on branch p2p-ibd-arch.
#
# Usage:
#   nix-shell -p tlaplus --run 'bash tla/verify.sh'

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if ! command -v tlasany >/dev/null 2>&1 || ! command -v tlc >/dev/null 2>&1; then
    echo "Error: tlasany and tlc must be on PATH." >&2
    echo "Run via: nix-shell -p tlaplus --run 'bash tla/verify.sh'" >&2
    exit 1
fi

META_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tlc-p2p-ibd.XXXXXX")"
cleanup() {
    rm -rf "$META_ROOT"
}
trap cleanup EXIT

run_sany() {
    local mod="$1"
    echo "==> [SANY] $mod"
    tlasany "$mod" >/dev/null
}

run_tlc_pass() {
    local cfg="$1"
    local mod="$2"
    local meta="$META_ROOT/${cfg%.cfg}"
    echo "==> [TLC PASS] $cfg ($mod)"
    local out
    out="$(tlc -workers auto -cleanup -metadir "$meta" -config "$cfg" "$mod" 2>&1)" || {
        echo "$out" >&2
        exit 1
    }
    echo "$out" | grep -E "Model checking completed|states generated|Finished in|depth of the complete"
}

run_tlc_expect_fail() {
    local expected_rc="$1"
    local cfg="$2"
    local mod="$3"
    local meta="$META_ROOT/${cfg%.cfg}"
    echo "==> [TLC REGRESSION COUNTEREXAMPLE rc=$expected_rc] $cfg ($mod)"
    local rc=0
    local out
    out="$(tlc -workers auto -cleanup -metadir "$meta" -config "$cfg" "$mod" 2>&1)" || rc=$?
    if [[ "$rc" -ne "$expected_rc" ]]; then
        echo "Unexpected exit code $rc (expected $expected_rc) for $cfg" >&2
        echo "$out" >&2
        exit 1
    fi
    echo "$out" | grep -E "^Error: (Invariant|Temporal)|states generated|Finished in" | head -n 4
}

for mod in \
    SockWakeup.tla \
    ParallelHeadersRedownload.tla \
    BlockDownloadScheduler.tla \
    AsyncBlockServing.tla; do
    run_sany "$mod"
done

# 1. SockWakeup + ThreadIoShard wakeup coalescing
run_tlc_pass SockWakeup.cfg SockWakeup.tla
run_tlc_pass SockWakeupInductive.cfg SockWakeup.tla
run_tlc_pass SockWakeupSendFailInductive.cfg SockWakeup.tla
run_tlc_expect_fail 13 SockWakeupDisconnectBug.cfg SockWakeup.tla

# 2. ParallelHeadersRedownload
run_tlc_pass ParallelHeadersRedownload.cfg ParallelHeadersRedownload.tla
run_tlc_pass ParallelHeadersRedownloadInductive.cfg ParallelHeadersRedownload.tla
run_tlc_expect_fail 13 ParallelHeadersRedownloadTimeoutStarvation.cfg ParallelHeadersRedownload.tla

# 3. BlockDownloadScheduler
run_tlc_pass BlockDownloadScheduler.cfg BlockDownloadScheduler.tla
run_tlc_pass BlockDownloadSchedulerLiveness.cfg BlockDownloadScheduler.tla
run_tlc_pass BlockDownloadSchedulerInductive.cfg BlockDownloadScheduler.tla
run_tlc_expect_fail 12 BlockDownloadSchedulerReceiveBug.cfg BlockDownloadScheduler.tla

# 4. AsyncBlockServing
run_tlc_pass AsyncBlockServing.cfg AsyncBlockServing.tla
run_tlc_pass AsyncBlockServingDeep.cfg AsyncBlockServing.tla
run_tlc_pass AsyncBlockServingLiveness.cfg AsyncBlockServing.tla
run_tlc_pass AsyncBlockServingInductive.cfg AsyncBlockServing.tla
run_tlc_expect_fail 13 AsyncBlockServingStarvationBug.cfg AsyncBlockServing.tla

echo ""
echo "All 4 SANY checks, 12 TLC safety/liveness/inductive checks, and 4 regression counterexample checks passed."
