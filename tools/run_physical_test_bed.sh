#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Run the two-VM physical WiFi test bed and collect its AP-side logs.
#
# Both VMs must see this checkout at REPO_PATH, and the invoking user must
# have non-interactive SSH access to AP_HOST and STA_HOST.
#
# Environment variables:
#   AP_HOST       AP VM SSH host (default: dev)
#   STA_HOST      station VM SSH host (default: fed)
#   AP_IFACE      AP WiFi interface (default: wlp3s0u4)
#   STA_IFACE     station WiFi interface (default: wlp2s0u4)
#   AP_LISTEN     AP control listen address (default: 192.168.122.2:12384)
#   CASES         comma-separated AP cases (default: all)
#   TIMEOUT_SECS  per-case timeout (default: 45)
#   REPO_PATH     shared checkout on both VMs (default: script's repo)
#   OUTPUT_DIR    AP-side output directory
#                 (default: remote temporary directory)
#   ARTIFACT_DIR  output archive directory (default: temporary directory)
#   KEEP_GOING    set to 0 to stop after the first failing case
#
# The AP worker and archive use a unique directory under /tmp by default.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_PATH=${REPO_PATH:-$(dirname "$SCRIPT_DIR")}
AP_HOST=${AP_HOST:-dev}
STA_HOST=${STA_HOST:-fed}
AP_IFACE=${AP_IFACE:-wlp3s0u4}
STA_IFACE=${STA_IFACE:-wlp2s0u4}
AP_LISTEN=${AP_LISTEN:-192.168.122.2:12384}
CASES=${CASES:-all}
TIMEOUT_SECS=${TIMEOUT_SECS:-45}
KEEP_GOING=${KEEP_GOING:-1}
RUN_ID=$(date +%Y%m%d-%H%M%S)
LOCAL_TMP_ROOT=$(mktemp -d "/tmp/shuli-wifi-testbed.XXXXXX")
ARTIFACT_DIR=${ARTIFACT_DIR:-$LOCAL_TMP_ROOT/artifacts-$RUN_ID}
REMOTE_OUTPUT_DIR=${OUTPUT_DIR:-}

mkdir -p "$ARTIFACT_DIR"
AP_LOG=$(mktemp "/tmp/shuli-physical-ap.XXXXXX.log")
AP_PID=
cleanup() {
    if [ -n "$AP_PID" ] && kill -0 "$AP_PID" 2>/dev/null; then
        kill "$AP_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT INT TERM

if [ -z "$REMOTE_OUTPUT_DIR" ]; then
    REMOTE_OUTPUT_DIR=$(ssh -o BatchMode=yes -o ConnectTimeout=10 \
        "$AP_HOST" 'mktemp -d /tmp/shuli-wifi-testbed.XXXXXX')
fi

case_args=()
if [ "$KEEP_GOING" = "0" ]; then
    case_args+=(--stop-on-failure)
fi

printf 'AP host:   %s\n' "$AP_HOST"
printf 'STA host:  %s\n' "$STA_HOST"
printf 'AP output: %s\n' "$REMOTE_OUTPUT_DIR"
printf 'Artifacts: %s\n' "$ARTIFACT_DIR"
printf 'AP log:    %s\n' "$AP_LOG"

ssh -o BatchMode=yes -o ConnectTimeout=10 "$AP_HOST" \
    "cd '$REPO_PATH' && cargo run --bin wifi_test_bed -- ap \
        --listen '$AP_LISTEN' --iface '$AP_IFACE' --case '$CASES' \
        --timeout-secs '$TIMEOUT_SECS' --output-dir '$REMOTE_OUTPUT_DIR' \
        ${case_args[*]}" >"$AP_LOG" 2>&1 &
AP_PID=$!

ready=0
for _ in $(seq 1 120); do
    if grep -q 'wifi_test_bed AP ready' "$AP_LOG"; then
        ready=1
        break
    fi
    if ! kill -0 "$AP_PID" 2>/dev/null; then
        break
    fi
    sleep 1
done
if [ "$ready" -ne 1 ]; then
    echo "AP worker did not become ready; log follows:" >&2
    cat "$AP_LOG" >&2
    exit 1
fi

station_status=0
if ! ssh -o BatchMode=yes -o ConnectTimeout=10 "$STA_HOST" \
    "cd '$REPO_PATH' && cargo run --bin wifi_test_bed -- st \
        --connect '$AP_LISTEN' --iface '$STA_IFACE'"; then
    station_status=1
fi

ap_status=0
if ! wait "$AP_PID"; then
    ap_status=1
fi
AP_PID=

archive="$ARTIFACT_DIR/physical-$RUN_ID.tar.gz"
if ssh -o BatchMode=yes -o ConnectTimeout=10 "$AP_HOST" \
    "test -d '$REMOTE_OUTPUT_DIR'"; then
    if ssh -o BatchMode=yes -o ConnectTimeout=10 "$AP_HOST" \
        "tar -czf - -C '$(dirname "$REMOTE_OUTPUT_DIR")' \
            '$(basename "$REMOTE_OUTPUT_DIR")'" >"$archive"; then
        cp "$AP_LOG" "$ARTIFACT_DIR/physical-$RUN_ID-ap-console.log"
        printf 'Collected %s\n' "$archive"
    else
        echo "Failed to archive AP output: $REMOTE_OUTPUT_DIR" >&2
        ap_status=1
    fi
else
    echo "AP output directory was not created: $REMOTE_OUTPUT_DIR" >&2
    ap_status=1
fi

if [ "$station_status" -ne 0 ]; then
    echo "Station worker failed; see $AP_LOG" >&2
fi
if [ "$ap_status" -ne 0 ]; then
    echo "One or more AP cases failed; see $AP_LOG" >&2
fi
exit $((station_status || ap_status))
