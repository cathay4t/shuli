#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# Run the two-VM physical WiFi test bed and collect both hosts' logs.
#
# Both VMs must see this checkout at REPO_PATH, and the invoking user must
# have non-interactive SSH and sudo access to AP_HOST and STA_HOST.
#
# Environment variables:
#   AP_HOST       AP VM SSH host (default: dev)
#   STA_HOST      station VM SSH host (default: fed)
#   AP_IFACE      AP WiFi interface (default: wlp3s0u4)
#   STA_IFACE     station WiFi interface (default: wlp2s0u4)
#   AP_LISTEN     AP control listen address (default: 192.168.122.2:12384)
#   CASES         comma-separated AP cases (default: all)
#   TIMEOUT_SECS  per-case timeout (default: 45)
#   STATION_TIMEOUT_SECS
#                 seconds to wait for the station to connect (default: 120)
#   AP_CARGO_TARGET_DIR
#                 AP-side cargo target directory
#                 (default: REPO_PATH/target/test-bed-ap)
#   STA_CARGO_TARGET_DIR
#                 station-side cargo target directory
#                 (default: REPO_PATH/target/test-bed-sta)
#   SSH_CONFIG    SSH configuration file (default: $HOME/.ssh/config)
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
STATION_TIMEOUT_SECS=${STATION_TIMEOUT_SECS:-120}
KEEP_GOING=${KEEP_GOING:-1}
RUN_ID=$(date +%Y%m%d-%H%M%S)
AP_CARGO_TARGET_DIR=${AP_CARGO_TARGET_DIR:-$REPO_PATH/target/test-bed-ap}
STA_CARGO_TARGET_DIR=${STA_CARGO_TARGET_DIR:-$REPO_PATH/target/test-bed-sta}
SSH_CONFIG=${SSH_CONFIG:-$HOME/.ssh/config}
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
if [ -r "$SSH_CONFIG" ]; then
    SSH_OPTS=(-F "$SSH_CONFIG" "${SSH_OPTS[@]}")
fi

# Cargo must never share a target directory across the two VMs: their
# toolchains differ, and a previous privileged build can leave root-owned
# files behind.  Create or repair each side's directory before building.
prepare_cargo_target_dir() {
    local host=$1
    local dir=$2
    ssh "${SSH_OPTS[@]}" "$host" "set -e
        if [ ! -d '$dir' ]; then
            if ! mkdir -p '$dir' 2>/dev/null; then
                sudo mkdir -p '$dir'
                sudo chown -R \"\$(id -u):\$(id -g)\" '$dir'
            fi
        elif [ ! -w '$dir' ] ||
            [ -n \"\$(find '$dir' ! -user \"\$(id -u)\" -print -quit)\" ]; then
            sudo chown -R \"\$(id -u):\$(id -g)\" '$dir'
        fi"
}

archive_remote_dir() {
    local host=$1
    local remote_dir=$2
    local archive=$3
    if ssh "${SSH_OPTS[@]}" "$host" "test -d '$remote_dir'"; then
        if ssh "${SSH_OPTS[@]}" "$host" \
            "tar -czf - -C '$(dirname "$remote_dir")' \
                '$(basename "$remote_dir")'" >"$archive"; then
            printf 'Collected %s\n' "$archive"
            return 0
        fi
        echo "Failed to archive $host:$remote_dir" >&2
        return 1
    fi
    echo "Output directory was not created on $host: $remote_dir" >&2
    return 1
}
LOCAL_TMP_ROOT=$(mktemp -d "/tmp/shuli-wifi-testbed.XXXXXX")
ARTIFACT_DIR=${ARTIFACT_DIR:-$LOCAL_TMP_ROOT/artifacts-$RUN_ID}
REMOTE_OUTPUT_DIR=${OUTPUT_DIR:-}

printf 'AP host:   %s\n' "$AP_HOST"
printf 'STA host:  %s\n' "$STA_HOST"
printf 'AP build:  %s\n' "$AP_CARGO_TARGET_DIR"
printf 'STA build: %s\n' "$STA_CARGO_TARGET_DIR"

prepare_cargo_target_dir "$AP_HOST" "$AP_CARGO_TARGET_DIR"
prepare_cargo_target_dir "$STA_HOST" "$STA_CARGO_TARGET_DIR"

# Build both sides before touching the radios.  A station build failure must
# not leave the AP worker waiting for a connection that will never arrive.
printf 'Building AP worker on %s...\n' "$AP_HOST"
ssh "${SSH_OPTS[@]}" "$AP_HOST" \
    "cd '$REPO_PATH' && CARGO_TARGET_DIR='$AP_CARGO_TARGET_DIR' \
        cargo build --bin wifi_test_bed"
printf 'Building station worker on %s...\n' "$STA_HOST"
ssh "${SSH_OPTS[@]}" "$STA_HOST" \
    "cd '$REPO_PATH' && CARGO_TARGET_DIR='$STA_CARGO_TARGET_DIR' \
        cargo build --bin wifi_test_bed"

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
    REMOTE_OUTPUT_DIR=$(ssh "${SSH_OPTS[@]}" "$AP_HOST" \
        'mktemp -d /tmp/shuli-wifi-testbed.XXXXXX')
fi

case_args=()
if [ "$KEEP_GOING" = "0" ]; then
    case_args+=(--stop-on-failure)
fi

printf 'AP output: %s\n' "$REMOTE_OUTPUT_DIR"
printf 'Artifacts: %s\n' "$ARTIFACT_DIR"
printf 'AP log:    %s\n' "$AP_LOG"
printf 'STA log:   %s\n' "$ARTIFACT_DIR/physical-$RUN_ID-sta-console.log"

ssh "${SSH_OPTS[@]}" "$AP_HOST" \
    "cd '$REPO_PATH' && CARGO_TARGET_DIR='$AP_CARGO_TARGET_DIR' \
        cargo run --bin wifi_test_bed -- ap \
        --listen '$AP_LISTEN' --iface '$AP_IFACE' --case '$CASES' \
        --timeout-secs '$TIMEOUT_SECS' \
        --station-timeout-secs '$STATION_TIMEOUT_SECS' \
        --output-dir '$REMOTE_OUTPUT_DIR' \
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

STA_LOG="$ARTIFACT_DIR/physical-$RUN_ID-sta-console.log"
station_status=0
if ! ssh "${SSH_OPTS[@]}" "$STA_HOST" \
    "cd '$REPO_PATH' && CARGO_TARGET_DIR='$STA_CARGO_TARGET_DIR' \
        cargo run --bin wifi_test_bed -- st \
        --connect '$AP_LISTEN' --iface '$STA_IFACE'" 2>&1 | tee "$STA_LOG"; then
    station_status=1
    echo "Station worker failed; waiting up to ${STATION_TIMEOUT_SECS}s" \
        "for the AP worker to exit" >&2
fi

ap_status=0
if ! wait "$AP_PID"; then
    ap_status=1
fi
AP_PID=

cp "$AP_LOG" "$ARTIFACT_DIR/physical-$RUN_ID-ap-console.log"
archive_remote_dir "$AP_HOST" "$REMOTE_OUTPUT_DIR" \
    "$ARTIFACT_DIR/physical-$RUN_ID-ap.tar.gz" || ap_status=1
archive_remote_dir "$STA_HOST" "$REMOTE_OUTPUT_DIR" \
    "$ARTIFACT_DIR/physical-$RUN_ID-sta.tar.gz" || station_status=1

if [ "$station_status" -ne 0 ]; then
    echo "Station worker failed; see $AP_LOG" >&2
fi
if [ "$ap_status" -ne 0 ]; then
    echo "One or more AP cases failed; see $AP_LOG" >&2
fi
exit $((station_status || ap_status))
