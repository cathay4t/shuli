#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Run the physical WiFi daemon benchmark.
#
# Usage:
#   ./run_benchmark.sh <AP_NODE_IP> <STA_NODE_IP> [benchmark options...]
#
# Both nodes must be reachable over SSH with the current user and must see
# this checkout at the same path.  The benchmark uses passwordless sudo on
# each node.  Extra options are passed to tools/benchmark/run_benchmark.py.

set -euo pipefail

if [ "$#" -lt 2 ]; then
    cat >&2 <<'EOF'
usage: ./run_benchmark.sh <AP_NODE_IP> <STA_NODE_IP> [options...]

examples:
  ./run_benchmark.sh 192.168.122.2 192.168.122.50
  ./run_benchmark.sh 192.168.122.2 192.168.122.50 --repeats 1

Useful environment variables:
  SHULI_BENCH_SSH_CONFIG   SSH config file passed with -F
  SHULI_BENCH_SSH_OPTS     extra ssh options, for example
                           '-o StrictHostKeyChecking=no'
  SHULI_BENCH_SSH          ssh client path (default: ssh)

See tools/benchmark/README.md for the full test-bed and methodology details.
EOF
    exit 2
fi

AP_NODE_IP=$1
STA_NODE_IP=$2
shift 2

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export PYTHONUNBUFFERED=1
if [ -z "${MPLCONFIGDIR:-}" ]; then
    MPLCONFIGDIR="$ROOT_DIR/target/matplotlib-cache"
    mkdir -p "$MPLCONFIGDIR"
    export MPLCONFIGDIR
fi
exec python3 "$ROOT_DIR/tools/benchmark/run_benchmark.py" \
    --ap-host "$AP_NODE_IP" \
    --sta-host "$STA_NODE_IP" \
    "$@"
