#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -uo pipefail

OUT_DIR=${1:-artifacts}
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUT_DIR"

"$ROOT_DIR/scripts/record_test_environment.sh" "$OUT_DIR" || true

capture() {
    local name=$1
    shift
    timeout 15s "$@" >"$OUT_DIR/$name" 2>&1 || true
}

capture interfaces.txt ip -details link show
capture addresses.txt ip addr show
capture routes.txt ip route show table all
capture xfrm-state.txt ip xfrm state list
capture xfrm-policy.txt ip xfrm policy list
capture netns.txt ip netns list
capture iw-dev.txt iw dev
capture iw-reg.txt iw reg get
capture proc-net-dev.txt cat /proc/net/dev
capture proc-net-wireless.txt cat /proc/net/wireless
capture modules.txt lsmod

{
    dmesg
} >"$OUT_DIR/kernel.log" 2>&1 || \
    sudo -n dmesg >"$OUT_DIR/kernel.log" 2>&1 || true

for path in /tmp/shuli-test-* /tmp/shuli-rs-test-* \
    /tmp/shuli_rs_wired_certs; do
    [ -e "$path" ] || continue
    cp -a "$path" "$OUT_DIR/" 2>/dev/null || true
done
