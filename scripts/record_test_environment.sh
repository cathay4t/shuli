#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

OUT_DIR=${1:?usage: record_test_environment.sh OUTPUT_DIR}
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$OUT_DIR"

record() {
    printf '\n### %s\n' "$*"
    "$@" 2>&1 || true
}

{
    printf '# Shuli integration test environment\n\n'
    printf 'generated_at: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf 'project: %s\n' "$ROOT_DIR"
    printf 'git_head: %s\n' "$(git -C "$ROOT_DIR" rev-parse HEAD 2>/dev/null || true)"
    printf 'git_describe: %s\n' "$(git -C "$ROOT_DIR" describe --always --dirty 2>/dev/null || true)"
    printf 'workspace_version: %s\n' "$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT_DIR/Cargo.toml" | head -1)"

    record uname -a
    record cat /etc/os-release
    record rustc --version
    record cargo --version
    record python3 --version
    record pytest --version
    record ip -V
    record swanctl --version
    record iw --version
    record hostapd -v
    record wpa_supplicant -v
    record wpa_cli -v
    record modinfo mac80211_hwsim
    record modinfo mt7921u
    record lsmod
} > "$OUT_DIR/environment.txt"
