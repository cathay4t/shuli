#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
RUNS=${1:-1000}
MAX_LEN=${FUZZ_MAX_LEN:-4096}

TARGETS=(
    eap
    ap_frames
    wifi_ies
    sae_owe_ft
    mka
    ikev2
    route_attrs
)

cd "$ROOT_DIR"
for target in "${TARGETS[@]}"; do
    seed_dir="$ROOT_DIR/fuzz/seeds/$target"
    corpus_dir="$ROOT_DIR/fuzz/corpus/$target"
    mkdir -p "$corpus_dir"
    if [ -d "$seed_dir" ]; then
        cp -n "$seed_dir"/* "$corpus_dir"/ 2>/dev/null || true
    fi
    printf '==> fuzz smoke: %s (%s runs)\n' "$target" "$RUNS"
    cargo fuzz run "$target" -- -runs="$RUNS" -max_len="$MAX_LEN"
done
