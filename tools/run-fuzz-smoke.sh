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

# cargo-fuzz defaults to the target it was compiled for, so a prebuilt musl
# binary would build the fuzzers for musl.  That target cannot use ASan with
# its default static libc and may not have the Rust standard library
# installed.  Always select the Rust toolchain's host target explicitly.
HOST_TARGET=$(rustc -vV | sed -n 's/^host: //p')
if [ -z "$HOST_TARGET" ]; then
    printf 'failed to determine rustc host target\n' >&2
    exit 1
fi

for target in "${TARGETS[@]}"; do
    seed_dir="$ROOT_DIR/fuzz/seeds/$target"
    corpus_dir="$ROOT_DIR/fuzz/corpus/$target"
    mkdir -p "$corpus_dir"
    if [ -d "$seed_dir" ]; then
        cp -n "$seed_dir"/* "$corpus_dir"/ 2>/dev/null || true
    fi
    printf '==> fuzz smoke: %s (%s runs)\n' "$target" "$RUNS"
    cargo fuzz run --target "$HOST_TARGET" "$target" -- \
        -runs="$RUNS" -max_len="$MAX_LEN"
done
