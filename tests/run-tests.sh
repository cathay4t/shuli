#!/bin/bash -e
# SPDX-License-Identifier: Apache-2.0
#
# Run the Python WiFi test suite via pytest.
#
# Exercises the daemon interoperability matrix on mac80211_hwsim:
# shulid against shuli-apd and hostapd, plus wpa_supplicant against
# shuli-apd.
#
# Prerequisites:
#   - root (uses sudo when invoked as non-root)
#   - mac80211_hwsim, hostapd, wpa_supplicant, dnsmasq, iw, pytest
#
# PYTEST_TARGETS selects the default pytest targets.  Pass test paths as
# arguments to override it.

EXEC_PATH=$(dirname "$(realpath "$0")")
PROJECT_PATH="$(dirname "$EXEC_PATH")"
PYTEST_TARGETS=${PYTEST_TARGETS:-tests}

if [ $UID -ne 0 ]; then
    SUDO=(
        sudo env "PATH=$PATH" "HOME=$HOME"
        "SHULI_TEST_KEEP=${SHULI_TEST_KEEP:-}"
        "SHULI_TEST_RUN_DIR=${SHULI_TEST_RUN_DIR:-}"
    )
else
    SUDO=()
fi

# Build the shulid binary if it is missing.
cd "$PROJECT_PATH"
[ -x target/debug/shulid ] && [ -x target/debug/shuli-apd ] || \
    cargo build -p shulid -p shuli-apd

cd "$EXEC_PATH"
if [ $# -eq 0 ]; then
    set -- "$PYTEST_TARGETS"
fi
"${SUDO[@]}" pytest --verbose --verbose --durations=5 "$@"
