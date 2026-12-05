# Test Framework Design

## 1. Purpose

This document defines the test framework for shuli. It covers the
responsibilities of each test layer, the location and execution model of
test code, and the boundary between hermetic tests, CI tests, and manual
hardware validation. It does not enumerate individual test cases. Case
selection may change without changing the framework described here.

## 2. Terminology and Scope

The client-side Rust stack is the `shuli-wifi` crate. This is the crate
referred to as the `shuli` Rust crate in the test requirements. The
AP-side Rust stack is the `shuli-ap` crate. `shulid` and `shuli-apd` are
the corresponding daemons, and `wifi_test_bed` is the two-host hardware
harness that links both crates.

The framework has three layers:

| Layer | Framework | Code under test | Environment | CI |
|---|---|---|---|---|
| Unit | Rust test harness | individual crates and functions | hermetic | yes |
| CI integration, Rust | rstest | `shuli-wifi` against `shuli-ap` | `mac80211_hwsim` | yes |
| CI integration, process | pytest | daemons and reference implementations | `mac80211_hwsim` | yes |
| Hardware | `wifi_test_bed` | `shuli-wifi` against `shuli-ap` | real radios | no |

The integration layer is deliberately split in two. The Rust rstest
tests exercise the libraries in-process and can inspect internal state.
The pytest tests exercise real processes and independent protocol
implementations, which exposes mistakes hidden when both endpoints share
the same assumptions.

## 3. Design Principles

- Use the lowest test layer that can prove the required behavior.
- Keep unit tests hermetic, fast, and independent of host state.
- Treat kernel and process state as a shared resource that must be
  isolated and cleaned up deterministically.
- Test each protocol implementation against an independent
  implementation where practical.
- Describe scenarios once and translate them through shared adapters
  instead of copying setup code between test files.
- Make failures actionable by preserving configuration, logs, events,
  and version information.
- Keep real-hardware validation separate from mandatory CI.

## 4. Unit Tests

### 4.1 Location and Module Wiring

Unit test source lives under the owning crate:

```text
src/<sub_crate>/unit_tests/
```

The module tree mirrors the production modules. For example:

```text
src/wifi/
  lib.rs
  scan.rs
  unit_tests/
    mod.rs
    scan.rs
    crypto.rs
```

`unit_tests/mod.rs` declares the test submodules. The crate root includes
the module only in test builds:

```rust
#[cfg(test)]
mod unit_tests;
```

Binary-only crates use the same layout and include the module from
`main.rs`. Where practical, testable logic should move into a library
crate so unit tests do not depend on process startup.

Tests that need access to private items in a production module may use a
`#[cfg(test)]` module declaration from that production module with a
`#[path]` attribute pointing into the centralized `unit_tests/` tree.
Promote an item to `pub(crate)` only when that visibility is a legitimate
crate-internal API. Do not make an item `pub` only for tests.

### 4.2 Isolation Contract

Unit tests are function-level checks and must not change the real
environment. They must not:

- require root or sudo;
- open nl80211 or netlink devices;
- load or use `mac80211_hwsim`;
- create network namespaces, interfaces, or processes;
- depend on hostapd, wpa_supplicant, NetworkManager, or `shulid`;
- access the network or external services;
- modify system configuration;
- depend on wall-clock time, sleep, global randomness, or test order;
- leave files outside a temporary directory.

Allowed inputs are in-memory data, immutable fixtures from `testdata/`,
temporary files, and injected test doubles. Time, randomness, and other
external effects must be provided through injectable traits or explicit
parameters.

### 4.3 Scope

Unit tests cover function- and module-level behavior, including:

- request and response encoding and validation;
- configuration parsing and validation;
- information-element, frame, and packet codecs;
- state-machine transitions and error mapping;
- capability selection and policy decisions;
- cryptographic vectors and key derivation;
- retry, timeout, and backoff calculations;
- small in-memory integration points inside one crate.

Tests that require a real kernel, driver, daemon, or independent protocol
peer belong to an integration layer.

### 4.4 Test Doubles and Determinism

Production code should depend on narrow traits for external effects such
as time, randomness, netlink transport, process execution, and filesystem
access. Unit tests inject deterministic implementations of those traits.
Test-only branches must not be added to production logic. `#[cfg(test)]`
is limited to module declarations, test helpers, and test-only trait
implementations.

The unit-test job runs without root. The workspace currently sets
`RUST_TEST_THREADS=1` for kernel-state safety; individual hermetic crates
may be run in parallel when they have no shared global state. A unit test
that needs shared global state is misclassified and should move to an
integration layer.

## 5. CI Integration Tests

The hwsim environment uses the nl80211 `mac80211_hwsim` kernel module.
Both CI integration layers use a Linux environment with root access,
network namespaces, `iw`, and `wireless-regdb`. They must not run on a
host where NetworkManager, wpa_supplicant, or another WiFi daemon manages
the test radios. The two layers run as separate CI jobs.

### 5.1 Shared hwsim Contract

- Create radios once per test process where possible.
- Give every test a unique network namespace and run directory.
- Move AP phys into the test namespace; never assume persistent `phyN`
  names.
- Resolve interfaces by MAC address or current phy, not by index.
- Stop child processes and delete namespaces during both success and
  failure cleanup.
- Run tests serially because `mac80211_hwsim` is global kernel state.
- Record kernel, driver, hostapd, wpa_supplicant, and shuli versions with
  each run.
- Preserve configurations, daemon logs, control-socket events, and
  optional packet captures for failed tests.

### 5.2 Rust rstest Layer

This layer tests the `shuli-wifi` library against the AP stack
implemented by `shuli-ap`. The AP runs as `shuli-apd` in a dedicated
network namespace so its netlink state is isolated from the station;
the test binary links `shuli-ap` for configuration and control types.
The WiFi integration tests live in `src/wifi/integration_tests/` and are
enabled by the `hwsim-tests` feature. They use `rstest` for
parameterized cases and may use crate-private test hooks because they
compile inside the crate. Tests that need isolated private
implementation details remain unit tests.

`rstest` provides parameterized scenarios. Shared setup is provided by
crate-local RAII helpers such as `HwsimFixture` and `WifiTestEnv`:

- a hwsim environment with radios and namespaces;
- an AP daemon built from `shuli-ap`;
- a client instance built from `shuli-wifi`;
- scenario parameters such as security mode, PMF policy, topology, and
  driver or capability mode;
- cleanup guards that stop the AP and remove namespaces.

Tests assert client behavior and AP-side state. They may use the AP
control interface and logs for diagnostics, but must not depend on a
specific daemon process. Negative paths, capability mismatch paths, and
state-machine recovery use the library APIs directly rather than
shelling out.

The layer runs as a root CI job with a serialized test runner.

### 5.3 Pytest Layer

The pytest layer tests process boundaries and independent protocol
implementations. It uses `mac80211_hwsim`, network namespaces, real
daemon processes, and real control interfaces. The interoperability
entry point is `tests/test_interop.py`; the shared AP and STA process
backends live under `tests/testlib/`. The three supported pairings are:

| Pairing | System under test | Role of counterpart |
|---|---|---|
| `shulid` against `shuli-apd` | station daemon and AP daemon | end-to-end daemon behavior |
| `wpa_supplicant` against `shuli-apd` | `shuli-apd` | independent STA reference |
| `shulid` against `hostapd` | `shulid` | independent AP reference |

The second and third pairings are required. They detect faults that are
invisible when both endpoints come from shuli and may share the same
incorrect assumption.

A shared `testlib` provides:

- hwsim radio creation, assignment, and teardown;
- unique netns, interface, socket, and run-directory allocation;
- process lifecycle and readiness checks;
- AP backends for `shuli-apd` and `hostapd`;
- STA backends for `shulid` and `wpa_supplicant`;
- structured event and log collection;
- bounded condition waits with clear failure messages;
- optional artifact preservation through `SHULI_TEST_KEEP=1`.

Scenarios are described once in a backend-neutral form. Adapters
translate a scenario into `shuli-apd` YAML and `hostapd.conf`, or into
`shulid` YAML and `wpa_supplicant.conf`. Tests must not duplicate
configuration or lifecycle code per pairing.

External implementations must be pinned and capability-checked. Their
builds must include the features required by the selected scenarios,
such as SAE, OWE, EAP-TLS, 802.11w, FT, and 802.11k/v where applicable.
CI fails when a required feature is missing. Local runs may skip only
with an explicit capability check and reason.

Tests requiring arbitrary frame injection, exact internal state, or
deterministic kernel fault injection remain in the Rust layer instead of
being approximated with shell commands.

### 5.4 CI Jobs

CI has separate jobs for:

- hermetic unit tests, without root;
- wired veth and MKA integration tests, with root;
- Rust rstest hwsim tests, with root and serialized execution;
- pytest hwsim pairings, with root, hostapd, wpa_supplicant, and
  wireless-regdb installed.

The Rust unit job excludes tests that need real netlink, veth, EAPOL
sockets, or hwsim state. The wired job enables the
`wired-integration-tests` feature, and the WiFi job enables the
`hwsim-tests` feature.

```sh
cargo test --workspace --lib --bins
sudo -E cargo test -p shuli-wired --lib --features wired-integration-tests
sudo -E cargo test -p shuli-wifi --lib --features hwsim-tests
sudo -E pytest -q tests/test_interop.py
```

The unit job must not start kernel modules or network namespaces. The
integration jobs run on a dedicated runner or a clean environment where
no production WiFi daemon owns the test radios. All jobs upload failure
artifacts. Missing mandatory CI prerequisites are failures, not skips.

## 6. Real WiFi Test Bed

The hardware layer is manual and is not a CI gate. It validates driver,
firmware, radio, and regulatory behavior that hwsim cannot model.

The topology has two hosts:

- AP host: runs `wifi_test_bed ap`, which uses `shuli-ap` to create the
  BSSes.
- STA host: runs `wifi_test_bed st`, which uses `shuli-wifi` to connect.

`tools/run_physical_test_bed.sh` is the orchestration entry point. The
AP worker must be ready before the station starts. Both sides run as
root, reload the real driver as required, and use a per-run output
directory.

The hardware layer uses the Rust crates directly. It does not use
hostapd or `shuli-apd` as the AP under test. Its purpose is to validate
the same client and AP stack on real radios, including driver-specific
connection paths, firmware behavior, regulatory rules, roaming, power
save, and recovery behavior where the hardware supports them.

Hardware results are reviewed manually. The test bed must:

- isolate the test interfaces from production networking;
- restore regulatory and interface state after a run;
- collect AP and STA logs, configurations, and result summaries;
- report unsupported hardware features explicitly instead of silently
  passing;
- leave exhaustive protocol and fault-injection coverage to hwsim.

## 7. Target Repository Layout

```text
src/<crate>/unit_tests/       hermetic unit tests
src/wifi/integration_tests/   Rust rstest hwsim tests
src/wired/integration_tests/  veth and MKA integration tests
tests/test_interop.py         pytest interoperability matrix
tests/testlib/                shared Python AP/STA harness
testdata/                     immutable test fixtures
tools/run_physical_test_bed.sh
design/test_framework.md
```

The current legacy Python modules under `tests/` remain migration
sources. New process-level coverage should use `test_interop.py` and
the shared `testlib` backends rather than adding another standalone
fixture stack.

## 8. Test Data and Artifacts

- Static fixtures live under `testdata/` and are read-only.
- Certificates and keys used by tests are test-only assets under
  `testdata/certs/` and must never be production credentials.
- Each integration run gets a unique temporary directory containing
  generated configurations, logs, events, and result metadata.
- Artifacts from failed CI tests are uploaded with the job result.
- Hardware test archives are stored outside the repository.
- Logs include enough context to reproduce the exact daemon, kernel, and
  external-tool versions.

## 9. Failure, Retry, and Flakiness Policy

- Readiness waits use a deadline and a clear error message. Fixed
  `sleep` calls are not synchronization.
- Retries are allowed only for externally owned readiness, such as a
  kernel interface appearing after a driver reload. They must be
  bounded and logged.
- A failure leaves enough artifacts to distinguish a product defect, an
  environment failure, and an unsupported capability.
- Tests must not silently skip in mandatory CI. A skip requires an
  explicit capability check and a reason in the test report.
- Tests that share kernel state run serially. Hermetic tests may run in
  parallel.

## 10. Migration and Acceptance Criteria

The framework is complete when:

- unit test code is under `src/<sub_crate>/unit_tests/` and runs without
  root or real interfaces;
- the Rust hwsim layer uses `rstest` and tests `shuli-wifi` against
  `shuli-ap` through the `hwsim-tests` feature in CI;
- the wired integration layer is enabled only through
  `wired-integration-tests` and runs with root;
- the pytest layer covers the three required pairings in CI;
- the hardware test bed is reproducible manually with `wifi_test_bed`;
- failure artifacts and external-tool versions are collected;
- no test layer depends on copied setup code or undocumented host state.

Migration order:

1. Move embedded unit tests into `unit_tests/` modules and remove
   test-only visibility exceptions where possible.
2. Introduce feature-gated Rust hwsim and wired integration modules and
   convert `shuli-ap`-backed client tests to `rstest`.
3. Refactor the Python suite around AP and STA backends, then add the
   independent `wpa_supplicant` and `hostapd` pairings.
4. Align the hardware test bed and its documentation with the shared
   scenario definitions where practical.

## 11. Non-Goals

- Listing individual test cases.
- Replacing hardware validation with hwsim.
- Treating hostapd or wpa_supplicant as a correctness oracle for
  behavior not defined by the relevant standards.
- Running the real-hardware test bed in CI.
