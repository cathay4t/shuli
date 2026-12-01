# WiFi AP Feature and Test-Bed Plan

Status: complete for the current validation scope. Future hostapd parity
work remains in the gap table, and hardware-limited cases are recorded
below.

Last updated: 2026-12-01

## Goal

Bring `shuli-ap` up to a practical hostapd-compatible feature set and require
every supported AP feature to be tested in both:

- `wifi_test_bed` on the physical two-VM RF path.
- `mac80211_hwsim` integration tests in CI.

The physical test bed is a manual, pre-merge and release validation layer.
The `mac80211_hwsim` matrix is the deterministic CI gate.

## Test Environment

| Role | Host | Interface | Control network | WiFi hardware |
| --- | --- | --- | --- | --- |
| AP | `dev` | `wlp3s0u4` | `192.168.122.2/24` on `enp2s0` | MediaTek MT7921U USB |
| STA | `fed` | `wlp2s0u4` | `192.168.122.50/24` on `enp1s0` | MediaTek MT7921U USB |

Both hosts are libvirt virtual machines. Each VM has a separate USB WiFi
dongle passed through from the host. The dongles use the `mt7921u` Linux
driver and support 2.4 GHz, 5 GHz, AP mode, HE, and SoftMAC userspace MLME.

Operational notes:

- Both VMs see the same `/home/fge/Source/shuli` checkout.
- The wiphy index changes after each USB driver reload. Never persist a
  `phyN` name across runs.
- `fed` reaches the AP control listener at `192.168.122.2`.
- The default regulatory domain has no-initiate-radiation flags on most
  5 GHz channels. A country/regulatory setup is required before 5 GHz AP
  tests.
- Repeated failed AP starts can leave the MT7921U firmware in a bad state.
  Each physical test case must unload and reload `mt7921u` on both hosts.

Manual run shape:

```sh
ssh dev 'cd /home/fge/Source/shuli && cargo run --bin wifi_test_bed -- \
    ap --listen 192.168.122.2:12384 --iface wlp3s0u4 --case all'
ssh fed 'cd /home/fge/Source/shuli && cargo run --bin wifi_test_bed -- \
    st --connect 192.168.122.2:12384 --iface wlp2s0u4'
```

## Required Test Policy

Every `shuli-ap` feature follows the same sequence:

1. Add unit tests for configuration validation and emitted netlink or
   management-frame bytes.
2. Add a `mac80211_hwsim` integration case that proves the end-to-end AP/STA
   behavior and data path.
3. Add or extend a `wifi_test_bed` case for the same behavior.
4. Run the `wifi_test_bed` case manually on `dev` and `fed`.
5. Record the physical result, including firmware or driver limitations.

A feature is not supported if it is only accepted by YAML or only works on
`mac80211_hwsim`.

Feature verification may use:

- AP and station logs.
- `iw dev`, `iw phy`, scan output, station dump, and survey counters.
- Packet capture on a monitor interface.
- `shuli-apctl status` and feature-specific control commands.
- Ping or another data-path check after association.

## Hostapd Feature Gap

The comparison source is hostapd 2.11 under
`/home/fge/Public_Sources/wpa_supplicant-2.11`, especially
`src/ap/ap_config.{c,h}`, `src/ap/beacon.c`, and hostapd's nl80211 driver.

| Area | Hostapd option or behavior | Current `shuli-ap` | Plan |
| --- | --- | --- | --- |
| Radio | `beacon_int` | Hardcoded 100 TU | Add per-radio config |
| Radio | `dtim_period` | Hardcoded 2 | Add per-BSS config |
| Radio | `country_code`, `ieee80211d` | Field exists but is unused | Apply regulatory domain and country IE |
| Radio | `supported_rates`, `basic_rates` | Fixed 1-54 Mbps legacy set | Add configurable rate sets |
| Radio | `hw_mode` 2.4/5/6 GHz | `b`, `g`, and `a`, plus explicit bands | Physical 5 GHz passes; 6 GHz is hardware-limited |
| Radio | HT, VHT, HE, EHT capabilities | HT, VHT, HE, and EHT implemented | HT/VHT/HE physical cases pass; EHT is hardware-limited |
| Radio | Channel width, secondary channel, ACS, DFS | 20/40/80 MHz, survey-ranked ACS, DFS CAC, and radar recovery | Hwsim-covered; physical radar injection is unavailable |
| BSS | `ssid`, `bssid`, multiple BSS | Supported | Keep covered |
| BSS | `ignore_broadcast_ssid` modes 0/1/2 | All three modes supported | Hwsim and physical covered |
| BSS | `max_num_sta` | Association-time limit enforced | Physical zero-station rejection passes |
| BSS | `ap_max_inactivity` | Explicit timeout supported | Physical disconnect timeout passes |
| BSS | `wmm_enabled`, `wmm_uapsd` | Valid WMM and u-APSD elements | Hwsim and physical covered |
| BSS | `auth_algs` | Open System only | Shared Key remains out of scope |
| BSS | `bridge`, `isolate`, VLAN | Bridge and isolation supported; VLAN not supported | Keep bridge/isolation covered; VLAN is out of scope |
| BSS | `max_listen_interval` | Not validated | Add association rejection rule |
| Security | Open, WPA2-PSK, PSK-SHA256 | Supported | Keep covered |
| Security | SAE H2E/HnP, password ID, anti-clogging | Supported | P-256 group 19 is configurable; other groups are rejected |
| Security | OWE | Supported | Keep covered |
| Security | WPA2/WPA3-Enterprise EAP-TLS | Supported | Add more EAP methods later |
| Security | FT-PSK and FT-SAE | Supported | Keep covered |
| Security | PMF disabled/optional/required | Supported | Keep covered |
| Security | CCMP, BIP-CMAC-128, BIP-GMAC-256 | Supported | Add remaining valid ciphers |
| Security | Transition Disable, Extended Key ID | Supported | Keep covered |
| Security | `wpa_group_rekey` | Supported | Keep group rekey covered |
| Security | `wpa_ptk_rekey` | Supported | Keep PTK rekey covered |
| Security | `wpa_psk_file` | Supported for WPA2-PSK and FT-PSK | Keep per-MAC PSK coverage |
| Security | OCV and beacon protection | Not supported on AP | Add after PMF parity |
| Security | RADIUS and external EAP servers | Not supported | Out of current embedded scope |
| Roaming | 802.11k neighbor report | Supported | Keep covered |
| Roaming | 802.11v BTM | Supported | Extend action request fields |
| Roaming | PMKSA caching and OKC | Configurable lifetime, expiry, and PSK-scoped OKC | Keep expiry and cross-credential tests |
| Policy | MAC ACL allow/deny lists | Supported with hostapd precedence | Keep hwsim and physical coverage |
| Policy | WPS, DPP, FILS, SAE-PK, Hotspot 2.0 | Not supported | Out of current scope |
| Policy | WEP, WPA1, TKIP-only, WEP shared auth | Not supported | Out of scope |
| Policy | WPS, VLAN, AP/VLAN, proxy ARP | Not supported | Out of scope until base parity |

## Confirmed Bugs

### Beacon IE ordering

`shuli-ap` placed ERP and Extended Supported Rates IEs before the TIM that
the kernel inserts. The MT7921U accepted `START_AP` but did not transmit a
usable beacon. Hostapd places these IEs in the beacon tail, after the TIM.

Status: fixed by splitting beacon head and tail. The physical STA now
authenticates and associates to an open BSS.

### Open BSS control-port advertisement

`shuli-ap` advertised an 802.1X control port on an open BSS. Hostapd does
not. The control-port attribute is now emitted only for secured BSSes.

Status: fixed; needs a regression assertion in the netlink unit tests.

### Test-bed SAE mode panic

`wifi_test_bed` constructs the mode string `Sae`, but its mapper only
accepted lowercase `sae`. This panics before the SAE case starts.

Status: fixed by accepting both the serialized and legacy mode spellings.

### Repeated-case driver reset

The current test bed resets the USB driver once before the whole matrix.
After the first case, later `set interface flags` operations can time out.

Status: fixed; both AP and station workers reset their USB driver before
every physical case.

### Invalid WMM AC parameters

The WMM parameter element placed AIFSN, ACI, and CW values in the wrong
nibbles. Linux warned that the AP advertised invalid parameters. The AC
records now match the hostapd defaults.

Status: fixed and covered by netlink element unit tests, hwsim, and the
physical WMM U-APSD case.

### Truncated HE and EHT PPE thresholds

The PPE threshold size calculation treated the NSS field as a zero-based
count. On the MT7921U this truncated the HE Capabilities element, so
mac80211 downgraded the connection and rejected the mandatory HE selector.
HE and EHT calculations now use the one-based NSS count.

Status: fixed. HE40 and HE80 associate and pass a physical RF data path.

### Incorrect wide-channel metadata

VHT Operation advertised a zero Basic MCS field, and scanner metadata
reset VHT20/40 width to 20 MHz. HT40 secondary-channel information was
also omitted for 80 MHz operation. The AP and scanner now preserve the
correct center channel, HT secondary channel, and Basic MCS field.

Status: fixed and covered by AP and scan unit tests plus physical
HT40/VHT80/HE40/HE80 runs.

### Rate selectors treated as legacy rates

The scanner interpreted HT/VHT/HE membership selectors as legacy basic
rates. BSS rate metadata now excludes membership selectors and reports
the actual legacy rate set.

Status: fixed. Physical HT20 exposed the regression before the fix.

## Implementation Order

### Batch 1: Base hostapd compatibility

- Fix beacon/probe/association IE ordering.
- Add `beacon_int`, per-BSS `dtim_period`, supported and basic rates.
- Add hidden-SSID modes 0, 1, and 2.
- Add WMM and optional u-APSD advertisement.
- Add `max_num_sta` and `ap_max_inactivity`.
- Add regulatory country setup and a 5 GHz test.
- Add validation for SSID length, rates, DTIM, beacon interval, and country.

Batch 1 implementation and non-6 GHz physical coverage are complete.

### Batch 2: Security and policy parity

- Add SAE group configuration.
- Add group and PTK rekey state machines.
- Add file-backed per-station PSKs.
- Add PMKSA lifetime and OKC configuration.
- Add bridge and AP isolation.
- Add MAC allow and deny lists.

Batch 2 implementation is complete. The supported SAE group is limited to
P-256 group 19. Other configured groups fail validation, and a station
selecting an unsupported group is rejected with status 77.

### Batch 3: PHY capability parity

- HT20/HT40, required-HT policy, and HT capability forwarding are
  implemented.
- VHT20/40/80 and required-VHT policy are implemented.
- HE capabilities and required-HE policy are implemented.
- EHT capabilities and required-EHT policy are implemented and
  hwsim-tested.
- 6 GHz HE operation and 6 GHz band capabilities are implemented and
  unit-tested. Physical validation is skipped because the MT7921U does not
  support 6 GHz.
- DFS channel availability checks and radar recovery are implemented.
  Hwsim injects a radar event and verifies recovery, association, and ping.
- ACS ranks usable channels by survey interference and falls back to
  channel order when survey data is unavailable.
- HE40 and HE80 pass on the physical MT7921U pair. EHT80 passes on hwsim;
  the physical MT7921U pair does not advertise EHT support.

## Test-Bed Expansion

The test-bed CLI and case model provide these controls:

- `--hw-mode` with `a`, `b`, or `g`, plus explicit `auto`, `2.4ghz`,
  `5ghz`, and `6ghz` band selection.
- Channel width, secondary channel, center channel, HT/VHT/HE/EHT, and
  required-PHY controls.
- ACS and DFS enablement controls.
- Per-case channel, country, beacon interval, DTIM, rate set, WMM,
  hidden mode, maximum stations, and inactivity timeout.
- Station-side expected BSS metadata such as beacon interval, DTIM, rates,
  WMM, hidden mode, and negotiated security.
- A pass result only after station association and a bidirectional data-path
  check.
- Automatic full driver reload on both hosts before each case.
- Clear failure reporting when a requested channel is not usable under the
  current regulatory domain.

Physical case matrix:

- Open 2.4 GHz baseline.
- Open 5 GHz with country setup.
- HT20 and HT40 with required HT.
- VHT80, HE40, and HE80 with required PHY capabilities.
- ACS-selected 5 GHz operation.
- Hidden SSID directed probe.
- Custom beacon interval and DTIM.
- Custom basic and supported rates.
- WMM enabled/disabled and WMM U-APSD.
- Maximum station count rejection.
- Inactivity timeout deauthentication.
- Each supported security and roaming case already present.

Each case also has a corresponding `mac80211_hwsim` test with the same
pass criteria.

## Current Validation Snapshot

- `shuli-ap` unit tests: 73 passed, 0 failed.
- `wifi_test_bed` unit tests: 12 passed, 0 failed.
- `wl-nl80211` tests: 195 passed, plus 2 doctests.
- Full workspace tests: 467 passed, 0 failed. This includes 256
  `shuli-wifi`/hwsim integration tests.
- Workspace Clippy passes with `-D warnings`.
- The hwsim teardown now removes stale interfaces and waits for module
  unload. The former `test-wlan0` busy/NIC setup failure is resolved.
- Physical compatibility passes: `open-5ghz`, `ht20`, `ht40`, `vht80`,
  `he40`, `he80`, `acs-5ghz`, `wmm-uapsd`, and `max-num-sta`.
- Physical `ap-inactivity` connects, verifies the data path, observes the
  AP timeout, and confirms the station is removed.
- Physical Batch 2 passes: `sae-group-19`, `group-rekey`, `ptk-rekey`,
  `wpa2-psk-file`, `pmksa-lifetime`, `open-bridge`, `open-isolate`,
  `acl-allow`, and `acl-deny`.
- The physical PMKSA case expires the cache, reconnects, observes a PMKSA
  miss, and verifies the data path after full SAE.
- Physical 6 GHz and EHT runs are unavailable because the MT7921U does not
  advertise those capabilities. EHT80 remains hwsim-tested.
- Radar recovery is hwsim-tested through the hwsim debugfs radar injector.
  The physical MT7921U pair has no supported radar-injection path.
- The physical test bed has one station. `open-isolate` proves driver
  acceptance and AP reachability; hwsim proves station-to-station blocking.
- The MT7921U advertises `#{ AP } <= 1`, so two-BSS FT and OKC cases cannot
  run on the physical pair. Their coverage is hwsim-only.
