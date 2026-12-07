# shuli-ap / shuli-apd implementation plan

Goal: replace hostapd in the shuli integration test suite with a native
Rust AP stack:

- `shuli-ap` - AP library (nl80211 AP interface management, beacon/IE
  construction, AP MLME, EAPOL authenticator, SAE/OWE/FT responder, EAP
  server, control protocol).
- `shuli-apd` - daemon (YAML config, netdev/BSS lifecycle, control
  socket).
- `shuli-apctl` - small control CLI used by tests (replaces
  `hostapd_cli`).

The client-side `shuli-wifi` code stays the reference behavior: the
tests must pass unchanged apart from the AP provisioning helper.

## Design decisions

- **Interface ownership**: `shuli-apd` creates the primary AP netdev
  when absent and creates/deletes secondary BSS vifs itself from YAML.
- **Control**: Unix domain socket with a line-oriented text protocol;
  `shuli-apctl` is a thin client. Test helper spawns the real daemon.
- **Crypto**: shared primitives move to `shuli-core`; `shuli-wifi`
  keeps its client state machines, `shuli-ap` adds AP role machines.
- **nl80211**: use and extend the local
  `/home/fge/Source/netlink/wl-nl80211` checkout as a path dependency.
  Upstream-ready typed builders are preferred over raw
  `Nl80211Attr::Other` hacks.
- **Transport**: EAPOL over an `AF_PACKET`/`ETH_P_PAE` socket (the
  hostapd path) so both client control-port modes keep working.
- **MLME**: userspace AP MLME via `REGISTER_FRAME` for auth, assoc,
  reassoc, deauth, disassoc, probe request, and action frames; responses
  are sent with `NL80211_CMD_FRAME`; stations are created with
  `NEW_STATION` and authorized with `SET_STATION`.

## YAML sketch

```yaml
control_socket: /run/shuli-apd.sock
radios:
  - phy: phy1
    interface: wifi_ap       # optional, created on the phy when absent
    channel: 1
    hw_mode: g
    bss:
      - ssid: Test-WIFI-PSK
        bssid: 02:00:00:00:01:00
        security:
          mode: wpa2-psk
          passphrase: "12345678"
          pmf: disabled          # disabled | optional | required
          pairwise_cipher: ccmp
          group_cipher: ccmp
          group_mgmt_cipher: bip-cmac-128
          transition_disable: 0x08
          extended_key_id: true
          ft:
            mobility_domain: a1b2
            r0kh: [{bssid: "...", nas_id: ap1, key: "..."}]
            r1kh: [{bssid: "...", key: "..."}]
          eap:
            ca_cert: /path/ca.pem
            server_cert: /path/server.pem
            private_key: /path/server.key
            users: /path/eap-users
        bss_transition: true
        rrm_neighbor_report: true
```

## Status (2026-11-17)

- **Done**: M0, M1, M2, M3, M4, M5, M6, M7, M8 and M9.
- **Done for M7**: FT-PSK/FT-SAE key hierarchy and over-the-air FT
  reassociation, 802.11k Neighbor Report responses, BTM enabled
  capability, and the `BSS_TM_REQ` control command. The FT, BTM,
  signal-roam and cross-SSID tests run against `shuli-apd`.
- **Done for M8**: the EAP authenticator and EAP-TLS server live in
  `shuli-core`; the AP runs EAP-TLS over EAPOL and starts the 4-way
  handshake from the MSK. WPA2/WPA3-Enterprise tests run against
  `shuli-apd`.
- **Security parity**: AP-side OCV, beacon protection, PMF policy
  enforcement, EAP-MSCHAPv2, 128/256-bit CCMP/GCMP and BIP suites, and
  SAE groups 19/20/21 are implemented with negative coverage.
- **Done for M9**: the Rust WiFi integration suite no longer uses
  hostapd, and `shuli-apd` has a man page, example config, systemd unit,
  README and CHANGELOG entries.

## Milestones

### M0 - shared crypto primitives in shuli-core [done]
- Move KDF/SAE/OWE/FT/4-way/OCV primitives from `shuli-wifi` into
  `shuli-core` (feature `wifi-crypto`), keeping `shuli-wifi` behavior
  identical via re-exports.
- No functional change; all existing unit tests must pass.
- Commit: `core: share WiFi crypto primitives with the AP stack`.

### M1 - wl-nl80211 AP API [done]
- Add typed attributes and request builders for:
  `START_AP`/`SET_BEACON` (beacon head/tail, interval, DTIM, hidden
  SSID, privacy, auth type, WPA versions, AKM/cipher suites, IE,
  probe/assoc response IEs, AP settings flags), `NEW_STATION`,
  `SET_STATION`, `DEL_STATION` (STA flags2, AID, listen interval,
  supported rates, capability, WME), and `NEW_INTERFACE` (MAC/BSSID,
  iftype).
- Add a unit test that emits every new request and checks the attrs.
- Commit in `wl-nl80211`: `nl80211: add AP mode requests and attributes`.
- Commit in `shuli`: `deps: use local wl-nl80211 with AP mode support`.

### M2 - AP skeleton, daemon and open network [done]
- New crates `src/ap` (`shuli-ap`) and `src/apd` (`shuli-apd`).
- Config parsing, netdev creation, `START_AP`, beacon/probe/assoc
  response IEs, `REGISTER_FRAME`, open auth/assoc handling,
  `NEW_STATION`, control socket + `shuli-apctl`
  (`status`, `disable`, `enable`, `disassociate`, `stop`).
- Test helper `ApTestEnv` in the WiFi tests spawns `shuli-apd`; migrate
  open-network tests.
- Commit: `ap: add the shuli-ap library and shuli-apd daemon`.

### M3 - WPA2-PSK / PMF / 4-way authenticator [done]
- AP EAPOL authenticator: PTK derivation, Message 1/3/4, GTK/IGTK
  generation, key install, station authorization, replay handling,
  retransmission.
- Config: WPA-PSK, WPA-PSK-SHA256, PMF optional/required, CCMP,
  TKIP group advertisement (for client NoSupport test),
  transition-disable, extended key-id.
- PMKSA cache + `PMKSA_FLUSH`, `DISASSOCIATE` reason handling.
- Migrate the WPA2 tests (open/TKIP/PMF/SHA256/two-BSS basic/PMKSA).
- Commit: `ap: implement the WPA2-PSK authenticator`.

### M4 - SAE responder [done]
- AP SAE state machine: commit/confirm, H2E and HnP, anti-clogging
  token, password identifier, SAE-EXT-KEY, BIP-GMAC-256 IGTK,
  `SA_QUERY`, PMKSA caching/PMKID advertisement.
- Migrate the SAE tests.
- Commit: `ap: implement the SAE responder`.

### M5 - OWE responder [done]
- AP OWE DH exchange in (re)association, PMK/PMKID derivation, PMF
  required, 4-way with OWE AKM.
- Migrate the OWE tests.
- Commit: `ap: implement the OWE responder`.

### M6 - multi-BSS and multi-radio [done]
- Secondary BSS vif creation/deletion, per-BSS BSSID/SSID/security,
  per-BSS control targeting, multiple radios.
- Migrate the two-SSID, same-SSID and two-AP tests.
- Commit: `apd: support multi-BSS and multi-radio configurations`.

### M7 - FT and 802.11v/11k [done]
- AP FT: MDIE/FTIE, R0KH/R1KH, PMK-R0/R1 derivation, FT-PSK and
  FT-SAE authentication, reassociation, key install.
- Neighbor Report response, BSS transition enabled IEs,
  `BSS_TM_REQ` control command.
- Migrate the FT/BTM/signal-roam/cross-SSID tests.
- Commits: `ap: implement BTM and neighbor reports`,
  `ap: add the FT key hierarchy and reassociation scaffolding`, and
  `ap: complete FT-SAE and FT reassociation`.

### M8 - WPA2/WPA3-Enterprise EAP-TLS server [done]
- `shuli-core` EAP server state machine + EAP-TLS server (rustls),
  including client-certificate verification, fragmentation and the
  RFC 9190 protected success indication.
- AP 802.1X authenticator integration, WPA-EAP and WPA-EAP-SHA256
  AKMs, PMF for WPA3-Enterprise.
- Migrate the Enterprise tests.
- Commit: `ap: implement the EAP-TLS enterprise authenticator`.

### M9 - test migration cleanup and docs [done]
- Remove hostapd/hostapd_cli helpers and configs from the tests.
- Add `shuli-apd` man page, config example, README/CHANGELOG entries,
  packaging.
- Run the complete integration suite on `ssh dev`; no hostapd
  dependency remains.
- Commit: `test: run the WiFi integration suite against shuli-apd`.

## Verification

Every milestone runs the existing crypto/unit tests plus the migrated
integration subset. The complete WiFi integration suite is hostapd-free:

```sh
ssh dev 'cd /home/fge/Source/shuli && cargo test --workspace'
ssh dev 'cd /home/fge/Source/shuli &&
cargo test -p shuli-wifi wifi_client_ -- --test-threads=1'
ssh dev 'cd /home/fge/Source/shuli && cargo clippy --workspace --all-targets'
```

`cargo test` already runs through `sudo` (see `.cargo/config.toml`);
`ssh dev` is used because the test host has the required kernel and
`mac80211_hwsim`.
