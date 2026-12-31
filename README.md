# 书立 (shuli)

**Linux WiFi client and access point, wired 802.1X, and IPsec in Rust**

The `shuli-wifi`, `shuli-ap`, `shuli-wired`, and `shuli-ipsec` crates and
the `shulid` / `shuli-apd` daemons authenticate a Linux station (client)
to modern WiFi and wired 802.1X networks, run a native WiFi access point,
and terminate native IKEv2/IPsec tunnels, written entirely in Rust.

## Features

* **WPA3-Personal** - SAE with hash-to-element and hunting-and-pecking
  fallback, anti-clogging tokens, optional SAE password identifiers, and
  NIST P-256/P-384/P-521 groups (SAE groups 19/20/21).
* **WPA2-Personal** - PSK (AKM 2) and PSK-SHA256 (AKM 6).
* **WPA3-OWE** - WPA3 open networks.
* **WPA2-Enterprise and WPA3-Enterprise** - 802.1X / EAP-TLS (rustls,
  TLS 1.3, RFC 9190 MSK), mandatory PMF for WPA3. The native AP also
  implements EAP-MSCHAPv2; EAP-MD5 is available in the shared core but
  is rejected for WPA AKMs because it derives no keying material.
* **SoftMAC and FullMAC drivers** - SoftMAC (mac80211) uses
  `NL80211_CMD_AUTHENTICATE`/`ASSOCIATE`; FullMAC drivers use
  `NL80211_CMD_CONNECT` for open, WPA2-PSK/PSK-SHA256 and
  WPA2/WPA3-Enterprise, with the 4-way handshake in userspace over
  nl80211 or raw EAPOL as advertised by the wiphy.
* **Roaming** - 802.11r fast BSS transition (FT-PSK / FT-SAE), 802.11v
  BTM, 802.11k Neighbor Reports before quick roam scans, and
  signal-triggered roam scans; PMKSA caching and OKC.
* **Wired 802.1X** - EAP-TLS over Ethernet (raw AF_PACKET EAPOL).
* **MACsec** - 802.1X/MKA key agreement with a pre-shared CAK or an
  EAP-derived CAK/CKN, kernel MACsec SA installation, and automatic
  liveness/SAK rotation.
* **IPsec** - native IKEv2 (PSK, X.509, EAP-TLS client), route-based XFRM
  interfaces, Child SA rekeying, NAT-T, DPD, and ownership-scoped XFRM
  cleanup.  No libreswan or strongSwan runtime dependency.
* **Hardening** - WoWLAN (opt-in), OCV, Extended Key ID, Transition
  Disable, beacon protection (BIGTK), BIP cipher negotiation
  (GMAC-256/CMAC-256/GMAC-128/CMAC-128), CCMP-128/CCMP-256/GCMP-128/
  GCMP-256/TKIP data ciphers, and rejection of DHCP Classless Static
  Routes to mitigate TunnelVision (CVE-2024-3661).
* **WiFi access point** - `shuli-apd` creates AP/BSS interfaces and runs
  the userspace AP MLME, WPA2/WPA3-Personal, OWE, Enterprise (EAP-TLS
  and EAP-MSCHAPv2), 802.11r FT, 802.11k/v, OCV, beacon protection,
  128/256-bit cipher suites, and a `shuli-apctl` control CLI.
* **Rust crates** - Async `shuli-wifi`, `shuli-ap`, and `shuli-wired`
  libraries with a shared `shuli-core` EAP engine.
* **shulid daemon** - YAML configuration, one client per network
  namespace, systemd unit, handling both WIFI and IP config.

## Workspace layout

* `shuli-core` - shared errors, EAP/EAP-TLS peer and server, EAPOL
  framing, FT/SAE/OWE crypto, and `EapConfig`.
* `shuli-wifi` - WiFi/WPA client.
* `shuli-ap` - WiFi access point library (`shuli-apd` daemon and
  `shuli-apctl` control CLI).
* `shuli-wired` - wired 802.1X/EAP and MACsec/MKA client.
* `shuli-ipsec` - native IKEv2 engine and `XfrmManager` (usable by
  [zyri](https://github.com/nispor/zyri)).
* `shulid` - the client daemon.
* `tools/` - developer/debugging tools.

WPA2/WPA3-Enterprise support is enabled by default through the
`shuli-wifi` crate's `enterprise` Cargo feature. Build with
`--no-default-features` to omit the EAP/EAP-TLS supplicant and its TLS
dependency.

## Using the daemon for simple WiFi configuration

Full configuration examples are stored in
[`docs/examples/wifi_config.yml`](docs/examples/wifi_config.yml),
[`docs/examples/eap_config.yml`](docs/examples/eap_config.yml),
[`docs/examples/eap_macsec_config.yml`](docs/examples/eap_macsec_config.yml),
[`docs/examples/macsec_config.yml`](docs/examples/macsec_config.yml),
[`docs/examples/ipsec_config.yml`](docs/examples/ipsec_config.yml), and
[`docs/examples/apd_config.yml`](docs/examples/apd_config.yml).

`shulid` reads YAML from `/etc/shuli/config.yml` (or a path given on the
command line).  It targets small systems that don't run zyri: each WiFi
entry is configured either fully static or fully dynamic (DHCP):

```yaml
---
version: 1
wifis:
  - ssid: Test-WIFI-OPEN
    interface: any
    ipv4:
      # automatically set IP, route and DNS
      auto: true
    ipv6:
      auto: true
  - ssid: Test-WIFI
    password: "12345678"
    # bssid: 02:00:00:00:00:11 # pin to one AP (no failover to other
    #                          # BSSes of the same SSID)
    # hidden: true # AP hides its SSID; probe for it by name
    # preferred: true # pick this SSID before stronger BSSes of other
    #                # configured SSIDs while it is found
    # wowlan: true # arm WoWLAN triggers (disconnect, GTK rekey
    #              # failure) while connected; off by default
    dns:
      nameservers:
        - 2001:db8:1::254
        - 192.0.2.1
      searches:
        - example.org
    ipv4:
      auto: false # full static configuration
      address:
        - ip: 192.0.2.251
          prefix-length: 24
      gateway: 192.0.2.1
    ipv6:
      auto: false
      address:
        - ip: 2001:db8:1::1
          prefix-length: 64
      gateway: 2001:db8:1::254
```

IPsec point-to-point or site-to-site tunnel:

```yaml
ipsecs:
  - name: office
    topology: site-to-site
    local:
      address: 192.0.2.10
      identity: gw.example.org
    peers:
      - remote:
          address: 198.51.100.1
          identity: office-gw.example.org
        selectors:
          local: [10.10.0.0/24]
          remote: [10.20.0.0/24]
        auth:
          # At least 16 bytes; use a random secret rather than a passphrase.
          psk: "replace-with-a-long-random-secret"
    xfrm:
      interface: ipsec-office
```

Wired 802.1X authentication:

```yaml
ethernets:
  - name: eth0
    eap:
      identity: user@example.org
      ca_cert: /etc/shuli/ca.pem
      client_cert: /etc/shuli/client.pem
      client_key: /etc/shuli/client.key
      server_name: radius.example.org
    ipv4:
      auto: true
```

## Running a native access point

`shuli-apd` is the AP counterpart of `shulid`.  It reads a YAML file
describing one or more radios and the BSSes served by each radio, creates
missing AP/BSS interfaces itself, and runs the userspace AP MLME,
WPA2/WPA3-Personal, OWE, Enterprise (EAP-TLS/EAP-MSCHAPv2), FT,
802.11k/v, OCV, and beacon protection.  See
[`docs/examples/apd_config.yml`](docs/examples/apd_config.yml) and
`docs/man/shuli-apd.8` for the complete schema.

5 GHz and 6 GHz operation requires the `wireless-regdb` regulatory
database. Without it the kernel stays at country `00` and `shuli-apd`
reports the missing package when a configured `country` cannot be
activated.

The radio entry controls the channel plan and PHY advertisements:

- `channel`, `hw_mode`, and `band`: primary channel, legacy mode, and
  optional `auto`/`2.4ghz`/`5ghz`/`6ghz` override.
- `beacon_int`, `supported_rates`, and `basic_rates`: beacon interval
  and legacy rate sets.
- `country`, `ieee80211d`, and `ieee80211h`: regulatory country, Country
  element generation from the active kernel rules, and DFS/radar
  handling.
- `acs`: survey-ranked automatic channel selection.
- `ieee80211n`/`require_ht`, `ieee80211ac`/`require_vht`,
  `ieee80211ax`/`require_he`, and `ieee80211be`/`require_eht`: PHY
  generation and association policy.
- `channel_width`, `secondary_channel`, and `center_channel`: 20-320 MHz
  operation metadata.

Per-BSS options include `dtim_period`, `wmm_enabled`, `wmm_uapsd`,
`max_num_sta`, `max_listen_interval`, `ap_max_inactivity`, `bridge`,
`ap_isolate`, the MAC ACL files, the rekey intervals, and the 802.11k/v
`rrm_neighbor_report`/`bss_transition` flags.

```yaml
---
control_socket: /run/shuli-apd.sock
radios:
  - phy: phy1
    interface: wifi_ap
    channel: 1
    hw_mode: g
    bss:
      - ssid: Test-WIFI-PSK
        bssid: 02:00:00:00:01:00
        bss_transition: true
        rrm_neighbor_report: true
        security:
          mode: wpa2-psk
          passphrase: "12345678"
      - ssid: Test-WIFI-SAE
        bssid: 02:00:00:00:02:00
        security:
          mode: sae
          sae_password: "12345678"
          sae_groups: [19, 20, 21]
          pmf: required
          ocv: true
          beacon_prot: true
          pairwise_cipher: ccmp-256
          group_cipher: gcmp-256
          group_mgmt_cipher: bip-gmac-256
```

Start the daemon and drive it through `shuli-apctl` over the control
socket (`status`, `disable`, `enable`, `disassociate`, `pmksa_flush`,
`sa_query`, `bss_tm_req`, `stop`):

```sh
sudo shuli-apd /etc/shuli-apd.yml &
sudo shuli-apctl -p /run/shuli-apd.sock status
sudo shuli-apctl -p /run/shuli-apd.sock bss_tm_req 02:00:00:00:00:01 \
    pref=1 neighbor=02:00:00:00:02:00,0,81,1,10
```

`bss_tm_req` also accepts `disassoc_timer`, `valid_int`, `dialog_token`,
`bss_term=TSF,DURATION`, `url=URL`, `abridged`, and per-candidate
preference subelements through a trailing `pref=N` neighbor field.
Malformed arguments are rejected.

The packaged `shuli-apd.service` starts it at boot with
`/etc/shuli-apd.yml` and restricts the daemon to the network
capabilities it needs with `NoNewPrivileges=yes`.  The same daemon
instance can serve multiple radios and multiple BSSes per radio;
commands without a target apply to every BSS.

### Physical WiFi test bed

`tools/run_physical_test_bed.sh` runs the two-VM test bed over SSH: the
AP worker on `dev`, the station on `fed`, and timestamped AP/STA log
archives plus console logs under a unique `/tmp/shuli-wifi-testbed.*`
directory. The script prepares isolated per-VM Cargo target directories,
repairing ownership left by earlier privileged builds. Override the
hosts, interfaces, control address, selected cases, or artifact paths
with environment variables documented in the script.

```sh
tools/run_physical_test_bed.sh
CASES=open,he40 tools/run_physical_test_bed.sh
```

## Performance benchmark

`tools/benchmark/` compares the shuli daemons against the reference WiFi
stack on the physical MT7921U test bed.  It exercises all four AP/STA
pairings, so `shuli-apd` is measured with both `wpa_supplicant` and
`shulid`, and `shulid` is measured with both `hostapd` and `shuli-apd`.
The test uses WPA2-PSK, 2.4 GHz HT20, three runs per pairing, six seconds
of idle sampling, and ten seconds of iperf3 TCP traffic in each direction.

```sh
./run_benchmark.sh <AP_NODE_IP> <STA_NODE_IP>
```

The harness records process CPU from per-thread scheduler runtime, RSS from
`/proc/<pid>/status`, and receiver TCP throughput from iperf3.  See
[`tools/benchmark/README.md`](tools/benchmark/README.md) for
prerequisites, options, and the measurement details.

![Benchmark chart](tools/benchmark/results/benchmark.png)

| Process | Role | Idle CPU (median) | TCP-load CPU (median) | RSS (median) |
| --- | --- | ---: | ---: | ---: |
| hostapd | AP | 0.0000% | 0.0002% | 10.20 MiB |
| shuli-apd | AP | 0.0000% | 0.0000% | 7.50 MiB |
| wpa_supplicant | STA | 0.0012% | 0.0004% | 10.90 MiB |
| shulid | STA | 0.0000% | 0.0000% | 10.22 MiB |

All daemons stay well below 0.1% of one CPU core, with no measurable
`shuli-apd` or `shulid` CPU use in the ten-second traffic windows.
`shuli-apd` uses about 26% less RSS than `hostapd`, and `shulid` uses about
6% less RSS than `wpa_supplicant`.  TCP throughput remains in the same
25-39 Mbit/s range for every pairing.  CCMP frame forwarding is entirely in
the kernel, so the userspace shuli control path adds no WiFi data-path
penalty.  The downlink and uplink medians are 32.3 and 37.9 Mbit/s for the
native shuli pair, versus 29.3 and 35.5 Mbit/s for the reference pair; the
direction-to-direction spread is 2.4 GHz RF and rate-adaptation noise, not a
consistent shuli penalty.

## Installing and running shulid

Build and install the daemons, the systemd units, and the default config:

```sh
cargo build --release
sudo install -Dm755 target/release/shulid /usr/bin/shulid
sudo install -Dm644 packaging/shulid.service /etc/systemd/system/shulid.service
sudo install -Dm600 docs/examples/wifi_config.yml /etc/shuli/config.yml
sudo install -Dm755 target/release/shuli-apd /usr/bin/shuli-apd
sudo install -Dm755 target/release/shuli-apctl /usr/bin/shuli-apctl
sudo install -Dm644 packaging/shuli-apd.service /etc/systemd/system/shuli-apd.service
sudo install -Dm644 docs/examples/apd_config.yml /etc/shuli-apd.yml
sudo systemctl daemon-reload
sudo systemctl enable --now shulid
sudo systemctl enable --now shuli-apd
```

`shulid` and `shuli-apd` must run with root privileges (`CAP_NET_ADMIN`
and `CAP_NET_RAW`); `shulid` also starts DHCP, writes IPv6 sysctls, and
updates `/etc/resolv.conf`.

## Capturing WiFi debug data

`tools/monitor_wifi.sh` captures nl80211 netlink packets, zyri/shuli
events, kernel messages, `iw event`, and periodic link/station snapshots.
It requires root or passwordless sudo and writes to
`~/tmp/wifi_debug/<timestamp>/` (override with `WIFI_DEBUG_DIR`). Stop it
with Ctrl-C. See the script header for the other environment variables.

## Using the `shuli-wifi` crate

Add this dependency to your Cargo.toml:

```toml
[dependencies.shuli-wifi]
version = "0.6.2"
```

A `WifiClient` manages one or more wifi-phy interfaces with a single
nl80211 socket and multicast subscription. Run **one** `WifiClient` per
network namespace. Each interface has a background state-machine worker,
so callers do not poll `run()`.

Single interface:

```rust
use shuli_wifi::{WifiLinkStatus, WifiClient, WifiConfig};

#[tokio::main]
async fn main() -> Result<(), shuli_wifi::WifiError> {
    let mut config = WifiConfig::new("wlan0");
    config.add_network("Test-WIFI", Some("12345678"))
        .add_network("Office-WIFI", Some("office-secret"))
        .add_network("Guest-Open", None);

    let client = WifiClient::start(vec![config]).await?;
    let iface = client.interface("wlan0").expect("configured interface");
    let mut state = iface.state();
    loop {
        let current = state.borrow_and_update().clone();
        println!("{}: {:?}", current.name, current.link);
        if current.link == WifiLinkStatus::Connected {
            break;
        }
        state.changed().await.expect("interface state channel closed");
    }
    client.shutdown().await;
    Ok(())
}
```

Multiple interfaces with one client:

```rust
use std::collections::HashSet;

use shuli_wifi::{WifiLinkStatus, WifiClient, WifiConfig};

#[tokio::main]
async fn main() -> Result<(), shuli_wifi::WifiError> {
    let mut wlan0 = WifiConfig::new("wlan0");
    wlan0.add_network("Home", Some("home-secret"));
    let mut wlan1 = WifiConfig::new("wlan1");
    wlan1.add_network("Office", Some("office-secret"));

    let client = WifiClient::start(vec![wlan0, wlan1]).await?;
    let mut subscription = client.subscribe();
    let mut connected = HashSet::new();

    for state in subscription.initial() {
        println!("{}: {:?}", state.name, state.link);
        if state.link == WifiLinkStatus::Connected {
            connected.insert(state.id);
        }
    }
    while connected.len() < 2 {
        let Some(event) = subscription.recv().await else {
            break;
        };
        let event = event.expect("subscriber should not lag");
        match event.as_ref() {
            shuli_wifi::WifiSubscriptionEvent::StateChanged { state } => {
                if state.link == WifiLinkStatus::Connected {
                    connected.insert(state.id);
                    if let Some(link) = &state.current_link {
                        println!("{}: {}", state.name, link.ssid);
                    }
                }
            }
            shuli_wifi::WifiSubscriptionEvent::InterfaceError { error, .. } => {
                eprintln!("{error}");
            }
            _ => {}
        }
    }
    client.shutdown().await;
    Ok(())
}
```

Use `WifiInterface::state()` for the authoritative current snapshot.
`WifiSubscription` provides edge-triggered notifications and reports lag
instead of blocking interface workers. Commands such as
`set_networks()`, `arm_wowlan()`, and `disarm_wowlan()` are sent to the
interface worker and remain valid if the caller stops waiting for the
completion future.

Suspend/resume is not delivered by nl80211. Call
`WifiClient::notify_resume()` from the platform resume notification
(systemd-logind's `PrepareForSleep`, a systemd sleep hook, or the
equivalent on your platform). The client then re-checks each interface's
kernel association: a preserved association gets an immediate full
all-channel best-BSS scan so a stronger AP found while asleep is selected,
while a lost link cancels any pending retry backoff and starts a fast
reconnect. `shulid` detects resume by comparing
`CLOCK_BOOTTIME` with `CLOCK_MONOTONIC`. The comparison is driven by a
`TFD_TIMER_CANCEL_ON_SET` timerfd, so there is no periodic polling.

Interface handles carry a stable `WifiInterfaceId`. Removing and
re-adding an interface with the same kernel name creates a new identity,
so late commands on an old handle cannot affect the replacement.

## Known Limitation

We deliberately skip these features due to extensive development cost and
lacking of user request:

- SAE/WPA3 on `FullMAC/NL80211_CMD_CONNECT` via external auth
- OWE on `FullMAC/NL80211_CMD_CONNECT`
- FT roaming on `FullMAC/NL80211_CMD_CONNECT`
- SAE-PK

### DHCP Classless Static Routes

`shulid` intentionally does not support DHCP Classless Static Routes
(RFC 3442 option 121) or the Microsoft variant (option 249). It does not
request either option, and it ignores them if a DHCP server sends them
anyway.

This is a deliberate mitigation for TunnelVision (CVE-2024-3661), where
a DHCP server can install routes that override VPN or IPsec policy.
`shulid` only uses the DHCP Router option (3) for a default route. If a
network requires split routes, configure them statically or express them
as IPsec traffic selectors.

## Contact

 * Create github issue
 * Use Matrix room: [`#rust-netlink:fedora.im`][matrix_room_url]

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for third-party
dependencies and the external `wireless-regdb` prerequisite.

[matrix_room_url]: https://app.element.io/#/room/#rust-netlink:fedora.im
