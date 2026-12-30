# TODO

## Handle interrupted netlink dumps

Priority: medium.

The link, route, WiFi scan/station/interface/wiphy/survey, and other dump
callers rely on `rtnetlink`, `wl-nl80211`, and `xfrmnetlink` streams that
currently discard reply header flags. Once those crates expose
`NLM_F_DUMP_INTR` and overrun errors, retry transient incomplete dumps at
the shuli call sites instead of applying possibly inconsistent state.
Track the crate-side work in their TODO.md files.

## Daemon: DHCP DNS updates overwrite configured static DNS

Priority: high.

`DhcpUpdate::Lease` updates are applied unconditionally by
`NetworkManager::update_dns()`, replacing static DNS configured for the
network with DHCP-provided DNS and clearing it on renewals without DNS.

## Daemon: DHCP renewal removes the still-active address

Priority: high.

When a renewed lease changes only the route plan, `run_lease_session()`
applies the new resources and then removes every old resource, deleting
the address that both plans share.

## Daemon: Failed DHCP apply leaks partial resources

Priority: high.

`apply_dhcpv4_lease()` returns an error after installing the address and
earlier routes without rolling them back.

## Daemon: IPsec applies DNS after Child SA setup fails

Priority: high.

`run_ipsec()` calls `apply_dns()` even when `apply_child()` fails, so
`/etc/resolv.conf` can point at a tunnel that has no SA, address, or route.

## Daemon: Wired reauthentication skips IP configuration

Priority: high.

After a successful apply `connected` is never reset on a wired failure.
DHCP is shut down on failure, but after reconnecting the `connected` flag
skips `apply_network_config()`.

## Daemon: IPsec DNS ownership and precedence

Priority: medium. Needs maintainer feedback.

IPsec writes `/etc/resolv.conf` directly, outside the daemon DNS
ownership layer. It never restores the original file and can conflict
with WiFi or multiple IPsec connections. The ownership/precedence design
needs maintainer input.

## Daemon: Wired static IP and DNS cleanup

Priority: medium. Needs maintainer feedback.

`apply_network_config()` discards the `IpResource` list returned for wired
static configuration and writes DNS outside the shared DNS ownership
layer, so wired resources are never cleaned up. Decide whether wired
should use the shared `NetworkManager` lifecycle.

## Daemon: DNS restore failure loses the original resolv.conf

Priority: medium.

`SystemNetworkBackend::restore_dns()` takes `original_resolv_conf`
before attempting to write or remove `/etc/resolv.conf`. On failure the
saved original is gone and cannot be retried.

## WiFi test bed: Unbounded protocol line reads

Priority: medium.

`Connection::recv()` uses an unlimited `read_line()`, allowing a peer to
exhaust memory in the privileged test-bed process.

## WiFi test bed: No timeout waiting for hello

Priority: medium.

The server waits indefinitely for the station's first `hello` after
accepting a connection, blocking all cases.

## WiFi test bed: `run_optional` ignores non-zero exit status

Priority: medium.

`run_optional()` treats any spawned command as successful even when the
command exits non-zero, hiding failures such as interface mode or address
flush errors.

## WiFi test bed: BTM target ignores the primary BSSID

Priority: medium.

`run_btm_roam()` only considers explicitly configured BSSIDs, so when the
station starts on the second BSS there is no alternate target even though
the primary BSS is valid.

## Wired: EAP retransmission fires in a tight loop

Priority: high.

`retry_in()`/`tick()` use `last_rx_at.or(last_tx_at)`. After the first
retransmission at `t+2s`, `last_rx_at` remains older than `last_tx_at`,
so the next tick retransmits immediately and exhausts the retry budget.

## Wired: EAPOL frames are accepted without address filtering

Priority: high.

`handle_eapol()` learns `peer_mac` from any unicast source before
validating the frame and never filters the destination address or pins
the authenticator MAC. Spoofed frames can corrupt CAK/CKN derivation and
feed bogus input into the EAP state machine.

## Wired: MKA MI collision leaves installed MACsec SAs

Priority: high.

On an MI collision `reset_mi()` clears in-memory state but never clears
the kernel SAs, leaving old TX/RX keys installed until device shutdown.

## Wired: Peer SCI change leaves a stale RX SC

Priority: high.

When a live peer changes SCI, the old RX SC is never removed and
`rx_installed` remains set, so no RX SA is installed for the new SCI.

## IPsec: Cleanup forgets objects whose deletion failed

Priority: medium.

`XfrmManager::cleanup_owned()` clears `policies`, `sas`, and `interfaces`
even when deletion failed, so a later cleanup cannot retry and the
kernel objects leak.

## IPsec: XFRM selector conversion broadens ranges

Priority: high. Needs maintainer feedback.

Non-prefix address ranges and port ranges are converted to broader
prefixes/wildcards, installing policies broader than negotiated. Decide
whether unsupported ranges should be rejected or decomposed.

## IPsec: Certificate identity binding for Email/DN/KeyId

Priority: high. Needs maintainer feedback.

`verify_peer()` validates the chain and EKU but does nothing for
`Email`, `DerAsn1Dn`, or `KeyId` identities. DN/Email matching semantics
need maintainer confirmation.

## WiFi: Background roam scan aborted on healthy signal

Priority: high.

`process_roam_scan_results()` returns early when the live signal is above
the threshold even for proactive background scans, so the healthy-link
safety net never selects a strictly stronger BSS.

## WiFi: BTM and RRM frames not sender-validated

Priority: high.

WNM BTM requests and RRM neighbor reports are accepted without checking
the sender BSSID against the connected AP.

## WiFi: BTM target discards the matched network config

Priority: high.

`pick_btm_target()` returns only the BSS, and `handle_wnm_frame()` starts
the roam with the current network config even if the BTM target belongs
to another configured SSID.

## WiFi: `update_networks()` leaves stale `link.network`

Priority: medium.

When keeping a live connection, `update_networks()` doesn't refresh
`link.network`, so later reconnects and roam decisions use old passwords,
roaming thresholds, WoWLAN, OCV, or SAE settings.

## WiFi: `WifiNetworkConfig` Debug exposes passwords

Priority: medium.

The derived `Debug` implementation prints plaintext Wi-Fi passwords and
SAE password identifiers.

## WiFi: FT PMKSA caching semantics

Priority: medium. Needs maintainer feedback.

FT variants are looked up in the PMKSA cache but never inserted, so FT
PMKSA caching is dead code. Decide whether to implement FT PMKSA entries
or drop the lookup.

## Core: Four-way Message 3 with empty Key Data bypasses checks

Priority: high.

Empty key data skips OCV, Extended Key ID, and RSNE/RSNXE downgrade
checks. The replay counter is also advanced before key data validation.

## Core: EAP-TLS server accepts non-empty ACK for protected success

Priority: high.

After protected success, any non-empty EAP-TLS response can complete the
handshake instead of requiring an empty EAP-TLS ACK.

## Core: EAP-TLS reassembly state survives framing errors

Priority: medium.

Malformed or truncated EAP-TLS fragments return an error without
clearing reassembly state, poisoning subsequent messages.

## Core: SAE H2E hash and P-521 bit length

Priority: high. Needs maintainer feedback.

Groups 20/21 use SHA-256 instead of group-specific hashes, and P-521 HnP
derives 528-bit pwd-values instead of 521-bit ones. Interop vectors and
the P-521 reduction change need maintainer review.

## AP: Station deauth/disassoc does not delete the kernel station

Priority: high.

Userspace station-initiated deauth/disassoc removal only drops local
state; the kernel station and its keys stay installed.

## AP: FT reassociation failures report status success

Priority: high.

`send_ft_reassoc_failure()` uses `assoc_resp_body()`, which hardcodes a
zero success status, so clients see a successful reassociation.

## AP: FT Authentication Response omits PMKR0Name PMKID

Priority: high.

The FT Authentication Response RSNE has no PMKID, so standard
supplicants reject it.

## AP: Group rekey leaves `psk_auth.group` stale

Priority: high.

Group rekey updates BSS and existing station keys but not the cached
`psk_auth.group`; new WPA2-PSK stations receive stale group keys.

## AP: FT-reassociated stations block group rekey

Priority: high.

`station_blocks_group_rekey()` treats FT stations (`wpa: None`,
`ptk: Some`) as pending 4-way handshakes forever.

## AP: Reassociation Request fixed-field offsets are wrong

Priority: high.

The reassociation parser reads capability and listen interval from the
Current AP Address field, and the unit-test helper encodes the same
wrong layout.

## AP: 40 MHz center-channel index is off by two

Priority: high.

VHT/HE Operation center-channel indices use `channel + secondary * 4`
instead of the correct `channel + secondary * 2`.

## AP: Country IE omits 5 GHz UNII-3 channels

Priority: medium.

The 5 GHz country channel sequence generates nonexistent `1 mod 4`
channels and omits real UNII-3 channels 149-177.

## AP: `parse_hex` panics on non-ASCII input

Priority: medium.

Byte slicing of a filtered UTF-8 `String` can panic on multibyte input
from control commands.

## AP: `shuli-apd -c` missing argument uses default config

Priority: medium.

A trailing `-c` leaves the path unset and silently loads the default
configuration instead of reporting an error.

## AP: `allocate_aid` can loop forever at full capacity

Priority: medium.

Reassociation at full station capacity loops through every AID without
an exit condition.
