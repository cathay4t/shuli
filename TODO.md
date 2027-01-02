# TODO

## Handle interrupted netlink dumps

Priority: medium.

The link, route, WiFi scan/station/interface/wiphy/survey, and other dump
callers rely on `rtnetlink`, `wl-nl80211`, and `xfrmnetlink` streams that
currently discard reply header flags. Once those crates expose
`NLM_F_DUMP_INTR` and overrun errors, retry transient incomplete dumps at
the shuli call sites instead of applying possibly inconsistent state.
Track the crate-side work in their TODO.md files.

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

## WiFi: FT PMKSA caching semantics

Priority: medium. Needs maintainer feedback.

FT variants are looked up in the PMKSA cache but never inserted, so FT
PMKSA caching is dead code. Decide whether to implement FT PMKSA entries
or drop the lookup.

## Core: SAE H2E hash and P-521 bit length

Priority: high. Needs maintainer feedback.

Groups 20/21 use SHA-256 instead of group-specific hashes, and P-521 HnP
derives 528-bit pwd-values instead of 521-bit ones. Interop vectors and
the P-521 reduction change need maintainer review.

## Core: OCV Group Message 2 omits OCI and echoes non-zero Key RSC

Priority: high.

`WifiFourWayState::process_group_rekey()` builds the group-key Message 2
with empty Key Data and copies Message 1's Key RSC into the reply. Under
OCV, Message 2 must carry the STA's OCI KDE in Key Data, and 802.11
requires Key RSC to be zero. The AP's `process_group_msg2()` rejects the
frame, breaking OCV group rekeying.

## Core: FTIE MIC uses AES-CMAC for FT-SAE-EXT-KEY

Priority: high.

`ft_mic()` and `ftie_reassoc_request()` always compute AES-128-CMAC.
FT-SAE-EXT-KEY uses HMAC-SHA-256 (16-byte truncated) for the FTIE MIC, so
FT roaming on those networks fails MIC validation against
hostapd/wpa_supplicant.

## WiFi: SAE-EXT-KEY and FT-SAE-EXT-KEY auth routed to open-system path

Priority: high.

The `Authenticated` event handler only excludes `Sae` and `FtSae` from the
open-system branch. `SaeExtKey` and `FtSaeExtKey` enter that branch, so
normal SAE commit status 126 is reported as a rejection and the SAE
exchange never runs.

## AP: Group, management, and beacon keys are never set as default

Priority: high.

`install_gtk()`, `install_igtk()`, and `install_bigtk()` only send
`NL80211_CMD_NEW_KEY` with default flags. The kernel applies default key
selection only through a following `NL80211_CMD_SET_KEY`, so mac80211
never activates the default multicast, management, or beacon keys and
group rekey never switches the TX key index.

## AP: FT PTK derivation and installation wrong for 32-byte pairwise keys

Priority: high.

The AP's FT `derive_ptk()` branch for 32-byte TK ciphers uses sorted MACs
instead of the FT-PTK context (SNonce || ANonce || BSSID || STA-ADDR).
`handle_ft_reassoc()` also installs only a 16-byte TK from the fixed
48-byte `derive_ft_ptk()`, so TKIP/CCMP-256/GCMP-256 FT associations fail
or derive the wrong key.

## AP: Missing or invalid security credentials accepted

Priority: high.

`ApConfig::validate()` never validates passphrases, SAE passwords, or FT
mobility domains. PSK BSSes with invalid passphrases silently fail to
build `PskAuth` and reject every station, while SAE BSSes with no
password configured authenticate with an empty password.

## AP: Unvalidated center_channel panics PHY IE construction

Priority: high.

For 80 MHz channels validation only checks that `center_channel` is set.
An out-of-range value passes `ApConfig::validate()` and then panics at
`PhyIes::new()`'s `expect("validated center channel")` (or is truncated
into an 8-bit IE field).

## IPsec: INVALID_KE_PAYLOAD retry narrows the proposal set

Priority: high.

`retry_sa_init_with_ke()` removes every IKE proposal except the requested
DH group. RFC 7296 requires resending the full set of acceptable suites
after an unauthenticated `INVALID_KE_PAYLOAD`; narrowing the offers lets
an attacker force a weaker offered group and drops valid proposals.

## IPsec: Configuration Payload missing CFG Type header

Priority: high.

RFC 7296 requires the Configuration Payload body to start with the
one-octet CFG Type and three reserved zero octets. Encode/decode skip
that four-byte header, so every CP request is malformed. Parsing also
accepts IPv6 addresses shorter than 17 bytes and ignores the prefix
length, and address-family selection uses the underlay address instead of
the inner selector family.

## IPsec: IKE SA Delete carries SPIs and ignores zero-SPI deletes

Priority: high.

IKE SA Delete payloads are sent with `spi_size = 8` and the local SPI,
which RFC 7296 §3.11 forbids. Inbound IKE Deletes are only acted on when
they contain a matching SPI, so compliant peers' zero-SPI deletes leave
the IKE SA and Child SA running.

## Daemon: DHCP lease change deletes a shared default route

Priority: high.

When a DHCP renewal changes the address or prefix but keeps the same
gateway, `apply_dhcpv4_lease()` treats the existing route as already
installed and omits it from the new resource list. `stale_resources()`
then removes the old route, leaving the interface with no default route.

## Daemon: Wired DHCP updates discarded and DHCP failure leaves port unconfigured

Priority: high.

`apply_network_config()` drops the DHCP update receiver immediately.
Wired renewals therefore lose DNS updates, and a later DHCP failure
removes IP resources while `run_wired_interface()` keeps the port marked
connected forever.

## AP: Extended Key ID capability and negotiation design

Priority: medium. Needs maintainer feedback.

`extended_key_id` config appends a Key ID KDE to Message 3, but the AP
never advertises the EKID capability bit, does not check the station's
capability, and always uses key ID 0. Decide whether to implement EKID
key-ID selection/alternation or remove the configuration option.

## AP: SAE/FT session bounds and lifetime policy

Priority: medium. Needs maintainer feedback.

SAE and FT authentication sessions have no cap or expiry, and the FT
PMK-R0 cache ignores `r0_key_lifetime`. The policy for session limits,
timeouts, and anti-clogging admission needs maintainer input.

## WiFi test bed: AP inactivity success criteria

Priority: medium. Needs maintainer feedback.

The inactivity scenario accepts any post-connect retry/scanning state as
a successful timeout, even when caused by an unrelated station error.
Decide what evidence (disconnect reason 4, AP status counter, or state)
the scenario should require.

## Daemon: Gateway-less default route policy

Priority: medium. Needs maintainer feedback.

`current_default_routes()` ignores gateway-less default routes, so
metric planning can collide with device routes and treat any EEXIST as
success. Confirm whether gateway-less routes should be tracked and how
route collisions should be handled.
