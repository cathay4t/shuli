## Design decisions (need a policy/API decision before fixing)

- WiFi link cleanup on SSID switch/roam: addresses, routes, and
  `/etc/resolv.conf` from the previous network are never removed, and
  `add_default_route` deliberately uses a growing metric, so a stale
  default route can stay preferred. Decide what shuli owns and when to
  delete it.
- WiFi stale `ASSOCIATED` / `CONNECT` results are still applied without
  checking the attempt generation (only `PORT_AUTHORIZED` is gated now);
  a generation counter shared with the kernel events would be the clean
  fix.
- WiFi group rekey drops IGTK/BIGTK from the returned KDEs; installing
  them needs an API change so `process_group_rekey` can return the new
  management keys to the caller.
- Wired MKA: expired peers and retired SAKs are not removed from the
  kernel; duplicate SCIs are not rejected and Key Server election uses
  only the SCI. Decide the ownership/removal rules and how to detect a
  duplicate SCI safely.
- Wired MACsec netdev reuse accepts any interface with the configured
  name without checking that it is a SecY with matching base/SCI/encrypt
  settings. Decide whether to reject, rename, or verify/recreate.
- Wired EAP mode never transitions to MACsec/MKA even though the
  EAP-derived CAK/CKN helpers exist. Decide whether `WiredAuth::Eap`
  should start MKA after authorization (and support 256-bit CAKs) or
  document PSK-only MACsec.
- Wired 802.1X stops reading EAPOL after the first EAP-Success; switch
  reauthentication and link-down/up recovery need a reauth state machine.
- IPsec: outbound multi-peer selection and failover are not
  implemented; multiple configured peers are currently selected only
  on the responder side. Responder-side stateless COOKIE challenges
  are also missing.
- IPsec external interoperability currently covers strongSwan PSK,
  Child SA rekey, DPD, and deletion. Add X.509, EAP-TLS, and NAT-T
  cases against an independent peer.
- IPsec certificate identities: only IP/FQDN are bound to the
  certificate; Email/DER-DN/KeyId identities accept any certificate
  signed by the configured CA. Decide the SAN/DN matching rules.
- IPsec config knobs without effect: `XfrmConfig.esn`,
  `RekeyConfig.grace`, `LocalConfig.interface`, `IpsecClient.configs`;
  `mark_mask` defaults to 0 and silently disables a configured mark.
  Decide which to implement and which to remove/validate.
- Daemon DHCPv4 only applies the first lease (no T1/T2 renewal,
  rebinding, or release) and IP configuration is not retried after a
  failure. Decide the renewal/retry policy and whether failed configs
  should keep the connection up.
- Core EAP: `EapPeer` keeps no last identifier/response, so
  retransmitted EAP-Requests are reprocessed instead of replaying the
  cached response; RFC 9190 protected success indication is not
  required before accepting EAP-Success. Both need a session-state
  design decision.

## M5 remaining from the test improvement plan

- Add strongSwan X.509, EAP-TLS, and NAT-T external interoperability
  cases.
- Implement outbound multi-peer selection and failover for connections
  with multiple configured peers.
- Add responder-side stateless COOKIE challenge generation.
- Measure and record changed-line coverage for the new IPsec code.

## WiFi AP and test-bed improvement tasks

These are beyond the hostapd feature gap table in `test_bed_plan.md`.

- Close remaining AP security parity gaps: add AP-side OCV and beacon
  protection, more EAP methods, valid 256-bit and other missing cipher
  suites, and SAE groups beyond P-256 group 19; add PMF and beacon
  protection negative tests.
- Address the client and daemon gaps already listed above: link,
  address, route, and DNS cleanup on roaming or SSID switch; generation
  checks for stale `ASSOCIATED`/`CONNECT` results; IGTK/BIGTK group-rekey
  handling; DHCPv4 renewal; EAP retransmission caching; and clearer
  FullMAC SAE/OWE limitations.
