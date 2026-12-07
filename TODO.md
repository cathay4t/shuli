## Design decisions (need a policy/API decision before fixing)

- Wired EAP mode never transitions to MACsec/MKA even though the
  EAP-derived CAK/CKN helpers exist. Decide whether `WiredAuth::Eap`
  should start MKA after authorization (and support 256-bit CAKs) or
  document PSK-only MACsec.
- IPsec certificate identities: only IP/FQDN are bound to the
  certificate; Email/DER-DN/KeyId identities accept any certificate
  signed by the configured CA. Decide the SAN/DN matching rules.
- IPsec config knobs without effect: `XfrmConfig.esn`,
  `RekeyConfig.grace`, `LocalConfig.interface`, `IpsecClient.configs`;
  `mark_mask` defaults to 0 and silently disables a configured mark.
  Decide which to implement and which to remove/validate.

## M5 remaining from the test improvement plan

- Add strongSwan X.509, EAP-TLS, and NAT-T external interoperability
  cases.
- Implement outbound multi-peer selection and failover for connections
  with multiple configured peers.
- Add responder-side stateless COOKIE challenge generation.
- Measure and record changed-line coverage for the new IPsec code.

## WiFi AP and test-bed improvement tasks

- Close remaining AP security parity gaps: add AP-side OCV and beacon
  protection, more EAP methods, valid 256-bit and other missing cipher
  suites, and SAE groups beyond P-256 group 19; add PMF and beacon
  protection negative tests.
- Document the FullMAC SAE/OWE limitations more clearly.
