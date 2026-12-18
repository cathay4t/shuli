## Design decisions (need a policy/API decision before fixing)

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

## WiFi AP and test-bed improvement tasks

- Document the FullMAC SAE/OWE limitations more clearly.

## Laptop resume from long sleep
- Use CLOCK_BOOTTIME based deadline to handle laptop suspend and resume
