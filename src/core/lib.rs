// SPDX-License-Identifier: Apache-2.0

//! Shared 802.1X/EAP core: error types, EAP framing and peer state
//! machine, EAP-TLS, and the common EAPOL-EAP frame codec used by both
//! the WiFi and wired crates.

mod config;
pub mod eap;
pub mod eap_server;
pub mod eap_tls;
pub mod eap_tls_server;
pub mod eapol;
mod error;
#[cfg(feature = "wifi-crypto")]
#[doc(hidden)]
pub mod wifi_crypto;

#[cfg(test)]
mod tests;

pub use self::{
    config::EapConfig,
    eap_server::{
        EapServer, EapServerAction, EapServerMethod, EapServerMethodAction,
        parse_eap_users,
    },
    eap_tls::{EapTlsConfig, EapTlsMethod},
    eap_tls_server::{EapTlsServer, EapTlsServerConfig},
    error::{ErrorKind, WifiError},
};

/// Alias for callers that prefer a transport-neutral error name.
pub type Error = WifiError;
