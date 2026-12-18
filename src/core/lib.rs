// SPDX-License-Identifier: Apache-2.0

//! Shared 802.1X/EAP core: error types, EAP framing and peer state
//! machine, EAP-TLS, EAP-MSCHAPv2, EAP-MD5, and the common EAPOL-EAP
//! frame codec used by both the WiFi and wired crates.

#[cfg(feature = "eap")]
mod config;
#[cfg(feature = "eap")]
pub mod eap;
#[cfg(feature = "eap")]
pub mod eap_md5_server;
#[cfg(feature = "eap")]
pub mod eap_mschapv2_server;
#[cfg(feature = "eap")]
pub mod eap_server;
#[cfg(feature = "eap")]
pub mod eap_tls;
#[cfg(feature = "eap")]
pub mod eap_tls_server;
#[cfg(feature = "eap")]
pub mod eapol;
mod error;
#[cfg(feature = "wifi-crypto")]
#[doc(hidden)]
pub mod wifi_crypto;
#[cfg(feature = "wifi-crypto")]
#[doc(hidden)]
pub mod wifi_wire;

#[cfg(test)]
mod unit_tests;

pub use self::error::{ErrorKind, WifiError};
#[cfg(feature = "eap")]
pub use self::{
    config::EapConfig,
    eap_md5_server::{EapMd5Server, EapMd5ServerConfig},
    eap_mschapv2_server::{EapMschapv2Server, EapMschapv2ServerConfig},
    eap_server::{
        EapServer, EapServerAction, EapServerMethod, EapServerMethodAction,
        EapUser, parse_eap_credentials, parse_eap_users,
    },
    eap_tls::{EapTlsConfig, EapTlsMethod},
    eap_tls_server::{EapTlsServer, EapTlsServerConfig},
};

/// Alias for callers that prefer a transport-neutral error name.
pub type Error = WifiError;
