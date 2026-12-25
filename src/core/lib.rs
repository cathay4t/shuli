// SPDX-License-Identifier: Apache-2.0

//! Shared 802.1X/EAP core: error types, EAP framing and peer state
//! machine, EAP-TLS, EAP-MSCHAPv2, EAP-MD5, and the common EAPOL-EAP
//! frame codec used by both the WiFi and wired crates.

#[cfg(feature = "eap")]
mod config;
#[cfg(feature = "eap")]
mod eap;
#[cfg(feature = "eap")]
mod eap_md5_server;
#[cfg(feature = "eap")]
mod eap_mschapv2_server;
#[cfg(feature = "eap")]
mod eap_server;
#[cfg(feature = "eap")]
mod eap_tls;
#[cfg(feature = "eap")]
mod eap_tls_server;
#[cfg(feature = "eap")]
mod eapol;
mod error;
#[cfg(feature = "wifi-crypto")]
mod wifi_crypto;
#[cfg(feature = "wifi-crypto")]
mod wifi_wire;

#[cfg(test)]
mod unit_tests;

pub use self::error::{CoreError, CoreErrorKind};
#[cfg(feature = "eap")]
pub use self::{
    config::EapConfig, eap::*, eap_md5_server::*, eap_mschapv2_server::*,
    eap_server::*, eap_tls::*, eap_tls_server::*, eapol::*,
};
#[cfg(feature = "wifi-crypto")]
pub use self::{
    wifi_crypto::ft::*, wifi_crypto::handshake4::*, wifi_crypto::kdf::*,
    wifi_crypto::ocv::*, wifi_crypto::owe::*, wifi_crypto::sae::*,
    wifi_wire::*,
};

#[cfg(all(feature = "fuzzing", feature = "wifi-crypto"))]
#[doc(hidden)]
pub mod fuzzing {
    //! Parser entry points used only by the out-of-tree fuzz targets.

    pub fn commit_elements(data: &[u8]) {
        crate::wifi_crypto::sae::fuzzing::commit_elements(data);
    }
}
