// SPDX-License-Identifier: Apache-2.0

//! WiFi (WPA) authentication library.
//!
//! WPA2/WPA3-Enterprise authentication is enabled by the default
//! `enterprise` Cargo feature. Disable default features and omit
//! `enterprise` to build without the EAP/EAP-TLS supplicant and its TLS
//! dependency.

#![cfg_attr(
    all(test, not(feature = "hwsim-tests")),
    allow(dead_code, unused_imports)
)]

mod auth;
mod client;
mod config;
mod crypto;
mod nl80211;
mod pmksa;
mod roam;
mod scan;

#[cfg(test)]
mod unit_tests;

#[cfg(all(test, feature = "hwsim-tests"))]
mod integration_tests;

#[cfg(feature = "enterprise")]
pub use shuli_core::EapConfig;
pub use shuli_core::{ErrorKind, WifiError};
#[cfg(feature = "enterprise")]
pub(crate) use shuli_core::{eap, eap_tls};
pub(crate) use wl_nl80211::ETH_ALEN;
pub use wl_nl80211::Ieee80211CipherSuite;

pub(crate) use self::{client::WifiIface, nl80211::ShuliNl80211Connection};
pub use self::{
    client::{
        InterfaceState, LinkInfo, LinkStatus, ScanOperation,
        StationBssParameters, WifiClient, WifiEventLag, WifiInterface,
        WifiInterfaceId, WifiSubscription, WifiSubscriptionEvent,
    },
    config::{
        DEFAULT_ROAM_THRESHOLD_DBM, DEFAULT_SWITCH_SSID_LOWER_THAN_DBM,
        KnownBss, NetworkConfig, NetworkConfigHints, SaePwe, WifiConfig,
    },
    scan::{BssInfo, SecurityType, WifiScanResult},
};

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    //! Parser entry points used only by the out-of-tree fuzz targets.

    pub fn ies(data: &[u8]) {
        let _ = crate::nl80211::extract_rsn_from_ies(data);
        let _ = crate::scan::detect_security(data);
    }

    pub fn control_port(data: &[u8]) {
        crate::client::fuzz_parse_control_port(data);
    }
}
