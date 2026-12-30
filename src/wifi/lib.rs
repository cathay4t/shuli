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
mod error;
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
pub(crate) const ETH_ALEN: usize = 6;
pub use wl_nl80211::Ieee80211CipherSuite;

pub(crate) use self::{client::WifiIface, nl80211::ShuliNl80211Connection};
pub use self::{
    client::{
        WifiClient, WifiEventLag, WifiInterface, WifiInterfaceId,
        WifiInterfaceState, WifiLinkInfo, WifiLinkStatus, WifiScanOperation,
        WifiStationBssParameters, WifiSubscription, WifiSubscriptionEvent,
    },
    config::{
        DEFAULT_ROAM_THRESHOLD_DBM, DEFAULT_SWITCH_SSID_LOWER_THAN_DBM,
        WifiConfig, WifiKnownBss, WifiNetworkConfig, WifiNetworkConfigHints,
        WifiSaePwe,
    },
    error::{WifiError, WifiErrorKind},
    scan::{WifiBssInfo, WifiScanResult, WifiSecurityType},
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
