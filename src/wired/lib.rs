// SPDX-License-Identifier: Apache-2.0

//! Wired authentication: 802.1X/EAP and MACsec/MKA.

mod client;
mod eap;
mod error;
mod macsec;
mod mka;

#[cfg(all(test, feature = "wired-integration-tests"))]
mod integration_tests;

pub use shuli_core::EapConfig;

pub use self::{
    client::{WiredAuth, WiredClient, WiredState},
    error::{WiredError, WiredErrorKind},
    mka::{DEFAULT_MACSEC_IFACE, MacsecConfig, MacsecEapConfig},
};

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    //! Parser entry points used only by the out-of-tree fuzz targets.

    pub fn mka_pdu(data: &[u8]) {
        crate::mka::MkaPdu::fuzz_parse_body(data);
    }

    pub fn mka_eapol(data: &[u8]) {
        let _ = crate::mka::MkaPdu::parse(
            data,
            &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x03],
            &[0x02, 0, 0, 0, 0, 1],
            &[0x5a; 16],
        );
    }
}
