// SPDX-License-Identifier: Apache-2.0

//! WiFi access point library.
//!
//! `shuli-ap` implements the userspace AP MLME, EAPOL authenticator and
//! security responders on top of nl80211. `shuli-apd` is the daemon and
//! `shuli-apctl` the control client.

mod acl;
mod ap;
mod config;
mod control;
mod eapol;
mod error;
mod ies;
mod io;
mod mlme;
mod nl;
mod phy;
mod pmksa;
mod sa_query;
mod wpa;

pub use self::{
    ap::{ApDaemon, run_daemon},
    config::{
        ApBssConfig, ApChannelWidth, ApCipher, ApConfig, ApEapMethod,
        ApEapServerConfig, ApFtConfig, ApIgnoreBroadcastSsid, ApMacAddrAcl,
        ApPmf, ApR0khEntry, ApR1khEntry, ApRadioBand, ApRadioConfig, ApSaePwe,
        ApSecurityConfig, ApSecurityMode,
    },
    control::{ApControlClient, ApControlRequest, ApControlResponse},
    error::{ApError, ApErrorKind},
};

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    //! Parser entry points used only by the out-of-tree fuzz targets.

    pub fn eapol(data: &[u8]) {
        let _ = crate::eapol::parse_pdu(data);
        let _ = crate::eapol::parse_eap(data);
    }

    pub fn key_frame(data: &[u8]) {
        if let Some(frame) = crate::wpa::parse_key_frame(data) {
            let _ = crate::wpa::is_msg2(&frame);
            let _ = crate::wpa::is_msg4(&frame);
            let _ = crate::wpa::is_group_msg2(&frame);
        }
    }

    pub fn mlme(data: &[u8]) {
        let _ = crate::mlme::AuthRequest::parse(data);
        let _ = crate::mlme::AssocRequest::parse(data, false);
        let _ = crate::mlme::AssocRequest::parse(data, true);
    }
}
