// SPDX-License-Identifier: Apache-2.0

//! `NL80211_CMD_CONNECT` path for FullMAC drivers.
//!
//! The driver/firmware performs authentication and association; shuli
//! supplies the full RSN parameters and then runs the 4-way handshake in
//! userspace over the interface's control port.

use super::{MlmeMode, WifiIface, request::connect_request_plan};
use crate::{ErrorKind, WifiError};

impl WifiIface {
    /// Send `NL80211_CMD_CONNECT` for the selected BSS.
    pub(crate) async fn send_out_connect_request(
        &mut self,
    ) -> Result<(), WifiError> {
        if self.caps.mlme != MlmeMode::FullMac {
            return Err(WifiError::new(
                ErrorKind::Config,
                "send_out_connect_request called in SoftMAC mode",
            ));
        }

        let security = self.link.bss_info.security;
        let pmkid = self.link.pmksa_in_use.as_ref().map(|entry| entry.pmkid);
        let plan = connect_request_plan(
            self.core.nl.if_index,
            &self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.freq_mhz,
            security,
            self.link.bss_info.group_mgmt_cipher,
            pmkid,
            self.link.bss_info.ap_mfp_capable(),
            self.caps.control_port,
        )?;
        self.link.assoc_wpa_ie = plan.assoc_wpa_ie;

        // The raw PAE socket must be listening before the firmware can
        // deliver the first EAPOL/4-way frame.
        if plan.needs_control_port {
            self.ensure_control_port()?;
        }

        log::info!(
            "CONNECT: ssid={}, bssid={:02x?}, freq={} MHz, security={:?}",
            self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.freq_mhz,
            security
        );
        self.core.nl.connect(plan.attrs).await
    }
}

// coverage: integration-only
