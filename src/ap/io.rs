// SPDX-License-Identifier: Apache-2.0

//! Narrow external-I/O boundary for AP BSS lifecycle operations.

use shuli_core::WifiError;
use wl_nl80211::{Nl80211Attr, Nl80211Handle, Nl80211StopAp};

use crate::{config::SecurityConfig, nl, wpa::GroupKeys};

/// External operations used by the AP state machines. Keeping these
/// behind a trait lets lifecycle tests script failures without nl80211.
pub(crate) trait ApIo {
    async fn start_ap(
        &mut self,
        if_index: u32,
        attributes: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError>;

    async fn stop_ap(&mut self, if_index: u32) -> Result<(), WifiError>;

    async fn set_mac_acl(
        &mut self,
        if_index: u32,
        policy: u32,
        macs: &[[u8; 6]],
    ) -> Result<(), WifiError>;

    /// Install the initial BSS group keys. This is a no-op for lifecycle
    /// mocks; the nl80211 backend installs GTK/IGTK/BIGTK before beaconing
    /// so beacon protection starts with the first beacon.
    async fn configure_group_keys(
        &mut self,
        _if_index: u32,
        _security: &SecurityConfig,
        _group: &GroupKeys,
    ) -> Result<(), WifiError> {
        Ok(())
    }
}

/// Production [`ApIo`] backed by an nl80211 handle.
pub(crate) struct NetlinkApIo<'a> {
    pub(crate) handle: &'a mut Nl80211Handle,
}

impl ApIo for NetlinkApIo<'_> {
    async fn start_ap(
        &mut self,
        _if_index: u32,
        attributes: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        nl::drain(self.handle.start_ap(attributes).execute().await).await
    }

    async fn stop_ap(&mut self, if_index: u32) -> Result<(), WifiError> {
        let attributes = Nl80211StopAp::new(if_index).build();
        nl::drain(self.handle.stop_ap(attributes).execute().await).await
    }

    async fn set_mac_acl(
        &mut self,
        if_index: u32,
        policy: u32,
        macs: &[[u8; 6]],
    ) -> Result<(), WifiError> {
        nl::set_mac_acl(self.handle, if_index, policy, macs).await
    }

    async fn configure_group_keys(
        &mut self,
        if_index: u32,
        security: &SecurityConfig,
        group: &GroupKeys,
    ) -> Result<(), WifiError> {
        nl::install_gtk(
            self.handle,
            if_index,
            &group.gtk,
            group.gtk_index,
            crate::ies::cipher_suite(security.group_cipher),
        )
        .await?;
        if security.pmf != crate::config::Pmf::Disabled
            || matches!(
                security.mode,
                crate::config::SecurityMode::Sae
                    | crate::config::SecurityMode::Owe
                    | crate::config::SecurityMode::Wpa3Eap
                    | crate::config::SecurityMode::FtSae
            )
        {
            let cipher = crate::ies::cipher_suite(security.group_mgmt_cipher);
            nl::install_igtk(
                self.handle,
                if_index,
                &group.igtk,
                group.igtk_index,
                cipher,
            )
            .await?;
            if security.beacon_prot {
                nl::install_bigtk(
                    self.handle,
                    if_index,
                    &group.bigtk,
                    group.bigtk_index,
                    cipher,
                )
                .await?;
            }
        }
        Ok(())
    }
}

// coverage: integration-only
