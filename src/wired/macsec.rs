// SPDX-License-Identifier: Apache-2.0

//! Linux MACsec netdevice setup and SA installation.
//!
//! The data plane is provided by the kernel `macsec` driver: this module
//! creates the MACsec netdev with rtnetlink and manages TX/RX SAs through
//! the `nl-macsec` crate (the `macsec` generic-netlink family).

use std::{ffi::CString, time::Duration};

use futures_util::TryStreamExt;
use nl_macsec::{
    NlMacSecConfig as NlMacsecConfig, NlMacSecErrorKind, NlMacSecHandle,
    NlMacSecRxScConfig, NlMacSecSaConfig, NlMacSecSaInstall, NlMacSecSaKey,
    NlMacSecSaKeyId,
};
use rtnetlink::{
    LinkMacSec, LinkMessageBuilder, LinkUnspec,
    packet_route::link::{
        InfoData, InfoKind, InfoMacsec, LinkAttribute, LinkInfo, LinkMessage,
        MacsecCipherId, MacsecValidate,
    },
};

use crate::{WiredError, WiredErrorKind, mka::KeyId};

fn macsec_err(msg: impl Into<String>) -> WiredError {
    WiredError::new(WiredErrorKind::Io, msg)
}

fn key_id(ki: &KeyId) -> NlMacSecSaKeyId {
    let mut bytes = [0u8; NlMacSecSaKeyId::LEN];
    bytes[..ki.mi.len()].copy_from_slice(&ki.mi);
    bytes[ki.mi.len()..].copy_from_slice(&ki.kn.to_be_bytes());
    NlMacSecSaKeyId::new(bytes)
}

fn sci_be(sci: &[u8; 8]) -> u64 {
    u64::from_be_bytes(*sci)
}

fn validate_macsec_link(
    name: &str,
    attributes: &[LinkAttribute],
    base_index: u32,
    sci: [u8; 8],
    replay_window: u32,
    encrypt: bool,
) -> Result<(), String> {
    let mut mismatches = Vec::new();
    match attributes.iter().find_map(|attribute| match attribute {
        LinkAttribute::Link(index) => Some(*index),
        _ => None,
    }) {
        Some(index) if index == base_index => {}
        Some(index) => mismatches
            .push(format!("base interface is {index}, expected {base_index}")),
        None => mismatches.push("base interface is missing".to_string()),
    }

    let macsec_attributes = attributes.iter().find_map(|attribute| {
        let LinkAttribute::LinkInfo(infos) = attribute else {
            return None;
        };
        infos.iter().find_map(|info| match info {
            LinkInfo::Data(InfoData::Macsec(attributes)) => {
                Some(attributes.as_slice())
            }
            _ => None,
        })
    });
    let Some(macsec_attributes) = macsec_attributes else {
        return Err(format!(
            "existing device {name} is not a MACsec link ({}); {}",
            attributes.len(),
            mismatches.join("; ")
        ));
    };

    let get = |predicate: fn(&InfoMacsec) -> bool| {
        macsec_attributes
            .iter()
            .find(|attribute| predicate(attribute))
    };
    let expected_sci = sci_be(&sci);
    match get(|attribute| matches!(attribute, InfoMacsec::Sci(_))) {
        Some(InfoMacsec::Sci(value)) if u64::from(*value) == expected_sci => {}
        Some(InfoMacsec::Sci(value)) => mismatches.push(format!(
            "SCI is {:#018x}, expected {expected_sci:#018x}",
            u64::from(*value)
        )),
        _ => mismatches.push("SCI is missing".to_string()),
    }
    match get(|attribute| matches!(attribute, InfoMacsec::Encrypt(_))) {
        Some(InfoMacsec::Encrypt(value)) if *value == encrypt => {}
        Some(InfoMacsec::Encrypt(value)) => {
            mismatches.push(format!("encrypt is {value}, expected {encrypt}"))
        }
        _ => mismatches.push("encrypt setting is missing".to_string()),
    }
    let replay_expected = replay_window > 0;
    match get(|attribute| matches!(attribute, InfoMacsec::ReplayProtect(_))) {
        Some(InfoMacsec::ReplayProtect(value)) if *value == replay_expected => {
        }
        Some(InfoMacsec::ReplayProtect(value)) => mismatches.push(format!(
            "replay protection is {value}, expected {replay_expected}"
        )),
        _ => mismatches.push("replay protection is missing".to_string()),
    }
    if replay_expected {
        match get(|attribute| matches!(attribute, InfoMacsec::Window(_))) {
            Some(InfoMacsec::Window(value)) if *value == replay_window => {}
            Some(InfoMacsec::Window(value)) => mismatches.push(format!(
                "replay window is {value}, expected {replay_window}"
            )),
            _ => mismatches.push("replay window is missing".to_string()),
        }
    }
    const DEFAULT_GCM_AES_128: u64 = 0x0080_0200_0100_0001;
    let gcm_aes_128 = u64::from(MacsecCipherId::GcmAes128);
    match get(|attribute| matches!(attribute, InfoMacsec::CipherSuite(_))) {
        Some(InfoMacsec::CipherSuite(value))
            if u64::from(*value) == DEFAULT_GCM_AES_128
                || u64::from(*value) == gcm_aes_128 => {}
        Some(InfoMacsec::CipherSuite(value)) => mismatches
            .push(format!("cipher suite is {value:?}, expected GCM-AES-128")),
        _ => mismatches.push("cipher suite is missing".to_string()),
    }
    match get(|attribute| matches!(attribute, InfoMacsec::IcvLen(_))) {
        Some(InfoMacsec::IcvLen(16)) => {}
        Some(InfoMacsec::IcvLen(value)) => {
            mismatches.push(format!("ICV length is {value}, expected 16"))
        }
        _ => mismatches.push("ICV length is missing".to_string()),
    }
    match get(|attribute| matches!(attribute, InfoMacsec::Protect(_))) {
        Some(InfoMacsec::Protect(true)) => {}
        _ => mismatches.push("frame protection is not enabled".to_string()),
    }
    match get(|attribute| matches!(attribute, InfoMacsec::IncSci(_))) {
        Some(InfoMacsec::IncSci(true)) => {}
        _ => mismatches.push("SCI inclusion is not enabled".to_string()),
    }
    match get(|attribute| matches!(attribute, InfoMacsec::Es(_))) {
        Some(InfoMacsec::Es(false)) => {}
        _ => mismatches.push("end-station mode is not disabled".to_string()),
    }
    match get(|attribute| matches!(attribute, InfoMacsec::Scb(_))) {
        Some(InfoMacsec::Scb(false)) => {}
        _ => {
            mismatches.push("single-copy broadcast is not disabled".to_string())
        }
    }
    match get(|attribute| matches!(attribute, InfoMacsec::Validation(_))) {
        Some(InfoMacsec::Validation(MacsecValidate::Strict)) => {}
        Some(InfoMacsec::Validation(value)) => mismatches
            .push(format!("validation mode is {value:?}, expected strict")),
        _ => mismatches.push("validation mode is missing".to_string()),
    }

    if mismatches.is_empty() {
        Ok(())
    } else {
        Err(mismatches.join("; "))
    }
}
async fn link_by_name(
    handle: &rtnetlink::Handle,
    name: &str,
) -> Result<Option<LinkMessage>, WiredError> {
    let mut links = handle.link().dump().match_name(name.to_string()).execute();
    links
        .try_next()
        .await
        .map_err(|e| macsec_err(format!("read link {name}: {e}")))
}
/// A kernel MACsec interface with a handle for SA management.
pub(crate) struct MacsecDevice {
    name: String,
    if_index: u32,
    rtnl: rtnetlink::Handle,
    macsec: NlMacSecHandle,
    desired: NlMacsecConfig,
}
impl MacsecDevice {
    /// Create (or reuse) a MACsec netdev on `base_iface` with `sci`.
    pub(crate) async fn create(
        base_iface: &str,
        name: &str,
        sci: [u8; 8],
        replay_window: u32,
        encrypt: bool,
    ) -> Result<Self, WiredError> {
        let base_index = if_nametoindex(base_iface)?;
        let (rtnl, handle, _) = rtnetlink::new_connection()
            .map_err(|e| macsec_err(format!("rtnetlink connection: {e}")))?;
        tokio::spawn(rtnl);

        let mut link = LinkMacSec::new(name, base_index)
            .sci(sci_be(&sci).into())
            .port(1)
            .icv_len(16)
            .cipher_suite(MacsecCipherId::GcmAes128)
            .encrypt(encrypt)
            .protect(true)
            .inc_sci(true)
            .es(false)
            .scb(false)
            .validation(MacsecValidate::Strict)
            .up();
        link = if replay_window > 0 {
            link.replay_protect(true).window(replay_window)
        } else {
            link.replay_protect(false)
        };
        if let Err(e) = handle.link().add(link.build()).execute().await {
            // Reusing an existing macsec netdev (from a previous run) is
            // fine; the SAs are installed below.
            let Some(existing) = link_by_name(&handle, name).await? else {
                return Err(macsec_err(format!(
                    "create macsec dev {name}: {e}"
                )));
            };
            validate_macsec_link(
                name,
                &existing.attributes,
                base_index,
                sci,
                replay_window,
                encrypt,
            )
            .map_err(|mismatch| {
                macsec_err(format!(
                    "existing macsec dev {name} cannot be reused: {mismatch}"
                ))
            })?;
            log::debug!("reusing existing macsec dev {name}: {e}");
        }

        let (genl_conn, macsec_handle, _) = nl_macsec::new_connection()
            .map_err(|e| {
                macsec_err(format!("macsec netlink connection: {e}"))
            })?;
        tokio::spawn(genl_conn);
        let if_index = wait_ifindex(name).await?;

        let mut desired = NlMacsecConfig::new(if_index);
        // Clear stale SAs when reusing a device left by a previous run.
        desired.tx_sa = Some(Vec::new());
        desired.rx_sc = Some(Vec::new());
        let mut dev = Self {
            name: name.to_string(),
            if_index,
            rtnl: handle,
            macsec: macsec_handle,
            desired,
        };
        dev.apply().await?;
        Ok(dev)
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Remove the RX secure channel of a peer that left the CA.
    pub(crate) async fn remove_rx_sc(
        &mut self,
        peer_sci: &[u8; 8],
    ) -> Result<(), WiredError> {
        let sci = sci_be(peer_sci);
        if let Some(rx_scs) = self.desired.rx_sc.as_mut() {
            rx_scs.retain(|sc| sc.sci != sci);
        }
        self.apply().await
    }

    /// Remove one transmit SA after it has been retired.
    pub(crate) async fn remove_tx_sa(
        &mut self,
        an: u8,
    ) -> Result<(), WiredError> {
        let Some(tx_sas) = self.desired.tx_sa.as_mut() else {
            return Ok(());
        };
        let before = tx_sas.len();
        tx_sas.retain(|sa| sa.an != an);
        if tx_sas.len() == before {
            return Ok(());
        }
        self.apply().await
    }

    /// Remove one receive SA for `peer_sci` after it has been retired.
    pub(crate) async fn remove_rx_sa(
        &mut self,
        peer_sci: &[u8; 8],
        an: u8,
    ) -> Result<(), WiredError> {
        let sci = sci_be(peer_sci);
        let Some(rx_scs) = self.desired.rx_sc.as_mut() else {
            return Ok(());
        };
        let Some(sc) = rx_scs.iter_mut().find(|sc| sc.sci == sci) else {
            return Ok(());
        };
        let Some(sa_list) = sc.sa_list.as_mut() else {
            return Ok(());
        };
        let before = sa_list.len();
        sa_list.retain(|sa| sa.an != an);
        if sa_list.len() == before {
            return Ok(());
        }
        self.apply().await
    }

    /// Remove every installed TX/RX SA, keeping the netdev.
    pub(crate) async fn clear_sas(&mut self) -> Result<(), WiredError> {
        self.desired.tx_sa = Some(Vec::new());
        self.desired.rx_sc = Some(Vec::new());
        self.apply().await
    }

    /// Remove the MACsec netdev (and thereby all its SAs).
    pub(crate) async fn remove(mut self) -> Result<(), WiredError> {
        let _ = self.clear_sas().await;
        self.rtnl
            .link()
            .del_ifindex(self.if_index)
            .execute()
            .await
            .map_err(|e| {
                macsec_err(format!("delete macsec dev {}: {e}", self.name))
            })
    }

    async fn apply(&mut self) -> Result<(), WiredError> {
        const MAX_ATTEMPTS: usize = 5;
        for attempt in 1..=MAX_ATTEMPTS {
            match self.macsec.apply(self.desired.clone()).execute().await {
                Ok(()) => return Ok(()),
                Err(err)
                    if err.kind() == NlMacSecErrorKind::IncompleteDump
                        && attempt < MAX_ATTEMPTS =>
                {
                    // The kernel uses a global MACsec generation counter,
                    // so activity in any network namespace can invalidate a
                    // dump. Reapplying reconciles from a fresh dump.
                    tokio::time::sleep(Duration::from_millis(
                        10 * attempt as u64,
                    ))
                    .await;
                }
                Err(err) => {
                    return Err(macsec_err(format!("macsec apply: {err}")));
                }
            }
        }
        unreachable!("loop returns on the last attempt")
    }

    /// Select `an` as the transmit encoding SA.
    async fn set_encoding_sa(&mut self, an: u8) -> Result<(), WiredError> {
        let msg = LinkMessageBuilder::<LinkUnspec>::new_with_info_kind(
            InfoKind::Macsec,
        )
        .name(self.name.clone())
        .set_info_data(InfoData::Macsec(vec![InfoMacsec::EncodingSa(an)]))
        .build();
        self.rtnl
            .link()
            .change(msg)
            .execute()
            .await
            .map_err(|e| macsec_err(format!("set MACsec encoding SA: {e}")))
    }

    /// Install the transmit SA and optionally activate it.
    pub(crate) async fn install_tx_sa(
        &mut self,
        an: u8,
        ki: &KeyId,
        sak: &[u8],
        active: bool,
    ) -> Result<(), WiredError> {
        let key_id = key_id(ki);
        let mut replace = false;
        let same_key = {
            let tx_sa = self.desired.tx_sa.get_or_insert_with(Vec::new);
            match tx_sa.iter().position(|sa| sa.an == an) {
                Some(pos) if tx_sa[pos].key_id == Some(key_id) => true,
                Some(pos) => {
                    tx_sa.remove(pos);
                    replace = true;
                    false
                }
                None => false,
            }
        };
        if same_key {
            // Same KI: only the active state can change; never reset
            // the packet number of an existing SA.
            if active {
                let tx_sa = self.desired.tx_sa.get_or_insert_with(Vec::new);
                if let Some(sa) = tx_sa.iter_mut().find(|sa| sa.an == an) {
                    sa.active = Some(true);
                }
            }
            self.apply().await?;
            if active {
                self.set_encoding_sa(an).await?;
            }
            return Ok(());
        }
        if replace {
            // The kernel updates an existing AN in place, so delete the
            // old SA first before installing a new key for this AN.
            self.apply().await?;
        }
        let tx_sa = self.desired.tx_sa.get_or_insert_with(Vec::new);
        let mut sa = NlMacSecSaConfig::new(an);
        sa.active = Some(active);
        sa.key_id = Some(key_id);
        sa.install =
            Some(NlMacSecSaInstall::new(NlMacSecSaKey::new(sak.to_vec())));
        tx_sa.push(sa);
        self.apply().await?;
        if active {
            self.set_encoding_sa(an).await?;
        }
        Ok(())
    }

    /// Activate the transmit SA with association number `an`.
    pub(crate) async fn set_tx_sa_active(
        &mut self,
        an: u8,
    ) -> Result<(), WiredError> {
        if let Some(tx_sa) = self.desired.tx_sa.as_mut()
            && let Some(sa) = tx_sa.iter_mut().find(|sa| sa.an == an)
        {
            sa.active = Some(true);
        }
        self.apply().await?;
        self.set_encoding_sa(an).await
    }

    /// Install a receive SC/SA for `peer_sci`.
    pub(crate) async fn install_rx_sa(
        &mut self,
        peer_sci: &[u8; 8],
        an: u8,
        ki: &KeyId,
        sak: &[u8],
    ) -> Result<(), WiredError> {
        let sci = sci_be(peer_sci);
        let key_id = key_id(ki);
        let index = {
            let rx_scs = self.desired.rx_sc.get_or_insert_with(Vec::new);
            match rx_scs.iter().position(|sc| sc.sci == sci) {
                Some(index) => index,
                None => {
                    rx_scs.push(NlMacSecRxScConfig::new(sci));
                    rx_scs.len() - 1
                }
            }
        };
        let mut replace = false;
        let same_key = {
            let rx_scs = self.desired.rx_sc.get_or_insert_with(Vec::new);
            rx_scs[index].active = Some(true);
            let sa_list = rx_scs[index].sa_list.get_or_insert_with(Vec::new);
            match sa_list.iter().position(|sa| sa.an == an) {
                Some(pos) if sa_list[pos].key_id == Some(key_id) => true,
                Some(pos) => {
                    sa_list.remove(pos);
                    replace = true;
                    false
                }
                None => false,
            }
        };
        if same_key {
            return self.apply().await;
        }
        if replace {
            // The kernel updates an existing AN in place, so delete the
            // old SA first before installing a new key for this AN.
            self.apply().await?;
        }
        let rx_scs = self.desired.rx_sc.get_or_insert_with(Vec::new);
        let sa_list = rx_scs[index].sa_list.get_or_insert_with(Vec::new);
        let mut sa = NlMacSecSaConfig::new(an);
        sa.active = Some(true);
        sa.key_id = Some(key_id);
        sa.install =
            Some(NlMacSecSaInstall::new(NlMacSecSaKey::new(sak.to_vec())));
        sa_list.push(sa);
        self.apply().await?;
        Ok(())
    }
}
fn libc_if_nametoindex(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

fn if_nametoindex(name: &str) -> Result<u32, WiredError> {
    libc_if_nametoindex(name)
        .ok_or_else(|| macsec_err(format!("interface {name} not found")))
}

async fn wait_ifindex(name: &str) -> Result<u32, WiredError> {
    for _ in 0..40 {
        if let Some(index) = libc_if_nametoindex(name) {
            return Ok(index);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Err(macsec_err(format!("macsec device {name} did not appear")))
}

#[cfg(test)]
#[path = "unit_tests/macsec.rs"]
mod unit_tests;
