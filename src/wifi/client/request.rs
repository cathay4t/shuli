// SPDX-License-Identifier: Apache-2.0

//! Pure builders for the nl80211 commands issued by the client state
//! machine.
//!
//! Keeping these plans free of [`WifiIface`](super::WifiIface) state
//! makes the exact wire attributes testable without a netlink socket.
//! The async methods only execute the plan through the real connection.

use shuli_core::{
    ft_psk_ie_cipher, ft_sae_ext_key_ie_cipher, ft_sae_ie_cipher,
    owe_ie_cipher, sae_ext_key_ie_with_pmkid_cipher, sae_ie_with_pmkid_cipher,
    wpa2_ent_ie_cipher, wpa2_ent_sha256_ie_cipher,
    wpa2_psk_ie_with_pmkid_cipher, wpa2_psk_sha256_ie_with_pmkid_cipher,
};
use wl_nl80211::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Pmkid, Nl80211Associate,
    Nl80211Attr, Nl80211AuthType, Nl80211Authenticate, Nl80211Connect,
    Nl80211Pmksa, Nl80211Ssid, Nl80211UseMfp, Nl80211WpaVersions,
};

use super::{ControlPortMode, MlmeMode};
use crate::{
    ETH_ALEN, WifiError, WifiErrorKind, WifiSecurityType,
    nl80211::extract_rsn_from_ies,
};

/// How a configured security mode enters the connection state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConnectionEntry {
    /// FullMAC `NL80211_CMD_CONNECT`; firmware performs authentication and
    /// association.
    FullMacConnect,
    /// SoftMAC open-system `NL80211_CMD_AUTHENTICATE`; association follows
    /// from the AUTHENTICATE result.
    OpenSystemAuthenticate,
    /// SoftMAC userspace SAE exchange.
    SaeAuthenticate,
}

/// Why `security` cannot be joined on a FullMAC wiphy.
pub(crate) fn fullmac_security_rejection(
    security: WifiSecurityType,
) -> Option<&'static str> {
    match security {
        WifiSecurityType::Sae
        | WifiSecurityType::SaeExtKey
        | WifiSecurityType::FtSae
        | WifiSecurityType::FtSaeExtKey => Some(
            "WPA3-SAE requires a SoftMAC driver (NL80211_CMD_AUTHENTICATE)",
        ),
        WifiSecurityType::FtPsk => {
            Some("802.11r FT-PSK requires a SoftMAC driver")
        }
        WifiSecurityType::Owe => {
            Some("OWE is not supported on FullMAC drivers yet")
        }
        WifiSecurityType::Unsupported => Some("unsupported security mode"),
        WifiSecurityType::Open
        | WifiSecurityType::Wpa2Psk
        | WifiSecurityType::Wpa2PskSha256
        | WifiSecurityType::Wpa2Ent
        | WifiSecurityType::Wpa2EntSha256 => None,
    }
}

/// Pick the pre-association path for one connection attempt.
pub(crate) fn connection_entry(
    security: WifiSecurityType,
    mlme: MlmeMode,
    pmksa_in_use: bool,
) -> Result<ConnectionEntry, &'static str> {
    if security == WifiSecurityType::Unsupported {
        return Err("unsupported security mode");
    }
    if mlme == MlmeMode::FullMac {
        return match fullmac_security_rejection(security) {
            Some(reason) => Err(reason),
            None => Ok(ConnectionEntry::FullMacConnect),
        };
    }
    if pmksa_in_use
        || !matches!(
            security,
            WifiSecurityType::Sae
                | WifiSecurityType::SaeExtKey
                | WifiSecurityType::FtSae
                | WifiSecurityType::FtSaeExtKey
        )
    {
        Ok(ConnectionEntry::OpenSystemAuthenticate)
    } else {
        Ok(ConnectionEntry::SaeAuthenticate)
    }
}

/// The RSNE sent in an association request and in 4-way Message 2.
pub(crate) fn rsne_for_security(
    security: WifiSecurityType,
    group_mgmt_cipher: Ieee80211CipherSuite,
    pmkid: Option<[u8; 16]>,
) -> Vec<u8> {
    match security {
        WifiSecurityType::Sae => {
            sae_ie_with_pmkid_cipher(pmkid, group_mgmt_cipher)
        }
        WifiSecurityType::SaeExtKey => {
            sae_ext_key_ie_with_pmkid_cipher(pmkid, group_mgmt_cipher)
        }
        WifiSecurityType::FtSae => ft_sae_ie_cipher(pmkid, group_mgmt_cipher),
        WifiSecurityType::FtSaeExtKey => {
            ft_sae_ext_key_ie_cipher(pmkid, group_mgmt_cipher)
        }
        WifiSecurityType::Wpa2Psk => {
            wpa2_psk_ie_with_pmkid_cipher(pmkid, group_mgmt_cipher)
        }
        WifiSecurityType::Wpa2PskSha256 => {
            wpa2_psk_sha256_ie_with_pmkid_cipher(pmkid, group_mgmt_cipher)
        }
        WifiSecurityType::Wpa2Ent => wpa2_ent_ie_cipher(group_mgmt_cipher),
        WifiSecurityType::Wpa2EntSha256 => {
            wpa2_ent_sha256_ie_cipher(group_mgmt_cipher)
        }
        WifiSecurityType::FtPsk => ft_psk_ie_cipher(pmkid, group_mgmt_cipher),
        WifiSecurityType::Owe => owe_ie_cipher(group_mgmt_cipher),
        WifiSecurityType::Open | WifiSecurityType::Unsupported => Vec::new(),
    }
}

fn connect_akm(security: WifiSecurityType) -> Ieee80211AkmSuite {
    match security {
        WifiSecurityType::Wpa2Psk => Ieee80211AkmSuite::Psk,
        WifiSecurityType::Wpa2PskSha256 => Ieee80211AkmSuite::PskSha256,
        WifiSecurityType::Wpa2Ent => Ieee80211AkmSuite::Ieee8021x,
        WifiSecurityType::Wpa2EntSha256 => Ieee80211AkmSuite::Ieee8021xSha256,
        _ => unreachable!("validated by fullmac_security_rejection"),
    }
}

fn connect_mfp(
    security: WifiSecurityType,
    ap_mfp_capable: bool,
) -> Option<Nl80211UseMfp> {
    match security {
        WifiSecurityType::Wpa2EntSha256 => Some(Nl80211UseMfp::Required),
        WifiSecurityType::Wpa2Ent
        | WifiSecurityType::Wpa2Psk
        | WifiSecurityType::Wpa2PskSha256 => {
            ap_mfp_capable.then_some(Nl80211UseMfp::Required)
        }
        _ => None,
    }
}

/// Attributes and derived state for one `NL80211_CMD_CONNECT`.
#[derive(Debug)]
pub(crate) struct ConnectRequestPlan {
    pub(crate) attrs: Vec<Nl80211Attr>,
    /// RSNE to echo in the 4-way Message 2 before the kernel reports a
    /// driver-rewritten `NL80211_ATTR_REQ_IE`.
    pub(crate) assoc_wpa_ie: Vec<u8>,
    /// Whether userspace EAPOL transport must be ready before the request.
    pub(crate) needs_control_port: bool,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn connect_request_plan(
    if_index: u32,
    ssid: &str,
    bssid: [u8; ETH_ALEN],
    freq_mhz: u32,
    security: WifiSecurityType,
    group_mgmt_cipher: Ieee80211CipherSuite,
    pmkid: Option<[u8; 16]>,
    ap_mfp_capable: bool,
    control_port: ControlPortMode,
) -> Result<ConnectRequestPlan, WifiError> {
    if let Some(reason) = fullmac_security_rejection(security) {
        return Err(WifiError::new(
            WifiErrorKind::NoSupport,
            reason.to_string(),
        )
        .with_ssid(ssid.to_string()));
    }

    let ie = if security == WifiSecurityType::Open {
        Vec::new()
    } else {
        rsne_for_security(security, group_mgmt_cipher, pmkid)
    };
    let assoc_wpa_ie = extract_rsn_from_ies(&ie).unwrap_or_default();
    let ssid = Nl80211Ssid::new(ssid)?;
    let mut builder = Nl80211Connect::new(if_index)
        .ssid(ssid)
        .mac(bssid)
        .frequency(freq_mhz)
        .auth_type(Nl80211AuthType::OpenSystem)
        .privacy(security != WifiSecurityType::Open)
        .socket_owner(true);

    if security != WifiSecurityType::Open {
        builder = builder
            .wpa_versions(Nl80211WpaVersions::Wpa2)
            .ciphers_pairwise(vec![Ieee80211CipherSuite::Ccmp128])
            .cipher_group(Ieee80211CipherSuite::Ccmp128)
            .akm_suites(vec![connect_akm(security)])
            .ie(ie)
            // Keep the data port closed until the userspace 4-way
            // handshake authorizes the station.
            .control_port(true);
        if let Some(mfp) = connect_mfp(security, ap_mfp_capable) {
            builder = builder.use_mfp(mfp);
        }
        if control_port == ControlPortMode::Nl80211 {
            builder = builder.control_port_over_nl80211(true);
        }
    }

    Ok(ConnectRequestPlan {
        attrs: builder.build(),
        assoc_wpa_ie,
        needs_control_port: security != WifiSecurityType::Open,
    })
}

/// Attributes and derived state for one `NL80211_CMD_ASSOCIATE`.
#[derive(Debug)]
pub(crate) struct AssociateRequestPlan {
    pub(crate) attrs: Vec<Nl80211Attr>,
    pub(crate) assoc_wpa_ie: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn associate_request_plan(
    if_index: u32,
    ssid: &str,
    bssid: [u8; ETH_ALEN],
    freq_mhz: u32,
    security: WifiSecurityType,
    ie: Vec<u8>,
    mfp: Option<Nl80211UseMfp>,
    control_port: ControlPortMode,
) -> Result<AssociateRequestPlan, WifiError> {
    let assoc_wpa_ie = if security == WifiSecurityType::Owe {
        extract_rsn_from_ies(&ie).unwrap_or_default()
    } else if security.is_ft() {
        // FT Message 2 is built from the FT key hierarchy.
        Vec::new()
    } else {
        ie.clone()
    };
    let ssid = Nl80211Ssid::new(ssid)?;
    let mut builder = Nl80211Associate::new(if_index)
        .ssid(ssid)
        .mac(bssid)
        .frequency(freq_mhz);
    if !ie.is_empty() {
        builder = builder.ie(ie);
    }
    if let Some(mfp) = mfp {
        builder = builder.use_mfp(mfp);
    }
    builder = builder.socket_owner(true);
    if security != WifiSecurityType::Open
        && control_port == ControlPortMode::Nl80211
    {
        builder = builder.control_port_over_nl80211(true);
    }
    Ok(AssociateRequestPlan {
        attrs: builder.build(),
        assoc_wpa_ie,
    })
}

/// Attributes for an open-system `NL80211_CMD_AUTHENTICATE`.
pub(crate) fn open_system_auth_attrs(
    if_index: u32,
    ssid: &str,
    bssid: [u8; ETH_ALEN],
    freq_mhz: u32,
) -> Result<Vec<Nl80211Attr>, WifiError> {
    Ok(Nl80211Authenticate::new(if_index)
        .ssid(Nl80211Ssid::new(ssid)?)
        .mac(bssid)
        .frequency(freq_mhz)
        .auth_type(Nl80211AuthType::OpenSystem)
        .build())
}

/// Attributes for a SAE commit or confirm `NL80211_CMD_AUTHENTICATE`.
pub(crate) fn sae_auth_attrs(
    if_index: u32,
    ssid: &str,
    bssid: [u8; ETH_ALEN],
    freq_mhz: u32,
    auth_data: Vec<u8>,
) -> Result<Vec<Nl80211Attr>, WifiError> {
    Ok(Nl80211Authenticate::new(if_index)
        .ssid(Nl80211Ssid::new(ssid)?)
        .mac(bssid)
        .frequency(freq_mhz)
        .auth_type(Nl80211AuthType::Sae)
        .auth_data(auth_data)
        .build())
}

/// Attributes for offloading one PMKSA to the driver/firmware cache.
pub(crate) fn pmksa_set_attrs(
    if_index: u32,
    bssid: [u8; ETH_ALEN],
    pmkid: [u8; 16],
    pmk: [u8; 32],
    lifetime_secs: u32,
    reauth_percent: u8,
) -> Vec<Nl80211Attr> {
    Nl80211Pmksa::new(if_index)
        .pmkid(Ieee80211Pmkid(pmkid))
        .mac(bssid)
        .pmk(pmk.to_vec())
        .pmk_lifetime(lifetime_secs)
        .pmk_reauth_threshold(reauth_percent)
        .build()
}

#[cfg(test)]
#[path = "../unit_tests/client_requests.rs"]
mod unit_tests;
