// SPDX-License-Identifier: Apache-2.0

//! AP daemon runtime: BSS lifecycle, userspace MLME and the control socket.

use std::{
    collections::{HashMap, HashSet},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use futures_util::{StreamExt, TryStreamExt};
use genetlink::RawGenlMessage;
use netlink_packet_core::{
    Emitable, NetlinkMessage, NetlinkPayload, Parseable,
};
use shuli_core::{
    ELEMENT_ID_FTIE, ELEMENT_ID_MDIE, ELEMENT_ID_RSN, ELEMENT_ID_RSN_EXT,
    EapMd5ServerConfig, EapMschapv2ServerConfig, EapPacket, EapServer,
    EapServerAction, EapServerMethod, EapTlsServerConfig, EapolEapFrame,
    WifiMicAlg, WifiOweAuth, WifiPmkR0, WifiPmkR1, WifiSaeAuth, aes_key_wrap,
    derive_pmk_r0, derive_pmk_r1, find_ie, find_ie_pos, find_owe_dh_element,
    ft_mic, ie_at, mdie as build_mdie, oci_bytes, parse_eap_credentials,
    parse_eap_users, parse_ftie, rsne_first_pmkid, sae_group_lengths,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    signal::unix::{Signal, SignalKind},
    sync::{mpsc, oneshot},
};
use wl_nl80211::{
    Ieee80211AkmSuite, Ieee80211CipherSuite, Nl80211Attr, Nl80211AuthType,
    Nl80211ChannelWidth, Nl80211Command, Nl80211Event, Nl80211EventKind,
    Nl80211Handle, Nl80211HiddenSsid, Nl80211HtWiphyChannelType,
    Nl80211Message, Nl80211MulticastGroup, Nl80211RadarEvent, Nl80211Ssid,
    Nl80211StaInfo, Nl80211StartAp, Nl80211WpaVersions,
};

use crate::{
    ApError, ApErrorKind, acl,
    config::{
        ApBssConfig, ApConfig, ApEapMethod, ApIgnoreBroadcastSsid, ApPmf,
        ApRadioConfig, ApSecurityConfig, ApSecurityMode,
    },
    control::{ApControlRequest, ApControlResponse, format_mac},
    eapol::{EapolFrame, EapolPacketType, RawEapol},
    ies,
    io::{ApIo, NetlinkApIo},
    mlme, nl,
    phy::{self, PhyIes},
    pmksa,
    sa_query::{SaQueryDue, SaQueryTracker},
    wpa,
};

const AID_MAX: u16 = 2007;
const MAX_CONTROL_LINE: usize = 4096;

const FRAME_TYPE_MGMT: u16 = 0x0000;
const STYPE_ASSOC_REQ: u16 = 0x0000;
const STYPE_ASSOC_RESP: u16 = 0x0010;
const STYPE_REASSOC_REQ: u16 = 0x0020;
const STYPE_REASSOC_RESP: u16 = 0x0030;
const STYPE_PROBE_REQ: u16 = 0x0040;
const STYPE_PROBE_RESP: u16 = 0x0050;
const STYPE_DISASSOC: u16 = 0x00a0;
const STYPE_AUTH: u16 = 0x00b0;
const STYPE_DEAUTH: u16 = 0x00c0;
const STYPE_ACTION: u16 = 0x00d0;

const WLAN_AUTH_OPEN: u16 = 0;
const WLAN_AUTH_FT: u16 = 2;
const WLAN_AUTH_SAE: u16 = 3;
const WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA: u16 = 17;
const WLAN_STATUS_ASSOC_DENIED_LISTEN_INT_TOO_LARGE: u16 = 51;
const WLAN_STATUS_ASSOC_DENIED_NO_HT: u16 = 27;
const WLAN_STATUS_ASSOC_DENIED_NO_VHT: u16 = 104;
const WLAN_STATUS_ASSOC_DENIED_NO_HE: u16 = 124;
const WLAN_STATUS_ASSOC_DENIED_NO_EHT: u16 = 135;
const WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION: u16 = 31;

/// Runtime EAP authenticator selected by the BSS configuration.
enum BssEapConfig {
    Tls(EapTlsServerConfig),
    Mschapv2(EapMschapv2ServerConfig),
    Md5(EapMd5ServerConfig),
}

impl BssEapConfig {
    fn new_method(&self) -> Result<Box<dyn EapServerMethod>, ApError> {
        match self {
            Self::Tls(config) => Ok(Box::new(config.new_method()?)),
            Self::Mschapv2(config) => Ok(Box::new(config.new_method())),
            Self::Md5(config) => Ok(Box::new(config.new_method())),
        }
    }

    fn identities(&self) -> Option<Vec<String>> {
        match self {
            Self::Tls(config) => config.users(),
            Self::Mschapv2(config) => Some(config.identities()),
            Self::Md5(config) => Some(config.identities()),
        }
    }
}

struct RadioRuntime {
    wiphy: u32,
    iface: String,
    channel: u32,
    freq: u32,
    beacon_interval: u16,
    rates: Vec<u8>,
    basic_rates: Vec<u8>,
    ap_uapsd_supported: bool,
    inactivity_timer_supported: bool,
    legacy_band: ies::LegacyBand,
    country_ie: Option<Vec<u8>>,
    phy_ies: PhyIes,
    require_ht: bool,
    require_vht: bool,
    require_he: bool,
    require_eht: bool,
    radar: bool,
    dfs_cac_time_ms: u32,
}

struct Station {
    aid: u16,
    wpa: Option<wpa::StaHandshake>,
    auth: Option<wpa::PskAuth>,
    eap: Option<EapServer>,
    ptk: Option<Vec<u8>>,
    eapol_replay: u64,
    ptk_rekey: Option<PtkRekeyPending>,
    group_rekey: Option<GroupRekeyPending>,
    /// Last association request and response frame. A link-layer retransmit of
    /// the same request must not replace an in-progress EAP/4-way handshake.
    last_assoc_request: Vec<u8>,
    last_assoc_response: Vec<u8>,
    /// PMF/OCV capabilities negotiated by the station's association RSNE.
    peer_mfp: bool,
    peer_ocv: bool,
}

struct PtkRekeyPending {
    deadline: tokio::time::Instant,
    attempts: u8,
    awaiting_msg4: bool,
}

struct GroupRekeyPending {
    replay: u64,
    message: Vec<u8>,
    deadline: tokio::time::Instant,
    attempts: u8,
}

fn station_blocks_group_rekey(station: &Station) -> bool {
    let initial_4way_pending = station.auth.is_some()
        && station
            .wpa
            .as_ref()
            .is_some_and(|handshake| !handshake.keys_installed);
    initial_4way_pending
        || station.ptk_rekey.is_some()
        || station.group_rekey.is_some()
}

struct FtSession {
    pmk_r1: WifiPmkR1,
    anonce: [u8; 32],
    snonce: [u8; 32],
    r0kh_id: Vec<u8>,
    mdid: [u8; 2],
}

/// Cached PMK-R0 of an FT station. It is bound to the SSID, mobility
/// domain and R0KH-ID its derivation used; reusing it for another ESS
/// would let a station that knows one network's key roam into another.
struct FtPmkR0 {
    ssid: String,
    mdid: [u8; 2],
    r0kh_id: Vec<u8>,
    pmk: WifiPmkR0,
}

#[derive(Default)]
struct SaeSession {
    challenged: bool,
    token: Vec<u8>,
    auth: Option<WifiSaeAuth>,
    ap_confirm: Vec<u8>,
    pmk: Option<[u8; 32]>,
    pmkid: Option<[u8; 16]>,
    h2e: bool,
    confirmed: bool,
    /// Peer commit last answered, and the exact response sent. SAE
    /// retransmissions repeat the commit; replaying the response keeps the
    /// peer and AP working on the same scalar/element pair.
    peer_commit: Option<Vec<u8>>,
    commit_response: Option<Vec<u8>>,
    commit_status: u16,
}

struct BssRuntime {
    config: ApBssConfig,
    radio: ApRadioConfig,
    wiphy: u32,
    iface: String,
    if_index: u32,
    bssid: [u8; 6],
    freq: u32,
    channel: u32,
    beacon_interval: u16,
    rates: Vec<u8>,
    basic_rates: Vec<u8>,
    inactivity_timer_supported: bool,
    /// Next userspace inactivity check. Only used when the wiphy does not
    /// provide the kernel inactivity timer.
    inactivity_check_at: Option<tokio::time::Instant>,
    legacy_band: ies::LegacyBand,
    country_ie: Option<Vec<u8>>,
    phy_ies: PhyIes,
    require_ht: bool,
    require_vht: bool,
    require_he: bool,
    require_eht: bool,
    radar: bool,
    dfs_cac_time_ms: u32,
    created: bool,
    running: bool,
    next_aid: u16,
    stations: HashMap<[u8; 6], Station>,
    sae_sessions: HashMap<[u8; 6], SaeSession>,
    sa_queries: SaQueryTracker,
    ft_sessions: HashMap<[u8; 6], FtSession>,
    /// GTK/IGTK shared by every station of this BSS.
    group: wpa::GroupKeys,
    group_rekey_at: Option<tokio::time::Instant>,
    group_rekeys: u64,
    ptk_rekeys: u64,
    pmksa_hits: u64,
    okc_hits: u64,
    pmksa_misses: u64,
    acl_rejections: u64,
    max_num_sta_rejections: u64,
    acl: acl::MacAcl,
    psk_auth: Option<wpa::PskAuth>,
    psk_file: Option<wpa::PskFile>,
    eap_config: Option<BssEapConfig>,
    eapol: Option<RawEapol>,
}

fn earliest_deadline(
    current: Option<tokio::time::Instant>,
    candidate: Option<tokio::time::Instant>,
) -> Option<tokio::time::Instant> {
    match (current, candidate) {
        (Some(current), Some(candidate)) => Some(current.min(candidate)),
        (Some(current), None) => Some(current),
        (None, Some(candidate)) => Some(candidate),
        (None, None) => None,
    }
}

impl BssRuntime {
    fn aid(&mut self, sta: [u8; 6]) -> Option<u16> {
        if let Some(station) = self.stations.get(&sta) {
            return Some(station.aid);
        }
        let mut next_aid = self.next_aid;
        let aid = mlme::allocate_aid(&mut next_aid, AID_MAX, |aid| {
            self.stations.values().any(|station| station.aid == aid)
        });
        if aid.is_some() {
            self.next_aid = next_aid;
        }
        aid
    }

    fn target_matches(&self, target: &str) -> bool {
        self.iface == target
            || self.config.ssid == target
            || format_mac(self.bssid) == target.to_ascii_lowercase()
    }

    fn remove_station(&mut self, mac: [u8; 6]) -> bool {
        self.sae_sessions.remove(&mac);
        self.sa_queries.remove(mac);
        let removed = self.stations.remove(&mac).is_some();
        if self.stations.is_empty() {
            self.inactivity_check_at = None;
        }
        removed
    }

    fn schedule_inactivity_check(&mut self) {
        if self.inactivity_timer_supported || self.config.ap_max_inactivity == 0
        {
            self.inactivity_check_at = None;
            return;
        }
        let deadline = tokio::time::Instant::now()
            + std::time::Duration::from_secs(
                self.config.ap_max_inactivity.into(),
            );
        self.inactivity_check_at = Some(
            self.inactivity_check_at
                .map_or(deadline, |current| current.min(deadline)),
        );
    }

    fn next_deadline(&self) -> Option<tokio::time::Instant> {
        if !self.running {
            return None;
        }
        let mut next = None;
        if !self.inactivity_timer_supported
            && self.config.ap_max_inactivity > 0
            && !self.stations.is_empty()
        {
            next = earliest_deadline(next, self.inactivity_check_at);
        }
        if !self.stations.values().any(station_blocks_group_rekey) {
            next = earliest_deadline(next, self.group_rekey_at);
        }
        next = earliest_deadline(next, self.sa_queries.next_deadline());
        for station in self.stations.values() {
            if let Some(pending) = &station.ptk_rekey {
                next = earliest_deadline(next, Some(pending.deadline));
            }
            if let Some(pending) = &station.group_rekey {
                next = earliest_deadline(next, Some(pending.deadline));
            }
        }
        next
    }
}

/// Running AP daemon.
pub struct ApDaemon {
    handle: Nl80211Handle,
    _mgmt_handle: Nl80211Handle,
    event_rx: wl_nl80211::proto::NetlinkUnsolicitedStream<RawGenlMessage>,
    mgmt_rx: wl_nl80211::proto::NetlinkUnsolicitedStream<RawGenlMessage>,
    bss: Vec<BssRuntime>,
    control_rx: mpsc::UnboundedReceiver<ControlCall>,
    eapol_rx: mpsc::UnboundedReceiver<EapolFrame>,
    /// Kept for the lifetime of the daemon so [`Self::eapol_rx`] never
    /// closes. Without a secure BSS no reader task exists, and a closed
    /// receiver would make the `run()` select loop spin on `None`.
    _eapol_tx: mpsc::UnboundedSender<EapolFrame>,
    control_path: PathBuf,
    ft_pmk_r0: HashMap<[u8; 6], FtPmkR0>,
    pmksa: pmksa::PmkCache,
}

type ControlCall = (ApControlRequest, oneshot::Sender<ApControlResponse>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NeighborBand {
    Ghz2,
    Ghz5,
    Ghz6,
}

fn neighbor_band(bss: &BssRuntime) -> NeighborBand {
    if bss.radio.is_6ghz() {
        NeighborBand::Ghz6
    } else if bss.legacy_band.is_24ghz() {
        NeighborBand::Ghz2
    } else {
        NeighborBand::Ghz5
    }
}

fn neighbor_report_element(
    current: &BssRuntime,
    neighbor: &BssRuntime,
) -> Option<Vec<u8>> {
    let channel = u8::try_from(neighbor.channel).ok()?;
    let band = neighbor_band(neighbor);
    let width = neighbor
        .phy_ies
        .channel_width()
        .unwrap_or(Nl80211ChannelWidth::Mhz20);
    let secondary = neighbor.phy_ies.channel_type();
    let operating_class =
        neighbor_operating_class(band, neighbor.channel, width, secondary)?;
    let phy_type = neighbor_phy_type(
        band,
        neighbor.legacy_band.uses_erp(),
        !neighbor.phy_ies.ht_capability.is_empty(),
        !neighbor.phy_ies.vht_capability.is_empty(),
        !neighbor.phy_ies.he_capability.is_empty()
            || !neighbor.phy_ies.he_6ghz_capability.is_empty(),
    );
    let mut element = Vec::with_capacity(18);
    element.extend_from_slice(&neighbor.bssid);
    element.extend_from_slice(
        &neighbor_bssid_info(current, neighbor).to_le_bytes(),
    );
    element.push(operating_class);
    element.push(channel);
    element.push(phy_type);
    if let Some(subelement) = neighbor_wide_bandwidth_subelement(neighbor, band)
    {
        element.extend_from_slice(&subelement);
    }
    let mut out = Vec::with_capacity(element.len() + 2);
    out.push(EID_NEIGHBOR_REPORT);
    out.push(element.len() as u8);
    out.extend_from_slice(&element);
    Some(out)
}

fn neighbor_operating_class(
    band: NeighborBand,
    channel: u32,
    width: Nl80211ChannelWidth,
    secondary: Option<Nl80211HtWiphyChannelType>,
) -> Option<u8> {
    let width = match width {
        Nl80211ChannelWidth::NoHt20 | Nl80211ChannelWidth::Mhz20 => 20,
        Nl80211ChannelWidth::Mhz40 => 40,
        Nl80211ChannelWidth::Mhz80 => 80,
        Nl80211ChannelWidth::Mhz160 => 160,
        Nl80211ChannelWidth::Mhz80Plus80 => {
            return match band {
                NeighborBand::Ghz5 => Some(130),
                NeighborBand::Ghz6 => Some(135),
                NeighborBand::Ghz2 => None,
            };
        }
        _ => return None,
    };
    match (band, width) {
        (NeighborBand::Ghz2, 20) => Some(81),
        (NeighborBand::Ghz2, 40) => match secondary {
            Some(Nl80211HtWiphyChannelType::Ht40Plus) => Some(83),
            Some(Nl80211HtWiphyChannelType::Ht40Minus) => Some(84),
            _ => None,
        },
        (NeighborBand::Ghz5, 20) => match channel {
            36..=48 => Some(115),
            52..=64 => Some(118),
            100..=144 if channel.is_multiple_of(4) => Some(121),
            149..=161 => Some(124),
            165..=177 => Some(125),
            _ => None,
        },
        (NeighborBand::Ghz5, 40) => match channel {
            36 | 44 => Some(116),
            40 | 48 => Some(117),
            52 | 60 => Some(119),
            56 | 64 => Some(120),
            100 | 108 | 116 | 124 | 132 | 140 => Some(122),
            104 | 112 | 120 | 128 | 136 | 144 => Some(123),
            149 | 157 | 165 | 173 => Some(126),
            153 | 161 | 169 | 177 => Some(127),
            _ => None,
        },
        (NeighborBand::Ghz5, 80) => Some(128),
        (NeighborBand::Ghz5, 160) => Some(129),
        (NeighborBand::Ghz6, 20) => match channel {
            2 => Some(136),
            1..=233 if channel % 4 == 1 => Some(131),
            _ => None,
        },
        (NeighborBand::Ghz6, 40) => Some(132),
        (NeighborBand::Ghz6, 80) => Some(133),
        (NeighborBand::Ghz6, 160) => Some(134),
        _ => None,
    }
}

fn neighbor_phy_type(
    band: NeighborBand,
    uses_erp: bool,
    ht: bool,
    vht: bool,
    he: bool,
) -> u8 {
    if he {
        14
    } else if vht {
        9
    } else if ht {
        7
    } else {
        match band {
            NeighborBand::Ghz2 if uses_erp => 6,
            NeighborBand::Ghz2 => 5,
            NeighborBand::Ghz5 => 4,
            NeighborBand::Ghz6 => 14,
        }
    }
}

fn neighbor_bssid_info(current: &BssRuntime, neighbor: &BssRuntime) -> u32 {
    // AP Reachability (bits 0-1): reachable.
    let mut info = 3u32;
    if same_security_provisioning(
        &current.config.security,
        &neighbor.config.security,
    ) {
        info |= 1 << 2; // Security
    }
    if current.wiphy == neighbor.wiphy {
        info |= 1 << 3; // Key Scope: same authenticator
    }
    if neighbor.radio.ieee80211h {
        info |= 1 << 4; // Spectrum Management
    }
    if neighbor.config.wmm_enabled {
        info |= 1 << 5; // QoS
    }
    if neighbor.config.wmm_uapsd {
        info |= 1 << 6; // APSD
    }
    if neighbor.config.rrm_neighbor_report {
        info |= 1 << 7; // Radio Measurement
    }
    if neighbor.config.security.ft.is_some() {
        info |= 1 << 10; // Mobility Domain
    }
    if !neighbor.phy_ies.ht_capability.is_empty() {
        info |= 1 << 12; // High Throughput
    }
    if !neighbor.phy_ies.vht_capability.is_empty() {
        info |= 1 << 13; // Very High Throughput
    }
    info
}

fn same_security_provisioning(
    left: &ApSecurityConfig,
    right: &ApSecurityConfig,
) -> bool {
    left.mode == right.mode
        && left.passphrase == right.passphrase
        && left.sae_password == right.sae_password
        && left.sae_password_id == right.sae_password_id
        && left.sae_pwe == right.sae_pwe
        && left.sae_groups == right.sae_groups
        && left.pmf == right.pmf
        && left.pairwise_cipher == right.pairwise_cipher
        && left.group_cipher == right.group_cipher
        && left.group_mgmt_cipher == right.group_mgmt_cipher
        && left.transition_disable == right.transition_disable
        && left.extended_key_id == right.extended_key_id
        && left.eap.is_some() == right.eap.is_some()
        && left.ft.is_some() == right.ft.is_some()
}

fn neighbor_wide_bandwidth_subelement(
    bss: &BssRuntime,
    band: NeighborBand,
) -> Option<Vec<u8>> {
    let width = bss.phy_ies.channel_width()?;
    let width_code = match width {
        Nl80211ChannelWidth::Mhz40 => 1,
        Nl80211ChannelWidth::Mhz80 => 2,
        Nl80211ChannelWidth::Mhz160 => 3,
        Nl80211ChannelWidth::Mhz80Plus80 => 4,
        _ => return None,
    };
    let center = channel_number(band, bss.phy_ies.center_frequency_mhz()?)?;
    Some(vec![6, 3, width_code, center, 0])
}

fn channel_number(band: NeighborBand, freq_mhz: u32) -> Option<u8> {
    let base = match band {
        NeighborBand::Ghz2 => 2407,
        NeighborBand::Ghz5 => 5000,
        NeighborBand::Ghz6 => 5950,
    };
    let channel = freq_mhz.checked_sub(base)? / 5;
    if freq_mhz != base + channel * 5 {
        return None;
    }
    u8::try_from(channel).ok()
}

const BTM_REQ_PREFERRED_CANDIDATE_LIST: u8 = 1 << 0;
const BTM_REQ_ABRIDGED: u8 = 1 << 1;
const BTM_REQ_DISASSOC_IMMINENT: u8 = 1 << 2;
const BTM_REQ_BSS_TERMINATION: u8 = 1 << 3;
const BTM_REQ_ESS_DISASSOC_IMMINENT: u8 = 1 << 4;
const BTM_CATEGORY_WNM: u8 = 10;
const BTM_ACTION_REQUEST: u8 = 7;
const EID_NEIGHBOR_REPORT: u8 = 52;
const BTM_SUBELEM_CANDIDATE_PREFERENCE: u8 = 3;
const BTM_SUBELEM_BSS_TERMINATION_DURATION: u8 = 4;

#[derive(Debug, Default, PartialEq, Eq)]
struct BtmCandidate {
    bssid: [u8; 6],
    bssid_info: u32,
    operating_class: u8,
    channel: u8,
    phy_type: u8,
    preference: Option<u8>,
    subelements: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
struct BtmRequest {
    dialog_token: u8,
    request_mode: u8,
    disassoc_timer: u16,
    validity_interval: u8,
    bss_termination: Option<(u64, u16)>,
    session_url: Option<Vec<u8>>,
    candidates: Vec<BtmCandidate>,
}

impl Default for BtmRequest {
    fn default() -> Self {
        Self {
            dialog_token: 1,
            request_mode: 0,
            disassoc_timer: 0,
            validity_interval: 1,
            bss_termination: None,
            session_url: None,
            candidates: Vec::new(),
        }
    }
}

impl BtmRequest {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut request = Self::default();
        for arg in args {
            let Some((key, value)) = arg.split_once('=') else {
                return Err(format!("malformed BTM argument {arg:?}"));
            };
            match key {
                "pref" => {
                    set_request_mode_bit(
                        &mut request.request_mode,
                        BTM_REQ_PREFERRED_CANDIDATE_LIST,
                        parse_bool(key, value)?,
                    );
                }
                "abridged" => {
                    set_request_mode_bit(
                        &mut request.request_mode,
                        BTM_REQ_ABRIDGED,
                        parse_bool(key, value)?,
                    );
                }
                "disassoc_imminent" => {
                    set_request_mode_bit(
                        &mut request.request_mode,
                        BTM_REQ_DISASSOC_IMMINENT,
                        parse_bool(key, value)?,
                    );
                }
                "disassoc_timer" => {
                    request.disassoc_timer = parse_number(key, value)?;
                    if request.disassoc_timer > 0 {
                        request.request_mode |= BTM_REQ_DISASSOC_IMMINENT;
                    }
                }
                "valid_int" => {
                    request.validity_interval = parse_number(key, value)?;
                }
                "dialog_token" => {
                    request.dialog_token = parse_number(key, value)?;
                    if request.dialog_token == 0 {
                        return Err("dialog_token must not be zero".to_string());
                    }
                }
                "bss_term" => {
                    let Some((tsf, duration)) = value.split_once(',') else {
                        return Err(
                            "bss_term needs a TSF and a duration".to_string()
                        );
                    };
                    let tsf = parse_number::<u64>("bss_term TSF", tsf)?;
                    let duration =
                        parse_number::<u16>("bss_term duration", duration)?;
                    if duration == 0 {
                        return Err(
                            "bss_term duration must not be zero".to_string()
                        );
                    }
                    request.bss_termination = Some((tsf, duration));
                    request.request_mode |= BTM_REQ_BSS_TERMINATION;
                }
                "url" => {
                    if value.len() > usize::from(u8::MAX) {
                        return Err("session information URL is longer than \
                                    255 bytes"
                            .to_string());
                    }
                    request.session_url = Some(value.as_bytes().to_vec());
                    request.request_mode |= BTM_REQ_ESS_DISASSOC_IMMINENT;
                }
                "neighbor" => {
                    if value.is_empty() {
                        return Err("neighbor list is empty".to_string());
                    }
                    for candidate in value.split(';') {
                        if candidate.is_empty() {
                            return Err("neighbor list contains an empty \
                                        entry"
                                .to_string());
                        }
                        request
                            .candidates
                            .push(BtmCandidate::parse(candidate)?);
                    }
                }
                other => {
                    return Err(format!("unknown BTM argument {other:?}"));
                }
            }
        }
        if request
            .candidates
            .iter()
            .any(|candidate| candidate.preference.is_some())
        {
            request.request_mode |= BTM_REQ_PREFERRED_CANDIDATE_LIST;
        }
        if request.encoded_len() + 24 > 2304 {
            return Err("BSS transition request is too large".to_string());
        }
        Ok(request)
    }

    fn encoded_len(&self) -> usize {
        let mut len = 7;
        if self.bss_termination.is_some() {
            len += 12;
        }
        if let Some(url) = &self.session_url {
            len += 1 + url.len();
        }
        for candidate in &self.candidates {
            len += 2 + 13 + candidate.subelements.len();
            if candidate.preference.is_some() {
                len += 3;
            }
        }
        len
    }

    fn encode(&self) -> Vec<u8> {
        let mut body = vec![
            BTM_CATEGORY_WNM,
            BTM_ACTION_REQUEST,
            self.dialog_token,
            self.request_mode,
        ];
        body.extend_from_slice(&self.disassoc_timer.to_le_bytes());
        body.push(self.validity_interval);
        if let Some((tsf, duration)) = self.bss_termination {
            body.push(BTM_SUBELEM_BSS_TERMINATION_DURATION);
            body.push(10);
            body.extend_from_slice(&tsf.to_le_bytes());
            body.extend_from_slice(&duration.to_le_bytes());
        }
        if let Some(url) = &self.session_url {
            body.push(url.len() as u8);
            body.extend_from_slice(url);
        }
        for candidate in &self.candidates {
            let mut element = Vec::with_capacity(13);
            element.extend_from_slice(&candidate.bssid);
            element.extend_from_slice(&candidate.bssid_info.to_le_bytes());
            element.push(candidate.operating_class);
            element.push(candidate.channel);
            element.push(candidate.phy_type);
            element.extend_from_slice(&candidate.subelements);
            if let Some(preference) = candidate.preference {
                element.push(BTM_SUBELEM_CANDIDATE_PREFERENCE);
                element.push(1);
                element.push(preference);
            }
            body.push(EID_NEIGHBOR_REPORT);
            body.push(element.len() as u8);
            body.extend_from_slice(&element);
        }
        body
    }
}

impl BtmCandidate {
    fn parse(value: &str) -> Result<Self, String> {
        let fields: Vec<&str> = value.split(',').collect();
        if fields.len() < 5 {
            return Err(format!(
                "neighbor {value:?} needs BSSID, BSSID info, operating class, \
                 channel and PHY type"
            ));
        }
        if fields.len() > 6 {
            return Err(format!("neighbor {value:?} has too many fields"));
        }
        let bssid = parse_mac_text(fields[0])
            .map_err(|_| format!("invalid neighbor BSSID {:?}", fields[0]))?;
        let bssid_info = parse_number::<u32>("BSSID information", fields[1])?;
        let operating_class = parse_number::<u8>("operating class", fields[2])?;
        let channel = parse_number::<u8>("channel", fields[3])?;
        let phy_type = parse_number::<u8>("PHY type", fields[4])?;
        let mut preference = None;
        let mut subelements = Vec::new();
        if let Some(extra) = fields.get(5) {
            if let Some(value) = extra.strip_prefix("pref=") {
                preference =
                    Some(parse_number::<u8>("candidate preference", value)?);
            } else {
                subelements = parse_hex(extra)?;
            }
        }
        let element_len =
            13 + subelements.len() + if preference.is_some() { 3 } else { 0 };
        if element_len > usize::from(u8::MAX) {
            return Err(format!(
                "neighbor {value:?} needs {element_len} bytes, the maximum is \
                 255"
            ));
        }
        Ok(Self {
            bssid,
            bssid_info,
            operating_class,
            channel,
            phy_type,
            preference,
            subelements,
        })
    }
}

fn set_request_mode_bit(mode: &mut u8, bit: u8, enabled: bool) {
    if enabled {
        *mode |= bit;
    } else {
        *mode &= !bit;
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => Err(format!("{key} must be 0 or 1, got {value:?}")),
    }
}

fn parse_number<T>(key: &str, value: &str) -> Result<T, String>
where
    T: TryFrom<u64>,
{
    let (digits, radix) = match value.strip_prefix("0x") {
        Some(hex) => (hex, 16),
        None => (value, 10),
    };
    if digits.is_empty() {
        return Err(format!("{key} has no value"));
    }
    let number = u64::from_str_radix(digits, radix)
        .map_err(|_| format!("invalid {key} {value:?}"))?;
    T::try_from(number).map_err(|_| format!("{key} {value:?} is out of range"))
}

fn parse_hex(value: &str) -> Result<Vec<u8>, String> {
    let digits: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':')
        .collect();
    if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid neighbor subelement hex {value:?}"));
    }
    if !digits.len().is_multiple_of(2) {
        return Err(format!(
            "neighbor subelements need an even number of hex digits, got \
             {value:?}"
        ));
    }
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    for index in (0..digits.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&digits[index..index + 2], 16).map_err(
            |_| format!("invalid neighbor subelement hex {value:?}"),
        )?);
    }
    Ok(bytes)
}
impl ApDaemon {
    /// Create the daemon, create/configure its BSSes and start beaconing.
    pub async fn start(config: ApConfig) -> Result<Self, ApError> {
        config.validate()?;
        let (conn, mut handle, event_rx) = wl_nl80211::new_connection()
            .map_err(|e| {
                ApError::new(
                    ApErrorKind::Nl80211,
                    format!("failed to open nl80211: {e}"),
                )
            })?;
        tokio::spawn(conn);
        // hostapd keeps management-frame registration on a dedicated
        // nl80211 socket. Some drivers only deliver registered AP frames to
        // the socket that owns the registration while command replies are
        // still using the main socket.
        // Use a dedicated, explicitly bound socket for registered management
        // frames. An unbound command socket can register successfully while
        // real drivers drop frame delivery because the registration still
        // carries port ID 0.
        let (mgmt_conn, mut mgmt_handle, mgmt_rx) =
            wl_nl80211::new_multicast_connection(&[
                Nl80211MulticastGroup::Mlme,
            ])
            .await
            .map_err(|e| {
                ApError::new(
                    ApErrorKind::Nl80211,
                    format!("failed to open nl80211 management socket: {e}"),
                )
            })?;
        tokio::spawn(mgmt_conn);

        let regulatory_country = config
            .radios
            .iter()
            .find_map(|radio| radio.country_code().transpose())
            .transpose()?;
        if let Some(country) = regulatory_country {
            nl::set_regulatory_country(&mut handle, country).await?;
        }

        let (eapol_tx, eapol_rx) = mpsc::unbounded_channel();
        let mut radios = Vec::new();
        let mut bss = Vec::new();
        for (radio_index, radio) in config.radios.iter().enumerate() {
            log::debug!(
                "resolving radio (phy={:?}, iface={:?})",
                radio.phy,
                radio.interface
            );
            let wiphy = nl::resolve_radio_wiphy(
                &mut handle,
                radio.phy.as_deref(),
                radio.interface.as_deref(),
            )
            .await
            .map_err(|e| {
                ApError::new(
                    e.kind,
                    format!("resolving radio wiphy: {}", e.msg),
                )
            })?;
            log::debug!("resolved wiphy {wiphy}");
            let selected_radio = if radio.acs {
                let mut selected = radio.clone();
                let selection = phy::select_acs_channel(
                    &mut handle,
                    wiphy,
                    &selected,
                    selected.interface.as_deref(),
                    &[],
                )
                .await?;
                selected.channel = selection.channel;
                if let Some(center_channel) = selection.center_channel {
                    selected.center_channel = Some(center_channel);
                }
                log::info!(
                    "ACS selected channel {} on wiphy {}",
                    selected.channel,
                    wiphy
                );
                selected
            } else {
                radio.clone()
            };
            let radio = &selected_radio;
            let ap_uapsd_supported =
                nl::wiphy_supports_ap_uapsd(&mut handle, wiphy).await?;
            let inactivity_timer_supported =
                nl::wiphy_supports_inactivity_timer(&mut handle, wiphy).await?;
            let beacon_protection_supported =
                nl::wiphy_supports_beacon_protection(&mut handle, wiphy)
                    .await?;
            if !beacon_protection_supported
                && radio.bss.iter().any(|bss| bss.security.beacon_prot)
            {
                return Err(ApError::new(
                    ApErrorKind::NoSupport,
                    format!(
                        "wiphy {wiphy} does not advertise \
                         NL80211_EXT_FEATURE_BEACON_PROTECTION; beacon \
                         protection is unsupported by this radio"
                    ),
                ));
            }
            if !inactivity_timer_supported
                && radio.bss.iter().any(|bss| bss.ap_max_inactivity > 0)
            {
                log::warn!(
                    "wiphy {wiphy} has no kernel inactivity timer; using \
                     userspace station polling"
                );
            }
            let iface = radio
                .interface
                .clone()
                .unwrap_or_else(|| format!("shuli_ap{radio_index}"));
            let freq = radio.frequency()?;
            let band_caps =
                phy::read_band_capabilities(&mut handle, wiphy, freq).await?;
            let phy_ies = PhyIes::new(radio, freq, &band_caps)?;
            let (rates, basic_rates) = radio.encoded_rate_sets()?;
            let country_ie = if radio.ieee80211d {
                let country = radio.country_code()?.ok_or_else(|| {
                    ApError::new(
                        ApErrorKind::InvalidConfig,
                        "ieee80211d requires country",
                    )
                })?;
                let rules = match nl::get_regulatory_rules(&mut handle).await {
                    Ok(rules) => rules,
                    Err(e) => {
                        log::warn!(
                            "failed to read regulatory rules; falling back to \
                             the operating subband: {e}"
                        );
                        Vec::new()
                    }
                };
                Some(ies::country_ie_from_rules(
                    country,
                    &rules,
                    radio,
                    radio.channel,
                    &phy_ies,
                ))
            } else {
                None
            };
            radios.push(RadioRuntime {
                wiphy,
                iface: iface.clone(),
                channel: radio.channel,
                freq,
                beacon_interval: radio.beacon_int,
                rates,
                basic_rates,
                ap_uapsd_supported,
                inactivity_timer_supported,
                legacy_band: ies::LegacyBand::from_hw_mode(&radio.hw_mode),
                country_ie,
                phy_ies,
                require_ht: radio.require_ht,
                require_vht: radio.require_vht,
                require_he: radio.require_he,
                require_eht: radio.require_eht,
                radar: band_caps.frequency.radar,
                dfs_cac_time_ms: band_caps.frequency.dfs_cac_time_ms,
            });
            let first_bss = bss.len();
            prepare_bsses(
                &mut handle,
                &mut mgmt_handle,
                &radios,
                radio,
                radio_index,
                &mut bss,
                &eapol_tx,
            )
            .await?;
            if radio.ieee80211h
                && bss.get(first_bss).is_some_and(|bss| bss.radar)
            {
                let bss = &bss[first_bss];
                nl::start_radar_detect(
                    &mut handle,
                    bss.if_index,
                    bss.freq,
                    bss.phy_ies
                        .channel_width()
                        .unwrap_or(Nl80211ChannelWidth::Mhz20),
                    bss.phy_ies.center_frequency_mhz().unwrap_or(bss.freq),
                )
                .await?;
            }
        }

        for bss in &mut bss {
            if bss.radar {
                nl::wait_dfs_available(
                    &mut handle,
                    bss.freq,
                    bss.dfs_cac_time_ms,
                )
                .await?;
            }
            let mut io = NetlinkApIo {
                handle: &mut handle,
            };
            start_bss(&mut io, bss).await?;
        }

        let control_path = config
            .control_socket
            .clone()
            .unwrap_or_else(|| PathBuf::from("/run/shuli-apd.sock"));
        if let Some(parent) = control_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&control_path);
        let listener = bind_control_socket(&control_path)?;
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        tokio::spawn(run_control_server(listener, control_tx));

        Ok(Self {
            handle,
            _mgmt_handle: mgmt_handle,
            event_rx,
            mgmt_rx,
            bss,
            control_rx,
            eapol_rx,
            _eapol_tx: eapol_tx,
            control_path,
            ft_pmk_r0: HashMap::new(),
            pmksa: pmksa::PmkCache::default(),
        })
    }

    fn next_timer_deadline(&self) -> Option<tokio::time::Instant> {
        let mut next =
            self.pmksa.next_expiry().map(tokio::time::Instant::from_std);
        for bss in &self.bss {
            next = earliest_deadline(next, bss.next_deadline());
        }
        next
    }

    async fn run_timer_tasks(&mut self) {
        self.expire_sa_queries().await;
        self.run_rekey_timers().await;
        self.expire_inactive_stations().await;
    }

    /// Run until `stop`, a shutdown signal, or an unrecoverable error.
    pub async fn run(&mut self) -> Result<(), ApError> {
        let mut sigterm = shutdown_signal(SignalKind::terminate(), "SIGTERM");
        let mut sigint = shutdown_signal(SignalKind::interrupt(), "SIGINT");
        // This timer is reset to the next actionable deadline on every loop.
        // A far-future initial value keeps the select branch disabled while
        // there are no pending timers, so an idle AP stays asleep in epoll.
        let timer = tokio::time::sleep_until(
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(24 * 60 * 60),
        );
        tokio::pin!(timer);
        loop {
            let timer_deadline = self.next_timer_deadline();
            if let Some(deadline) = timer_deadline {
                timer.as_mut().reset(deadline);
            }
            tokio::select! {
                event = self.event_rx.next() => {
                    let Some(event) = event else {
                        return Err(ApError::new(
                            ApErrorKind::Nl80211,
                            "nl80211 event stream ended",
                        ));
                    };
                    let (msg, _addr) = event.map_err(|e| {
                        ApError::new(
                            ApErrorKind::Nl80211,
                            format!("nl80211 event stream error: {e}"),
                        )
                    })?;
                    log::trace!("received nl80211 event: {msg:?}");
                    if let Err(e) = self.handle_netlink_event(msg).await {
                        if self.bss.iter().all(|bss| !bss.running) {
                            return Err(e);
                        }
                        log::warn!("failed to handle nl80211 event: {e}");
                    }
                }
                event = self.mgmt_rx.next() => {
                    let Some(event) = event else {
                        return Err(ApError::new(
                            ApErrorKind::Nl80211,
                            "nl80211 management event stream ended",
                        ));
                    };
                    let (msg, _addr) = event.map_err(|e| {
                        ApError::new(
                            ApErrorKind::Nl80211,
                            format!(
                                "nl80211 management event stream error: {e}"
                            ),
                        )
                    })?;
                    log::trace!("received management nl80211 event: {msg:?}");
                    if let Err(e) = self.handle_netlink_event(msg).await {
                        if self.bss.iter().all(|bss| !bss.running) {
                            return Err(e);
                        }
                        log::warn!(
                            "failed to handle nl80211 management event: {e}"
                        );
                    }
                }
                frame = self.eapol_rx.recv() => {
                    if let Some(frame) = frame
                        && let Err(e) = self.handle_eapol(frame).await
                    {
                        log::warn!("failed to handle EAPOL frame: {e}");
                    }
                }
                _ = &mut timer, if timer_deadline.is_some() => {
                    self.run_timer_tasks().await;
                }
                _ = recv_signal(&mut sigterm) => {
                    log::info!("received SIGTERM, shutting down");
                    break;
                }
                _ = recv_signal(&mut sigint) => {
                    log::info!("received SIGINT, shutting down");
                    break;
                }
                call = self.control_rx.recv() => {
                    let Some((request, reply)) = call else {
                        // The control server is gone; without it the
                        // daemon cannot be controlled or stopped.
                        log::warn!("control channel closed; shutting down");
                        break;
                    };
                    let stop = matches!(request, ApControlRequest::Stop);
                    let response = self.handle_control(request).await;
                    let _ = reply.send(response);
                    if stop {
                        break;
                    }
                }
            }
        }
        self.shutdown().await;
        Ok(())
    }

    async fn handle_netlink_event(
        &mut self,
        msg: NetlinkMessage<RawGenlMessage>,
    ) -> Result<(), ApError> {
        let if_index = frame_ifindex(&msg);
        match Nl80211Event::parse(msg) {
            Ok(event) => {
                let context = event.context;
                match event.kind {
                    Nl80211EventKind::StationDeleted(event) => {
                        self.handle_station_delete(context.if_index, event.mac)
                            .await;
                        Ok(())
                    }
                    Nl80211EventKind::RadarDetect(event) => {
                        match event.event {
                            Nl80211RadarEvent::Detected => {
                                self.recover_from_radar(
                                    context.wiphy,
                                    event.freq,
                                )
                                .await?;
                            }
                            kind => {
                                log::debug!(
                                    "ignored DFS event {kind:?} on {} MHz",
                                    event.freq
                                );
                            }
                        }
                        Ok(())
                    }
                    kind => {
                        // A malformed or rejected frame must only drop the
                        // frame; tearing the daemon down would let any
                        // station (or a stray EAPOL frame) take the AP off
                        // the air.
                        self.handle_event(kind, if_index).await
                    }
                }
            }
            Err(_) => {
                log::debug!("ignored nl80211 event that could not be parsed");
                Ok(())
            }
        }
    }

    async fn recover_from_radar(
        &mut self,
        wiphy: Option<u32>,
        freq: u32,
    ) -> Result<(), ApError> {
        let Some(first) = self.bss.iter().position(|bss| {
            bss.freq == freq
                && bss.radar
                && wiphy.is_none_or(|wiphy| bss.wiphy == wiphy)
        }) else {
            log::debug!("ignored radar event on unrelated {freq} MHz");
            return Ok(());
        };
        let wiphy = self.bss[first].wiphy;
        let iface = self.bss[first].iface.clone();
        let mut radio = self.bss[first].radio.clone();
        let radio_bsses = self
            .bss
            .iter()
            .enumerate()
            .filter_map(|(index, bss)| (bss.wiphy == wiphy).then_some(index))
            .collect::<Vec<_>>();

        log::warn!(
            "radar detected on {} MHz; restarting wiphy {} on another channel",
            freq,
            wiphy
        );
        {
            let mut io = NetlinkApIo {
                handle: &mut self.handle,
            };
            for index in &radio_bsses {
                if self.bss[*index].running {
                    stop_bss(&mut io, &mut self.bss[*index]).await?;
                }
            }
        }

        let selection = phy::select_acs_channel(
            &mut self.handle,
            wiphy,
            &radio,
            Some(&iface),
            &[freq],
        )
        .await?;
        radio.channel = selection.channel;
        if let Some(center_channel) = selection.center_channel {
            radio.center_channel = Some(center_channel);
        }
        let recovered_freq = radio.frequency()?;
        let capabilities = phy::read_band_capabilities(
            &mut self.handle,
            wiphy,
            recovered_freq,
        )
        .await?;
        let phy_ies = PhyIes::new(&radio, recovered_freq, &capabilities)?;
        for index in &radio_bsses {
            let bss = &mut self.bss[*index];
            bss.radio = radio.clone();
            bss.channel = selection.channel;
            bss.freq = recovered_freq;
            bss.phy_ies = phy_ies.clone();
            bss.radar = capabilities.frequency.radar;
            bss.dfs_cac_time_ms = capabilities.frequency.dfs_cac_time_ms;
        }
        if radio.ieee80211h && capabilities.frequency.radar {
            let bss = &self.bss[first];
            nl::start_radar_detect(
                &mut self.handle,
                bss.if_index,
                recovered_freq,
                phy_ies
                    .channel_width()
                    .unwrap_or(Nl80211ChannelWidth::Mhz20),
                phy_ies.center_frequency_mhz().unwrap_or(recovered_freq),
            )
            .await?;
            nl::wait_dfs_available(
                &mut self.handle,
                recovered_freq,
                capabilities.frequency.dfs_cac_time_ms,
            )
            .await?;
        }
        {
            let mut io = NetlinkApIo {
                handle: &mut self.handle,
            };
            for index in &radio_bsses {
                start_bss(&mut io, &mut self.bss[*index]).await?;
            }
        }
        log::warn!(
            "DFS recovery completed on {} MHz (channel {})",
            recovered_freq,
            selection.channel
        );
        Ok(())
    }

    async fn shutdown(&mut self) {
        let station_macs: Vec<[u8; 6]> = self
            .bss
            .iter()
            .filter(|bss| bss.running)
            .flat_map(|bss| bss.stations.keys().copied())
            .collect();
        for mac in station_macs {
            let _ = self.disassociate(mac, 3).await;
        }
        {
            let mut io = NetlinkApIo {
                handle: &mut self.handle,
            };
            for bss in &mut self.bss {
                if bss.running {
                    let _ = stop_bss(&mut io, bss).await;
                }
            }
        }
        for bss in &self.bss {
            if bss.created {
                let _ =
                    nl::delete_interface(&mut self.handle, bss.if_index).await;
            }
        }
        let _ = std::fs::remove_file(&self.control_path);
    }

    async fn handle_event(
        &mut self,
        event: Nl80211EventKind,
        if_index: Option<u32>,
    ) -> Result<(), ApError> {
        match event {
            Nl80211EventKind::Frame(frame) => {
                let mut raw = Vec::new();
                frame.emit(&mut raw).map_err(|e| {
                    ApError::new(
                        ApErrorKind::Nl80211,
                        format!("failed to encode management frame: {e}"),
                    )
                })?;
                self.handle_frame(&raw, if_index).await
            }
            _ => Ok(()),
        }
    }

    async fn handle_station_delete(
        &mut self,
        if_index: Option<u32>,
        mac: [u8; 6],
    ) {
        let Some(index) = if_index
            .and_then(|if_index| {
                self.bss.iter().position(|bss| bss.if_index == if_index)
            })
            .or_else(|| {
                self.bss
                    .iter()
                    .position(|bss| bss.stations.contains_key(&mac))
            })
        else {
            return;
        };
        let if_index = self.bss[index].if_index;
        let mut dump = self.handle.station().dump(if_index).execute().await;
        loop {
            match dump.try_next().await {
                Ok(Some(msg)) => {
                    if station_mac(&msg.payload) == Some(mac) {
                        log::debug!(
                            "{}: ignored stale kernel removal for {}",
                            self.bss[index].iface,
                            format_mac(mac)
                        );
                        return;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    log::debug!(
                        "failed to verify station removal on ifindex \
                         {if_index}: {e}"
                    );
                    return;
                }
            }
        }
        let removed = self.bss[index].remove_station(mac);
        if removed {
            log::info!(
                "{}: kernel removed station {}",
                self.bss[index].iface,
                format_mac(mac)
            );
        }
    }

    async fn handle_frame(
        &mut self,
        raw: &[u8],
        if_index: Option<u32>,
    ) -> Result<(), ApError> {
        if raw.len() < 24 {
            return Ok(());
        }
        let frame_control = u16::from_le_bytes([raw[0], raw[1]]);
        if frame_control & 0x000c != FRAME_TYPE_MGMT {
            return Ok(());
        }
        let subtype = frame_control & 0x00f0;
        let da: [u8; 6] = raw[4..10].try_into().unwrap();
        let sa: [u8; 6] = raw[10..16].try_into().unwrap();
        let bssid: [u8; 6] = raw[16..22].try_into().unwrap();
        log::debug!(
            "received management frame subtype=0x{subtype:02x} \
             ifindex={if_index:?} sa={} da={} bssid={}",
            format_mac(sa),
            format_mac(da),
            format_mac(bssid),
        );
        // A probe request is addressed to the broadcast BSSID, so match it
        // by the interface that received it instead of the frame header.
        if subtype == STYPE_PROBE_REQ {
            return self.handle_probe_request(sa, raw, if_index).await;
        }
        let Some(index) = self
            .bss
            .iter()
            .position(|b| b.bssid == bssid || b.bssid == da)
        else {
            return Ok(());
        };
        match subtype {
            STYPE_AUTH => self.handle_auth(index, sa, raw).await,
            STYPE_ASSOC_REQ | STYPE_REASSOC_REQ => {
                self.handle_assoc(index, sa, subtype, raw).await
            }
            STYPE_DEAUTH | STYPE_DISASSOC => {
                let if_index = self.bss[index].if_index;
                let _ =
                    nl::delete_station(&mut self.handle, if_index, sa).await;
                self.bss[index].remove_station(sa);
                Ok(())
            }
            STYPE_ACTION => self.handle_action(index, sa, raw).await,
            _ => Ok(()),
        }
    }

    async fn handle_probe_request(
        &mut self,
        sta: [u8; 6],
        raw: &[u8],
        if_index: Option<u32>,
    ) -> Result<(), ApError> {
        let requested = find_ie(&raw[24..], ies::EID_SSID).unwrap_or(&[]);
        let mut responses = Vec::new();
        for bss in &self.bss {
            if !bss.running || if_index.is_some_and(|idx| idx != bss.if_index) {
                continue;
            }
            if !should_answer_probe(&bss.config, requested) {
                continue;
            }
            let body = ies::probe_resp_body(
                &bss.config,
                bss.channel,
                bss.beacon_interval,
                &bss.rates,
                bss.legacy_band,
                bss.country_ie.as_deref(),
                &bss.phy_ies,
            );
            let mut frame =
                ies::mgmt_header(STYPE_PROBE_RESP, sta, bss.bssid, bss.bssid);
            frame.extend_from_slice(&body);
            responses.push((bss.if_index, bss.freq, frame));
        }
        for (if_index, freq, frame) in responses {
            nl::send_frame(&mut self.handle, if_index, freq, frame).await?;
        }
        Ok(())
    }

    async fn handle_action(
        &mut self,
        index: usize,
        sta: [u8; 6],
        raw: &[u8],
    ) -> Result<(), ApError> {
        // SA Query Response: category 8, action 1, then the transaction
        // identifier. The kernel/firmware answers our protected request.
        if raw.len() >= 28 && raw[24] == 8 && raw[25] == 1 {
            let txid = u16::from_le_bytes([raw[26], raw[27]]);
            if self.bss[index].sa_queries.answered(sta, txid) {
                log::debug!("SA Query answered by {}", format_mac(sta));
            }
            return Ok(());
        }
        let Ok(action) = wl_nl80211::Ieee80211ActionFrame::parse(raw) else {
            return Ok(());
        };
        if let wl_nl80211::Ieee80211ActionFrame::NeighborReportRequest(req) =
            action
        {
            let entries = self.neighbor_report_elements(index);
            let mut body = vec![5u8, 5u8, req.request.dialog_token];
            body.extend_from_slice(&entries);
            let bssid = self.bss[index].bssid;
            let frame = ies::action_frame(sta, bssid, &body);
            let if_index = self.bss[index].if_index;
            let freq = self.bss[index].freq;
            nl::send_frame(&mut self.handle, if_index, freq, frame).await?;
        }
        Ok(())
    }

    fn neighbor_report_elements(&self, current: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let current_bss = &self.bss[current];
        for (i, bss) in self.bss.iter().enumerate() {
            if i == current {
                continue;
            }
            let Some(element) = neighbor_report_element(current_bss, bss)
            else {
                log::warn!(
                    "{}: omitting neighbor {} from the report: unsupported \
                     band or channel",
                    current_bss.iface,
                    format_mac(bss.bssid)
                );
                continue;
            };
            out.extend_from_slice(&element);
        }
        out
    }

    async fn send_btm_request(
        &mut self,
        mac: [u8; 6],
        args: &[String],
    ) -> ApControlResponse {
        let Some(index) =
            self.bss.iter().position(|b| b.stations.contains_key(&mac))
        else {
            return err("unknown station");
        };
        let request = match BtmRequest::parse(args) {
            Ok(request) => request,
            Err(e) => return err(&e),
        };
        let body = request.encode();
        let bssid = self.bss[index].bssid;
        let frame = ies::action_frame(mac, bssid, &body);
        let if_index = self.bss[index].if_index;
        let freq = self.bss[index].freq;
        if let Err(e) =
            nl::send_frame(&mut self.handle, if_index, freq, frame).await
        {
            return err(&e.to_string());
        }
        ok("bss transition request sent")
    }

    async fn handle_auth(
        &mut self,
        index: usize,
        sta: [u8; 6],
        raw: &[u8],
    ) -> Result<(), ApError> {
        let Some(request) = mlme::AuthRequest::parse(raw) else {
            return Ok(());
        };
        let algorithm = request.algorithm;
        let transaction = request.transaction;
        let status = request.status;
        let payload = request.payload.to_vec();
        match mlme::admission(
            self.bss[index].acl.allows(sta),
            self.bss[index].stations.len(),
            self.bss[index].stations.contains_key(&sta),
            self.bss[index].config.max_num_sta,
        ) {
            Ok(()) => {}
            Err(mlme::AdmissionReject::Acl) => {
                self.bss[index].acl_rejections += 1;
                log::warn!(
                    "{}: rejecting authentication from {}: MAC policy",
                    self.bss[index].iface,
                    format_mac(sta)
                );
                return self
                    .send_auth_response_alg(
                        index,
                        sta,
                        algorithm,
                        transaction,
                        1,
                        &[],
                    )
                    .await;
            }
            Err(mlme::AdmissionReject::Capacity) => {
                self.bss[index].max_num_sta_rejections += 1;
                log::warn!(
                    "{}: rejecting authentication from {}: {} stations, \
                     status={}",
                    self.bss[index].iface,
                    format_mac(sta),
                    self.bss[index].stations.len(),
                    WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA
                );
                return self
                    .send_auth_response_alg(
                        index,
                        sta,
                        algorithm,
                        transaction,
                        WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA,
                        &[],
                    )
                    .await;
            }
        }
        log::debug!(
            "auth from {}: alg={algorithm} txn={transaction} status={status} \
             raw_len={} payload_len={}",
            format_mac(sta),
            raw.len(),
            payload.len()
        );
        let bssid = self.bss[index].bssid;
        let mode = self.bss[index].config.security.mode;
        match algorithm {
            WLAN_AUTH_OPEN if transaction == 1 && status == 0 => {
                let mut body = Vec::new();
                body.extend_from_slice(&WLAN_AUTH_OPEN.to_le_bytes());
                body.extend_from_slice(&2u16.to_le_bytes());
                body.extend_from_slice(&0u16.to_le_bytes());
                let mut frame = ies::mgmt_header(0x00b0, sta, bssid, bssid);
                frame.extend_from_slice(&body);
                let freq = self.bss[index].freq;
                nl::send_frame(
                    &mut self.handle,
                    self.bss[index].if_index,
                    freq,
                    frame,
                )
                .await?;
                Ok(())
            }
            WLAN_AUTH_FT
                if matches!(
                    mode,
                    ApSecurityMode::FtPsk | ApSecurityMode::FtSae
                ) && transaction == 1
                    && status == 0 =>
            {
                self.handle_ft_auth(index, sta, &payload).await
            }
            WLAN_AUTH_SAE
                if matches!(
                    mode,
                    ApSecurityMode::Sae | ApSecurityMode::FtSae
                ) && transaction == 1
                    && (status == 0 || status == 126) =>
            {
                let h2e = status == 126;
                self.handle_sae_commit(index, sta, h2e, &payload).await
            }
            WLAN_AUTH_SAE
                if matches!(
                    mode,
                    ApSecurityMode::Sae | ApSecurityMode::FtSae
                ) && transaction == 2 =>
            {
                self.handle_sae_confirm(index, sta, &payload).await
            }
            WLAN_AUTH_SAE => {
                log::debug!(
                    "unexpected SAE auth txn={transaction} status={status} \
                     from {}",
                    format_mac(sta)
                );
                Ok(())
            }
            _ => {
                log::debug!(
                    "unhandled authentication algorithm {algorithm} \
                     transaction {transaction}"
                );
                Ok(())
            }
        }
    }

    async fn send_auth_response(
        &mut self,
        index: usize,
        sta: [u8; 6],
        transaction: u16,
        status: u16,
        payload: &[u8],
    ) -> Result<(), ApError> {
        self.send_auth_response_alg(
            index,
            sta,
            WLAN_AUTH_SAE,
            transaction,
            status,
            payload,
        )
        .await
    }

    async fn send_auth_response_alg(
        &mut self,
        index: usize,
        sta: [u8; 6],
        algorithm: u16,
        transaction: u16,
        status: u16,
        payload: &[u8],
    ) -> Result<(), ApError> {
        let bssid = self.bss[index].bssid;
        let mut body = Vec::new();
        body.extend_from_slice(&algorithm.to_le_bytes());
        body.extend_from_slice(&transaction.to_le_bytes());
        body.extend_from_slice(&status.to_le_bytes());
        body.extend_from_slice(payload);
        let mut frame = ies::mgmt_header(0x00b0, sta, bssid, bssid);
        frame.extend_from_slice(&body);
        let if_index = self.bss[index].if_index;
        let freq = self.bss[index].freq;
        nl::send_frame(&mut self.handle, if_index, freq, frame).await
    }

    fn ft_config(
        &self,
        index: usize,
    ) -> Option<(crate::config::ApFtConfig, [u8; 2])> {
        let ft = self.bss[index].config.security.ft.clone()?;
        let text = ft.mobility_domain.as_deref()?;
        let digits: String =
            text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if digits.len() != 4 {
            return None;
        }
        let mdid = [
            u8::from_str_radix(&digits[..2], 16).ok()?,
            u8::from_str_radix(&digits[2..], 16).ok()?,
        ];
        Some((ft, mdid))
    }

    fn ft_r0kh_id(&self, index: usize) -> Vec<u8> {
        self.bss[index]
            .config
            .nas_identifier
            .as_ref()
            .map(|id| id.as_bytes().to_vec())
            .unwrap_or_else(|| self.bss[index].bssid.to_vec())
    }

    async fn handle_ft_auth(
        &mut self,
        index: usize,
        sta: [u8; 6],
        payload: &[u8],
    ) -> Result<(), ApError> {
        let Some((_, mdid)) = self.ft_config(index) else {
            return self
                .send_auth_response_alg(index, sta, WLAN_AUTH_FT, 2, 1, &[])
                .await;
        };
        let Some(ftie_body) = find_ie(payload, ELEMENT_ID_FTIE) else {
            return self
                .send_auth_response_alg(index, sta, WLAN_AUTH_FT, 2, 1, &[])
                .await;
        };
        let Some(ftie) = parse_ftie(ftie_body) else {
            return self
                .send_auth_response_alg(index, sta, WLAN_AUTH_FT, 2, 1, &[])
                .await;
        };
        let r0kh_id = ftie
            .r0kh_id
            .clone()
            .unwrap_or_else(|| self.ft_r0kh_id(index));
        let cached_pmk_r0 = self
            .ft_pmk_r0
            .get(&sta)
            .filter(|cached| {
                cached.ssid == self.bss[index].config.ssid
                    && cached.mdid == mdid
                    && cached.r0kh_id == r0kh_id
            })
            .map(|cached| cached.pmk.clone());
        let pmk_r0 = if let Some(pmk_r0) = cached_pmk_r0 {
            pmk_r0
        } else if self.bss[index].config.security.mode == ApSecurityMode::FtPsk
        {
            let xxkey = self.bss[index]
                .psk_file
                .as_ref()
                .and_then(|file| file.lookup(sta))
                .or_else(|| {
                    wpa::psk_pmk(
                        &self.bss[index].config.security,
                        &self.bss[index].config.ssid,
                    )
                });
            let Some(xxkey) = xxkey else {
                return self
                    .send_auth_response_alg(index, sta, WLAN_AUTH_FT, 2, 1, &[])
                    .await;
            };
            derive_pmk_r0(
                &xxkey,
                &self.bss[index].config.ssid,
                mdid,
                &r0kh_id,
                sta,
            )
        } else {
            return self
                .send_auth_response_alg(index, sta, WLAN_AUTH_FT, 2, 1, &[])
                .await;
        };
        let bssid = self.bss[index].bssid;
        let pmkr0_name = pmk_r0.name;
        let pmk_r1 = derive_pmk_r1(&pmk_r0, bssid, sta);
        let mut anonce = [0u8; 32];
        getrandom::fill(&mut anonce).expect("RNG");
        let snonce = ftie.snonce;
        self.bss[index].ft_sessions.insert(
            sta,
            FtSession {
                pmk_r1,
                anonce,
                snonce,
                r0kh_id: r0kh_id.clone(),
                mdid,
            },
        );
        let mut reply = build_mdie(mdid, 1);
        reply.extend_from_slice(&ftie_element(
            &[0u8; 16],
            &anonce,
            &snonce,
            &r0kh_id,
            &bssid,
            &[],
        ));
        if let Some(rsne) =
            ies::rsne_with_pmkid(&self.bss[index].config, Some(pmkr0_name))
        {
            reply.extend_from_slice(&rsne);
        }
        self.send_auth_response_alg(index, sta, WLAN_AUTH_FT, 2, 0, &reply)
            .await
    }

    async fn handle_sae_commit(
        &mut self,
        index: usize,
        sta: [u8; 6],
        h2e: bool,
        payload: &[u8],
    ) -> Result<(), ApError> {
        if let Some(response) = self.bss[index]
            .sae_sessions
            .get(&sta)
            .and_then(|session| sae_commit_replay(session, payload))
        {
            let (status, response) = response;
            return self
                .send_auth_response(index, sta, 1, status, &response)
                .await;
        }
        let security = self.bss[index].config.security.clone();
        if !mlme::sae_pwe_allowed(security.sae_pwe, h2e) {
            log::warn!(
                "SAE commit from {}: H2E={h2e} not allowed by {:?}",
                format_mac(sta),
                security.sae_pwe
            );
            return self.send_auth_response(index, sta, 1, 1, &[]).await;
        }
        if payload.len() < 2 {
            log::warn!(
                "SAE commit from {} too short: {} bytes",
                format_mac(sta),
                payload.len()
            );
            return self.send_auth_response(index, sta, 1, 1, &[]).await;
        }
        let group = u16::from_le_bytes([payload[0], payload[1]]);
        if !mlme::sae_group_allowed(&security.sae_groups, group) {
            log::warn!(
                "SAE commit from {} selects group {group}, configured groups \
                 are {:?}",
                format_mac(sta),
                security.sae_groups
            );
            return self.send_auth_response(index, sta, 1, 77, &[]).await;
        }
        let Some((scalar_len, elem_len)) = sae_group_lengths(group) else {
            log::warn!(
                "SAE commit from {} selects unsupported group {group}",
                format_mac(sta)
            );
            return self.send_auth_response(index, sta, 1, 77, &[]).await;
        };
        if payload.len() < 2 + scalar_len + elem_len {
            log::warn!(
                "SAE commit from {} in group {group} too short: {} bytes",
                format_mac(sta),
                payload.len()
            );
            return self.send_auth_response(index, sta, 1, 1, &[]).await;
        }
        let mut session =
            self.bss[index]
                .sae_sessions
                .remove(&sta)
                .unwrap_or(SaeSession {
                    h2e,
                    ..Default::default()
                });
        if session.confirmed {
            // A fresh commit after a completed SAE (the client restarted
            // authentication) must start a new exchange, including a new
            // anti-clogging challenge; a retransmitted commit is ignored
            // later by the client and the AP confirm retry.
            session = SaeSession {
                h2e,
                ..Default::default()
            };
        }
        let challenge_required = security.anti_clogging_threshold == Some(0);
        if challenge_required && !session.challenged {
            let reply = build_sae_challenge(&mut session, h2e, group);
            remember_sae_commit(&mut session, payload, 76, &reply);
            self.bss[index].sae_sessions.insert(sta, session);
            return self.send_auth_response(index, sta, 1, 76, &reply).await;
        }
        // The anti-clogging token sits before the scalar for HnP and in
        // an extended element after the commit-element for H2E. A new
        // commit that does not echo our token (or a stale one) restarts
        // the challenge instead of being parsed with the wrong offsets.
        let Some((peer_scalar, peer_elem, elements)) = sae_commit_body(
            payload,
            scalar_len,
            elem_len,
            h2e,
            session.challenged,
            &session.token,
        ) else {
            let reply = build_sae_challenge(&mut session, h2e, group);
            remember_sae_commit(&mut session, payload, 76, &reply);
            self.bss[index].sae_sessions.insert(sta, session);
            return self.send_auth_response(index, sta, 1, 76, &reply).await;
        };
        let password = security
            .sae_password
            .clone()
            .or_else(|| security.passphrase.clone())
            .unwrap_or_default();
        let mut auth = WifiSaeAuth::new_with_group(
            group,
            &password,
            &self.bss[index].config.ssid,
            sta,
            self.bss[index].bssid,
            h2e,
            false,
            security.sae_password_id.as_deref(),
        )?;
        let (scalar, elem) = auth.build_commit(&mut getrandom::SysRng)?;
        let confirm = auth.process_commit_with_elements(
            peer_scalar,
            peer_elem,
            elements,
        )?;
        let pmk = auth.pmk();
        let pmkid = auth.pmkid();
        session.auth = Some(auth);
        session.ap_confirm = confirm;
        session.pmk = pmk;
        session.pmkid = pmkid;
        session.h2e = h2e;
        let mut reply = Vec::new();
        reply.extend_from_slice(&group.to_le_bytes());
        reply.extend_from_slice(&scalar);
        reply.extend_from_slice(&elem);
        if let Some(id) = &security.sae_password_id {
            reply.push(255);
            reply.push((1 + id.len()) as u8);
            reply.push(33);
            reply.extend_from_slice(id.as_bytes());
        }
        let status = if h2e { 126 } else { 0 };
        remember_sae_commit(&mut session, payload, status, &reply);
        self.bss[index].sae_sessions.insert(sta, session);
        self.send_auth_response(index, sta, 1, status, &reply).await
    }

    async fn handle_sae_confirm(
        &mut self,
        index: usize,
        sta: [u8; 6],
        payload: &[u8],
    ) -> Result<(), ApError> {
        log::debug!("SAE confirm from {}", format_mac(sta));
        let Some(mut session) = self.bss[index].sae_sessions.remove(&sta)
        else {
            log::warn!(
                "SAE confirm from {} without a session",
                format_mac(sta)
            );
            return Ok(());
        };
        let Some(auth) = session.auth.as_mut() else {
            log::warn!("SAE confirm from {} without a commit", format_mac(sta));
            self.bss[index].sae_sessions.insert(sta, session);
            return Ok(());
        };
        if !session.confirmed {
            match auth.process_confirm(payload) {
                Ok(pmk) => {
                    session.pmk = Some(pmk);
                    session.confirmed = true;
                    if let (Some(pmk), Some(pmkid)) =
                        (session.pmk, session.pmkid)
                    {
                        let bss = &self.bss[index];
                        let lifetime =
                            bss.config.security.pmksa_cache_lifetime.max(1);
                        self.pmksa.insert(pmksa::PmkCacheEntry::new(
                            bss.config.ssid.clone(),
                            bss.bssid,
                            sta,
                            bss.config.security.mode,
                            pmk,
                            pmkid,
                            WifiMicAlg::AesCmac,
                            lifetime,
                            true,
                        ));
                    }
                }
                Err(e) => {
                    self.bss[index].sae_sessions.insert(sta, session);
                    log::warn!(
                        "SAE confirm from {} rejected: {e}",
                        format_mac(sta)
                    );
                    return self
                        .send_auth_response(index, sta, 2, 15, &[])
                        .await;
                }
            }
        }
        let mut reply = Vec::new();
        reply.extend_from_slice(&1u16.to_le_bytes());
        reply.extend_from_slice(&session.ap_confirm);
        self.bss[index].sae_sessions.insert(sta, session);
        log::debug!("sending SAE confirm response to {}", format_mac(sta));
        self.send_auth_response(index, sta, 2, 0, &reply).await
    }

    async fn handle_assoc(
        &mut self,
        index: usize,
        sta: [u8; 6],
        subtype: u16,
        raw: &[u8],
    ) -> Result<(), ApError> {
        let reassoc = subtype == STYPE_REASSOC_REQ;
        let Some(request) = mlme::AssocRequest::parse(raw, reassoc) else {
            return Ok(());
        };
        if let Some(frame) = self.bss[index]
            .stations
            .get(&sta)
            .and_then(|station| assoc_response_replay(station, raw))
        {
            let if_index = self.bss[index].if_index;
            let freq = self.bss[index].freq;
            log::debug!(
                "{}: replayed association response to {}",
                self.bss[index].iface,
                format_mac(sta)
            );
            nl::send_frame(&mut self.handle, if_index, freq, frame).await?;
            return Ok(());
        }
        let capability = request.capability;
        let listen_interval = request.listen_interval;
        let assoc_ies = request.ies;
        let station_phy = station_phy_capabilities(
            self.bss[index].config.wmm_enabled,
            assoc_ies,
        );
        let resp_subtype = if reassoc {
            STYPE_REASSOC_RESP
        } else {
            STYPE_ASSOC_RESP
        };
        let policy = mlme::AssocPolicy {
            acl_allowed: self.bss[index].acl.allows(sta),
            station_count: self.bss[index].stations.len(),
            station_present: self.bss[index].stations.contains_key(&sta),
            max_num_sta: self.bss[index].config.max_num_sta,
            max_listen_interval: self.bss[index].config.max_listen_interval,
            require_ht: self.bss[index].require_ht,
            require_vht: self.bss[index].require_vht,
            require_he: self.bss[index].require_he,
            require_eht: self.bss[index].require_eht,
        };
        if let Err(reject) = mlme::check_assoc(policy, &request, &station_phy) {
            let (status, reason) = match reject {
                mlme::AssocReject::ListenInterval => (
                    WLAN_STATUS_ASSOC_DENIED_LISTEN_INT_TOO_LARGE,
                    format!(
                        "listen interval {listen_interval} > {}",
                        policy.max_listen_interval
                    ),
                ),
                mlme::AssocReject::Ht => {
                    (WLAN_STATUS_ASSOC_DENIED_NO_HT, "HT is required".into())
                }
                mlme::AssocReject::Vht => {
                    (WLAN_STATUS_ASSOC_DENIED_NO_VHT, "VHT is required".into())
                }
                mlme::AssocReject::He => {
                    (WLAN_STATUS_ASSOC_DENIED_NO_HE, "HE is required".into())
                }
                mlme::AssocReject::Eht => {
                    (WLAN_STATUS_ASSOC_DENIED_NO_EHT, "EHT is required".into())
                }
                mlme::AssocReject::Acl => {
                    self.bss[index].acl_rejections += 1;
                    (1, "MAC policy".into())
                }
                mlme::AssocReject::Capacity => {
                    self.bss[index].max_num_sta_rejections += 1;
                    (
                        WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA,
                        format!("{} stations", policy.station_count),
                    )
                }
            };
            log::warn!(
                "{}: rejecting association from {}: {reason} (status={status})",
                self.bss[index].iface,
                format_mac(sta)
            );
            let bss = &self.bss[index];
            send_assoc_response(
                &mut self.handle,
                bss,
                sta,
                resp_subtype,
                capability,
                0,
                status,
                &[],
            )
            .await?;
            return Ok(());
        }
        let Some(aid) = self.bss[index].aid(sta) else {
            self.bss[index].max_num_sta_rejections += 1;
            let bss = &self.bss[index];
            send_assoc_response(
                &mut self.handle,
                bss,
                sta,
                resp_subtype,
                capability,
                0,
                WLAN_STATUS_AP_UNABLE_TO_HANDLE_NEW_STA,
                &[],
            )
            .await?;
            return Ok(());
        };
        let peer = match validate_peer_security(&self.bss[index], assoc_ies) {
            Ok(peer) => peer,
            Err(status) => {
                log::warn!(
                    "{}: rejecting association from {}: security policy \
                     violation (status={status})",
                    self.bss[index].iface,
                    format_mac(sta)
                );
                let bss = &self.bss[index];
                send_assoc_response(
                    &mut self.handle,
                    bss,
                    sta,
                    resp_subtype,
                    capability,
                    aid,
                    status,
                    &[],
                )
                .await?;
                return Ok(());
            }
        };
        // A new (re)association supersedes any SA Query in flight.
        self.bss[index].sa_queries.remove(sta);
        if reassoc
            && let Some(session) = self.bss[index].ft_sessions.remove(&sta)
        {
            return self
                .handle_ft_reassoc(
                    index,
                    sta,
                    capability,
                    listen_interval,
                    aid,
                    assoc_ies,
                    session,
                    peer,
                )
                .await;
        }
        let mut psk_auth = self.bss[index].psk_auth.clone();
        if let Some(auth) = psk_auth.as_mut() {
            auth.group = self.bss[index].group.clone();
        }
        let mode = self.bss[index].config.security.mode;
        let open = mode == ApSecurityMode::Open;
        if matches!(
            mode,
            ApSecurityMode::Wpa2Psk | ApSecurityMode::Wpa2PskSha256
        ) && let Some(psk_file) = &self.bss[index].psk_file
        {
            if let Some(pmk) = psk_file.lookup(sta) {
                psk_auth = wpa::PskAuth::from_pmk(
                    &self.bss[index].config,
                    pmk,
                    &self.bss[index].group,
                );
            } else if psk_auth.is_none() {
                log::warn!(
                    "{}: rejecting association from {}: no per-station PSK",
                    self.bss[index].iface,
                    format_mac(sta)
                );
                let bss = &self.bss[index];
                send_assoc_response(
                    &mut self.handle,
                    bss,
                    sta,
                    resp_subtype,
                    capability,
                    aid,
                    1,
                    &[],
                )
                .await?;
                return Ok(());
            }
        }
        let requested_pmkid = assoc_pmkid(assoc_ies);
        let mut cached_pmk = None;
        if matches!(
            mode,
            ApSecurityMode::Sae
                | ApSecurityMode::FtSae
                | ApSecurityMode::Wpa2Psk
                | ApSecurityMode::Wpa2PskSha256
        ) {
            let bssid = self.bss[index].bssid;
            let ssid = self.bss[index].config.ssid.clone();
            let okc = self.bss[index].config.security.okc;
            let expected_pmk = psk_auth.as_ref().map(|auth| auth.pmk);
            match self.pmksa.lookup(
                &ssid,
                bssid,
                sta,
                mode,
                requested_pmkid,
                okc,
                expected_pmk,
            ) {
                Some(hit) => {
                    let (cached, okc_hit) = match hit {
                        pmksa::PmkCacheHit::Exact(entry) => (entry, false),
                        pmksa::PmkCacheHit::Okc(entry) => (entry, true),
                    };
                    self.bss[index].pmksa_hits += 1;
                    if okc_hit {
                        self.bss[index].okc_hits += 1;
                    }
                    cached_pmk = Some(cached.pmk);
                    psk_auth = match mode {
                        ApSecurityMode::Sae => Some(wpa::PskAuth::from_parts(
                            &self.bss[index].config,
                            cached.pmk,
                            WifiMicAlg::AesCmac,
                            0,
                            true,
                            &self.bss[index].group,
                        )),
                        ApSecurityMode::Wpa2Psk
                        | ApSecurityMode::Wpa2PskSha256 => {
                            Some(wpa::PskAuth::from_parts(
                                &self.bss[index].config,
                                cached.pmk,
                                cached.mic_alg,
                                if mode == ApSecurityMode::Wpa2Psk {
                                    2
                                } else {
                                    3
                                },
                                self.bss[index].config.security.pmf
                                    != crate::config::ApPmf::Disabled,
                                &self.bss[index].group,
                            ))
                        }
                        _ => psk_auth,
                    };
                }
                None if requested_pmkid.is_some()
                    && !matches!(mode, ApSecurityMode::FtSae) =>
                {
                    self.bss[index].pmksa_misses += 1;
                    let bss = &self.bss[index];
                    send_assoc_response(
                        &mut self.handle,
                        bss,
                        sta,
                        resp_subtype,
                        capability,
                        aid,
                        53,
                        &[],
                    )
                    .await?;
                    return Ok(());
                }
                None => {}
            }
        }
        let mut security_ies = Vec::new();
        if psk_auth.is_none()
            && matches!(mode, ApSecurityMode::FtPsk | ApSecurityMode::FtSae)
            && let Some((_, mdid)) = self.ft_config(index)
        {
            let xxkey = match mode {
                ApSecurityMode::FtPsk => self.bss[index]
                    .psk_file
                    .as_ref()
                    .and_then(|file| file.lookup(sta))
                    .or_else(|| {
                        wpa::psk_pmk(
                            &self.bss[index].config.security,
                            &self.bss[index].config.ssid,
                        )
                    }),
                ApSecurityMode::FtSae => cached_pmk,
                _ => None,
            };
            if let Some(xxkey) = xxkey {
                let r0kh_id = self.ft_r0kh_id(index);
                let bssid = self.bss[index].bssid;
                let pmk_r0 = derive_pmk_r0(
                    &xxkey,
                    &self.bss[index].config.ssid,
                    mdid,
                    &r0kh_id,
                    sta,
                );
                let pmk_r1 = derive_pmk_r1(&pmk_r0, bssid, sta);
                self.ft_pmk_r0.insert(
                    sta,
                    FtPmkR0 {
                        ssid: self.bss[index].config.ssid.clone(),
                        mdid,
                        r0kh_id: r0kh_id.clone(),
                        pmk: pmk_r0,
                    },
                );
                let (mic_alg, desc) = match mode {
                    ApSecurityMode::FtPsk => (WifiMicAlg::AesCmac, 3),
                    _ => (WifiMicAlg::AesCmac, 0),
                };
                let mut auth = wpa::PskAuth::from_ft(
                    &self.bss[index].config,
                    pmk_r1,
                    mic_alg,
                    desc,
                    &self.bss[index].group,
                );
                let ftie = ftie_element(
                    &[0u8; 16],
                    &[0u8; 32],
                    &[0u8; 32],
                    &r0kh_id,
                    &bssid,
                    &[],
                );
                auth.ft_ftie = ftie.clone();
                psk_auth = Some(auth);
                security_ies = ft_assoc_ies(
                    ies::rsne(&self.bss[index].config),
                    build_mdie(mdid, 1),
                    ftie,
                );
            }
        }
        if psk_auth.is_none()
            && self.bss[index].config.security.mode == ApSecurityMode::Owe
        {
            let Some(dh_data) = find_owe_dh_element(assoc_ies) else {
                log::warn!(
                    "OWE association from {} has no DH element",
                    format_mac(sta)
                );
                let bss = &self.bss[index];
                send_assoc_response(
                    &mut self.handle,
                    bss,
                    sta,
                    resp_subtype,
                    capability,
                    aid,
                    1,
                    &[],
                )
                .await?;
                return Ok(());
            };
            let mut owe = WifiOweAuth::new();
            let ap_element = owe.build_dh_element();
            if let Err(e) = owe.process_sta_dh_element(dh_data) {
                log::warn!(
                    "OWE DH exchange with {} failed: {e}",
                    format_mac(sta)
                );
                let bss = &self.bss[index];
                send_assoc_response(
                    &mut self.handle,
                    bss,
                    sta,
                    resp_subtype,
                    capability,
                    aid,
                    1,
                    &[],
                )
                .await?;
                return Ok(());
            }
            if let Some(pmk) = owe.pmk() {
                psk_auth = Some(wpa::PskAuth::from_parts(
                    &self.bss[index].config,
                    pmk,
                    WifiMicAlg::HmacSha256,
                    0,
                    true,
                    &self.bss[index].group,
                ));
                security_ies = ap_element;
            }
        }
        let mut eap_server = None;
        if psk_auth.is_none()
            && matches!(
                self.bss[index].config.security.mode,
                ApSecurityMode::Wpa2Eap | ApSecurityMode::Wpa3Eap
            )
        {
            let Some(eap_config) = self.bss[index].eap_config.as_ref() else {
                log::warn!(
                    "dropping association from {}: no EAP server configured",
                    format_mac(sta)
                );
                let bss = &self.bss[index];
                send_assoc_response(
                    &mut self.handle,
                    bss,
                    sta,
                    resp_subtype,
                    capability,
                    aid,
                    1,
                    &[],
                )
                .await?;
                return Ok(());
            };
            match eap_config.new_method() {
                Ok(method) => {
                    eap_server =
                        Some(EapServer::new(method, eap_config.identities()));
                }
                Err(e) => {
                    log::warn!(
                        "failed to start EAP for {}: {e}",
                        format_mac(sta)
                    );
                    let bss = &self.bss[index];
                    send_assoc_response(
                        &mut self.handle,
                        bss,
                        sta,
                        resp_subtype,
                        capability,
                        aid,
                        1,
                        &[],
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
        if psk_auth.is_none() && eap_server.is_none() && !open {
            log::warn!(
                "dropping association from {}: security mode {:?} is not \
                 implemented yet",
                format_mac(sta),
                self.bss[index].config.security.mode
            );
            let bss = &self.bss[index];
            send_assoc_response(
                &mut self.handle,
                bss,
                sta,
                resp_subtype,
                capability,
                aid,
                1,
                &[],
            )
            .await?;
            return Ok(());
        }
        if let Some(auth) = psk_auth.as_mut() {
            auth.configure_peer(
                peer.mfp,
                self.bss[index].config.security.ocv && peer.ocv,
                self.bss[index].freq,
            );
        }
        // The RSNE belongs after rates and RM capabilities in every secured
        // BSS. The FT branch already built the RSNE/MDIE/FTIE sequence;
        // OWE's DH element follows the RSNE.
        if !open
            && !matches!(mode, ApSecurityMode::FtPsk | ApSecurityMode::FtSae)
        {
            let mut secured =
                ies::rsne(&self.bss[index].config).unwrap_or_default();
            secured.extend_from_slice(&security_ies);
            security_ies = secured;
        }
        security_ies = ies::association_tail(
            &self.bss[index].config,
            &security_ies,
            &self.bss[index].phy_ies,
        );
        let if_index = self.bss[index].if_index;
        let bssid = self.bss[index].bssid;
        let freq = self.bss[index].freq;
        let mfp = peer.mfp;
        let authorized = open;
        if let Err(e) = nl::add_station(
            &mut self.handle,
            if_index,
            sta,
            aid,
            capability,
            listen_interval,
            &self.bss[index].rates,
            true,
            authorized,
            mfp,
            &station_phy,
        )
        .await
        {
            log::warn!(
                "failed to add station {} on {}: {e}",
                format_mac(sta),
                self.bss[index].iface
            );
            let bss = &self.bss[index];
            send_assoc_response(
                &mut self.handle,
                bss,
                sta,
                resp_subtype,
                capability,
                aid,
                1,
                &[],
            )
            .await?;
            return Ok(());
        }
        let body = ies::assoc_resp_body(
            ies::capability_info(
                &self.bss[index].config.security,
                self.bss[index].legacy_band,
            ),
            0,
            aid,
            &self.bss[index].rates,
            &security_ies,
        );
        let mut frame = ies::mgmt_header(resp_subtype, sta, bssid, bssid);
        frame.extend_from_slice(&body);
        nl::send_frame(&mut self.handle, if_index, freq, frame.clone()).await?;

        let (wpa_state, station_auth) = if let Some(auth) = psk_auth {
            let handshake = wpa::StaHandshake::new(&auth, bssid, sta)?;
            let msg1 = handshake.msg1.clone();
            if let Some(socket) = &self.bss[index].eapol {
                socket.send(sta, &msg1)?;
            }
            (Some(handshake), Some(auth))
        } else {
            (None, None)
        };
        self.bss[index].stations.insert(
            sta,
            Station {
                aid,
                wpa: wpa_state,
                auth: station_auth,
                eap: eap_server,
                ptk: None,
                eapol_replay: 0,
                ptk_rekey: None,
                group_rekey: None,
                last_assoc_request: raw.to_vec(),
                last_assoc_response: frame,
                peer_mfp: peer.mfp,
                peer_ocv: peer.ocv,
            },
        );
        let identity = self.bss[index]
            .stations
            .get_mut(&sta)
            .and_then(|station| station.eap.as_mut())
            .map(EapServer::start);
        if let Some(identity) = identity
            && let Some(socket) = &self.bss[index].eapol
        {
            socket.send(sta, &EapolEapFrame::build(&identity))?;
        }
        self.bss[index].schedule_inactivity_check();
        log::info!(
            "{}: station {} associated (AID {})",
            self.bss[index].iface,
            format_mac(sta),
            aid
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_ft_reassoc(
        &mut self,
        index: usize,
        sta: [u8; 6],
        capability: u16,
        listen_interval: u16,
        aid: u16,
        assoc_ies: &[u8],
        session: FtSession,
        peer: mlme::PeerSecurity,
    ) -> Result<(), ApError> {
        let previous_replay = self
            .bss
            .iter()
            .find_map(|bss| bss.stations.get(&sta))
            .map(|station| station.eapol_replay)
            .unwrap_or(2);
        let bssid = self.bss[index].bssid;
        let Some(rsne_pos) = find_ie_pos(assoc_ies, ELEMENT_ID_RSN) else {
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        };
        let rsne = ie_at(assoc_ies, rsne_pos).to_vec();
        let Some(mdie_pos) = find_ie_pos(assoc_ies, ELEMENT_ID_MDIE) else {
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        };
        let mdie = ie_at(assoc_ies, mdie_pos).to_vec();
        let Some(ftie_pos) = find_ie_pos(assoc_ies, ELEMENT_ID_FTIE) else {
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        };
        let ftie_elem = ie_at(assoc_ies, ftie_pos).to_vec();
        let Some(ftie) = parse_ftie(&ftie_elem[2..]) else {
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        };
        if !mlme::ft_mdie_matches(&mdie, session.mdid) {
            log::warn!(
                "FT reassoc from {}: mobility domain mismatch",
                format_mac(sta)
            );
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        }
        if !mlme::ft_key_holders_match(&ftie, bssid, &session.r0kh_id) {
            log::warn!(
                "FT reassoc from {}: invalid key holder",
                format_mac(sta)
            );
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        }
        let mut ftie_zmic = ftie_elem.clone();
        if ftie_zmic.len() >= 4 + 16 {
            ftie_zmic[4..20].fill(0);
        }
        let mut mic_data = rsne.clone();
        mic_data.extend_from_slice(&mdie);
        mic_data.extend_from_slice(&ftie_zmic);
        if let Some(pos) = find_ie_pos(assoc_ies, ELEMENT_ID_RSN_EXT) {
            mic_data.extend_from_slice(ie_at(assoc_ies, pos));
        }
        let pairwise_key_len =
            self.bss[index].config.security.pairwise_cipher.key_len() as usize;
        let ptk = wpa::derive_ptk(
            &[0u8; 32],
            Some(&session.pmk_r1),
            bssid,
            sta,
            &session.anonce,
            &session.snonce,
            WifiMicAlg::AesCmac,
            pairwise_key_len,
        );
        let kck: [u8; 16] = ptk[..16].try_into().unwrap();
        let expected =
            ft_mic(&kck, sta, bssid, 5, &mic_data, WifiMicAlg::AesCmac)?;
        if expected != ftie.mic {
            log::warn!("FT reassoc from {}: MIC mismatch", format_mac(sta));
            return self
                .send_ft_reassoc_failure(index, sta, capability, aid)
                .await;
        }
        let Some(mut auth) = wpa::PskAuth::from_ft(
            &self.bss[index].config,
            session.pmk_r1.clone(),
            WifiMicAlg::AesCmac,
            if self.bss[index].config.security.mode == ApSecurityMode::FtPsk {
                3
            } else {
                0
            },
            &self.bss[index].group,
        )
        .into() else {
            unreachable!()
        };
        auth.configure_peer(
            peer.mfp,
            self.bss[index].config.security.ocv && peer.ocv,
            self.bss[index].freq,
        );
        let kek: [u8; 16] = ptk[16..32].try_into().unwrap();
        let mut key_subelems = Vec::new();
        let wrapped_gtk =
            aes_key_wrap(&kek, &auth.group.gtk).unwrap_or_default();
        let mut gtk =
            vec![auth.group.gtk_index & 0x03, 0, auth.group.gtk.len() as u8];
        gtk.extend_from_slice(&[0u8; 8]);
        gtk.extend_from_slice(&wrapped_gtk);
        key_subelems.push({
            let mut sub = vec![2, gtk.len() as u8];
            sub.extend_from_slice(&gtk);
            sub
        });
        let wrapped_igtk =
            aes_key_wrap(&kek, &auth.group.igtk).unwrap_or_default();
        let mut igtk = vec![auth.group.igtk_index, 0];
        igtk.extend_from_slice(&[0u8; 6]);
        igtk.push(auth.group.igtk.len() as u8);
        igtk.extend_from_slice(&wrapped_igtk);
        key_subelems.push({
            let mut sub = vec![4, igtk.len() as u8];
            sub.extend_from_slice(&igtk);
            sub
        });
        if self.bss[index].config.security.beacon_prot {
            let wrapped_bigtk =
                aes_key_wrap(&kek, &auth.group.bigtk).unwrap_or_default();
            let mut bigtk = vec![auth.group.bigtk_index, 0];
            bigtk.extend_from_slice(&[0u8; 6]);
            bigtk.push(auth.group.bigtk.len() as u8);
            bigtk.extend_from_slice(&wrapped_bigtk);
            key_subelems.push({
                let mut sub = vec![6, bigtk.len() as u8];
                sub.extend_from_slice(&bigtk);
                sub
            });
        }
        if let Some(oci) = auth.oci.filter(|_| auth.ocv) {
            key_subelems.push({
                let mut sub = vec![5, 3];
                sub.extend_from_slice(&oci_bytes(oci));
                sub
            });
        }
        let mut resp_rsne = ies::rsne_with_pmkid(
            &self.bss[index].config,
            Some(session.pmk_r1.name),
        )
        .unwrap_or_default();
        let resp_mdie = build_mdie(session.mdid, 1);
        let mut resp_ftie = ftie_element(
            &[0u8; 16],
            &session.anonce,
            &session.snonce,
            &session.r0kh_id,
            &bssid,
            &key_subelems,
        );
        let mut resp_mic_data = resp_rsne.clone();
        resp_mic_data.extend_from_slice(&resp_mdie);
        resp_mic_data.extend_from_slice(&resp_ftie);
        resp_mic_data.extend_from_slice(&ies::rsnxe(&self.bss[index].config));
        let resp_mic =
            ft_mic(&kck, sta, bssid, 6, &resp_mic_data, WifiMicAlg::AesCmac)?;
        resp_ftie[4..20].copy_from_slice(&resp_mic);
        auth.ft_ftie = resp_ftie.clone();
        extra_ies_append(&mut resp_rsne, &resp_mdie, &resp_ftie);
        let response_ies = ies::association_tail(
            &self.bss[index].config,
            &resp_rsne,
            &self.bss[index].phy_ies,
        );
        let if_index = self.bss[index].if_index;
        let station_phy = station_phy_capabilities(
            self.bss[index].config.wmm_enabled,
            assoc_ies,
        );
        nl::add_station(
            &mut self.handle,
            if_index,
            sta,
            aid,
            capability,
            listen_interval,
            &self.bss[index].rates,
            true,
            true,
            true,
            &station_phy,
        )
        .await?;
        let pairwise_cipher =
            cipher_suite(self.bss[index].config.security.pairwise_cipher);
        let group_cipher =
            cipher_suite(self.bss[index].config.security.group_cipher);
        nl::install_ptk(
            &mut self.handle,
            if_index,
            sta,
            &ptk[32..],
            pairwise_cipher,
        )
        .await?;
        nl::install_gtk(
            &mut self.handle,
            if_index,
            &auth.group.gtk,
            auth.group.gtk_index,
            group_cipher,
        )
        .await?;
        let mgmt_cipher =
            cipher_suite(self.bss[index].config.security.group_mgmt_cipher);
        nl::install_igtk(
            &mut self.handle,
            if_index,
            &auth.group.igtk,
            auth.group.igtk_index,
            mgmt_cipher,
        )
        .await?;
        if self.bss[index].config.security.beacon_prot {
            nl::install_bigtk(
                &mut self.handle,
                if_index,
                &auth.group.bigtk,
                auth.group.bigtk_index,
                mgmt_cipher,
            )
            .await?;
        }
        let body = ies::assoc_resp_body(
            ies::capability_info(
                &self.bss[index].config.security,
                self.bss[index].legacy_band,
            ),
            0,
            aid,
            &self.bss[index].rates,
            &response_ies,
        );
        let mut frame = ies::mgmt_header(STYPE_REASSOC_RESP, sta, bssid, bssid);
        frame.extend_from_slice(&body);
        let freq = self.bss[index].freq;
        nl::send_frame(&mut self.handle, if_index, freq, frame).await?;
        self.bss[index].stations.insert(
            sta,
            Station {
                aid,
                wpa: None,
                auth: Some(auth),
                eap: None,
                ptk: Some(ptk.to_vec()),
                eapol_replay: previous_replay,
                ptk_rekey: None,
                group_rekey: None,
                last_assoc_request: Vec::new(),
                last_assoc_response: Vec::new(),
                peer_mfp: peer.mfp,
                peer_ocv: peer.ocv,
            },
        );
        self.schedule_ptk_rekey(index, sta);
        self.bss[index].schedule_inactivity_check();
        log::info!(
            "{}: station {} FT-reassociated (AID {})",
            self.bss[index].iface,
            format_mac(sta),
            aid
        );
        Ok(())
    }

    async fn send_ft_reassoc_failure(
        &mut self,
        index: usize,
        sta: [u8; 6],
        capability: u16,
        _aid: u16,
    ) -> Result<(), ApError> {
        let bssid = self.bss[index].bssid;
        let body = ies::assoc_resp_body(capability, 1, 0, &[], &[]);
        let mut frame = ies::mgmt_header(STYPE_REASSOC_RESP, sta, bssid, bssid);
        frame.extend_from_slice(&body);
        let if_index = self.bss[index].if_index;
        let freq = self.bss[index].freq;
        nl::send_frame(&mut self.handle, if_index, freq, frame).await
    }

    async fn handle_eapol(&mut self, frame: EapolFrame) -> Result<(), ApError> {
        log::debug!(
            "EAPOL event if={} src={:02x?} len={}",
            frame.if_index,
            frame.src,
            frame.payload.len()
        );
        let Some(index) =
            self.bss.iter().position(|b| b.if_index == frame.if_index)
        else {
            return Ok(());
        };
        let sta = frame.src;
        let pdu = match crate::eapol::parse_pdu(&frame.payload) {
            Ok(pdu) => pdu,
            Err(e) => {
                log::warn!(
                    "ignored invalid EAPOL frame from {} (version {}): {e}",
                    format_mac(sta),
                    frame.payload.first().copied().unwrap_or_default()
                );
                return Ok(());
            }
        };
        log::trace!(
            "validated EAPOL v{} type {:?} body_len={}",
            pdu.version,
            pdu.packet_type,
            pdu.body.len()
        );
        if pdu.packet_type == EapolPacketType::Eap {
            let eap = match crate::eapol::parse_eap(&frame.payload) {
                Ok(eap) => eap,
                Err(e) => {
                    log::warn!(
                        "ignored malformed EAP packet from {} ({} bytes): {e}",
                        format_mac(sta),
                        pdu.body.len()
                    );
                    return Ok(());
                }
            };
            return self.handle_eap_response(index, sta, &eap).await;
        }
        let Some(auth) = self.bss[index]
            .stations
            .get(&sta)
            .and_then(|station| station.auth.clone())
        else {
            return Ok(());
        };
        let Some(key) = wpa::parse_key_frame(&frame.payload) else {
            return Ok(());
        };
        let if_index = self.bss[index].if_index;
        let bssid = self.bss[index].bssid;
        if wpa::is_msg2(&key) {
            let (msg3, tk, ptk, keys_installed, replay, rekeying) = {
                let Some(station) = self.bss[index].stations.get_mut(&sta)
                else {
                    return Ok(());
                };
                let rekeying = station.ptk_rekey.is_some();
                let Some(state) = station.wpa.as_mut() else {
                    return Ok(());
                };
                let msg3 =
                    match wpa::process_msg2(&auth, state, bssid, sta, &key) {
                        Ok(msg3) => msg3,
                        Err(e) => {
                            log::warn!(
                                "4-way Message 2 from {} rejected: {e}",
                                format_mac(sta)
                            );
                            return Ok(());
                        }
                    };
                (
                    msg3,
                    state.tk(),
                    state.ptk.clone(),
                    state.keys_installed,
                    state.replay,
                    rekeying,
                )
            };
            // Send Message 3 before installing the PTK: installing the
            // pairwise key first would make mac80211 encrypt the EAPOL
            // frame, and the supplicant's raw control-port socket cannot
            // decrypt it.
            if let Some(socket) = &self.bss[index].eapol {
                socket.send(sta, &msg3)?;
            }
            if !keys_installed {
                if let Some(tk) = tk {
                    if !rekeying {
                        nl::install_ptk(
                            &mut self.handle,
                            if_index,
                            sta,
                            &tk,
                            cipher_suite(
                                self.bss[index].config.security.pairwise_cipher,
                            ),
                        )
                        .await?;
                    }
                    nl::install_gtk(
                        &mut self.handle,
                        if_index,
                        &auth.group.gtk,
                        auth.group.gtk_index,
                        cipher_suite(
                            self.bss[index].config.security.group_cipher,
                        ),
                    )
                    .await?;
                    if auth.mfp {
                        let mgmt_cipher = cipher_suite(
                            self.bss[index].config.security.group_mgmt_cipher,
                        );
                        nl::install_igtk(
                            &mut self.handle,
                            if_index,
                            &auth.group.igtk,
                            auth.group.igtk_index,
                            mgmt_cipher,
                        )
                        .await?;
                        if self.bss[index].config.security.beacon_prot {
                            nl::install_bigtk(
                                &mut self.handle,
                                if_index,
                                &auth.group.bigtk,
                                auth.group.bigtk_index,
                                mgmt_cipher,
                            )
                            .await?;
                        }
                    }
                }
                if let Some(station) = self.bss[index].stations.get_mut(&sta)
                    && let Some(state) = station.wpa.as_mut()
                    && !rekeying
                {
                    state.keys_installed = true;
                }
            }
            if let Some(station) = self.bss[index].stations.get_mut(&sta) {
                station.ptk = ptk;
                station.eapol_replay = replay;
                if let Some(pending) = station.ptk_rekey.as_mut()
                    && !pending.awaiting_msg4
                {
                    pending.awaiting_msg4 = true;
                    pending.deadline = tokio::time::Instant::now()
                        + std::time::Duration::from_secs(2);
                }
            }
        } else if wpa::is_msg4(&key) {
            log::info!(
                "{}: station {} sent 4-way Message 4",
                self.bss[index].iface,
                format_mac(sta)
            );
            let (authorized, rekeyed, tk) = {
                let Some(station) = self.bss[index].stations.get_mut(&sta)
                else {
                    return Ok(());
                };
                let Some(state) = station.wpa.as_mut() else {
                    return Ok(());
                };
                let tk = state.tk();
                match wpa::process_msg4(&auth, state, &key) {
                    Ok(authorized) => (
                        authorized,
                        station
                            .ptk_rekey
                            .as_ref()
                            .is_some_and(|pending| pending.awaiting_msg4),
                        tk,
                    ),
                    Err(e) => {
                        log::warn!(
                            "4-way Message 4 from {} rejected: {e}",
                            format_mac(sta)
                        );
                        return Ok(());
                    }
                }
            };
            if authorized {
                let mode = self.bss[index].config.security.mode;
                if rekeyed && let Some(tk) = tk {
                    nl::install_ptk(
                        &mut self.handle,
                        if_index,
                        sta,
                        &tk,
                        cipher_suite(
                            self.bss[index].config.security.pairwise_cipher,
                        ),
                    )
                    .await?;
                    if let Some(station) =
                        self.bss[index].stations.get_mut(&sta)
                        && let Some(state) = station.wpa.as_mut()
                    {
                        state.keys_installed = true;
                    }
                }
                nl::set_station_authorized(&mut self.handle, if_index, sta)
                    .await?;
                log::info!(
                    "{}: station {} authorized",
                    self.bss[index].iface,
                    format_mac(sta)
                );
                if rekeyed {
                    self.bss[index].ptk_rekeys += 1;
                    if let Some(station) =
                        self.bss[index].stations.get_mut(&sta)
                    {
                        station.ptk_rekey = None;
                    }
                    log::info!(
                        "{}: station {} completed PTK rekey",
                        self.bss[index].iface,
                        format_mac(sta)
                    );
                } else if matches!(
                    mode,
                    ApSecurityMode::Wpa2Psk | ApSecurityMode::Wpa2PskSha256
                ) && self.bss[index]
                    .config
                    .security
                    .pmksa_cache_lifetime
                    > 0
                {
                    let bssid = self.bss[index].bssid;
                    let pmkid = match mode {
                        ApSecurityMode::Wpa2Psk => {
                            shuli_core::pmkid_sha1(&auth.pmk, &bssid, &sta)
                        }
                        ApSecurityMode::Wpa2PskSha256 => {
                            shuli_core::pmkid_sha256(&auth.pmk, &bssid, &sta)
                        }
                        _ => unreachable!(),
                    };
                    let bss = &self.bss[index];
                    self.pmksa.insert(pmksa::PmkCacheEntry::new(
                        bss.config.ssid.clone(),
                        bssid,
                        sta,
                        mode,
                        auth.pmk,
                        pmkid,
                        auth.mic_alg,
                        bss.config.security.pmksa_cache_lifetime,
                        false,
                    ));
                }
                self.schedule_ptk_rekey(index, sta);
            }
        } else if wpa::is_group_msg2(&key) {
            let Some((ptk, replay)) =
                self.bss[index].stations.get(&sta).and_then(|station| {
                    station.group_rekey.as_ref().and_then(|pending| {
                        station
                            .ptk
                            .as_ref()
                            .map(|ptk| (ptk.clone(), pending.replay))
                    })
                })
            else {
                return Ok(());
            };
            if let Err(e) = wpa::process_group_msg2(&auth, &ptk, replay, &key) {
                log::warn!(
                    "Group Message 2 from {} rejected: {e}",
                    format_mac(sta)
                );
                return Ok(());
            }
            if let Some(station) = self.bss[index].stations.get_mut(&sta) {
                station.group_rekey = None;
            }
            self.bss[index].group_rekeys += 1;
            log::info!(
                "{}: station {} completed group-key rekey",
                self.bss[index].iface,
                format_mac(sta)
            );
        }
        Ok(())
    }

    async fn handle_eap_response(
        &mut self,
        index: usize,
        sta: [u8; 6],
        packet: &EapPacket,
    ) -> Result<(), ApError> {
        let Some(server) = self.bss[index]
            .stations
            .get_mut(&sta)
            .and_then(|station| station.eap.as_mut())
        else {
            log::debug!(
                "EAP frame from {} without an active authenticator",
                format_mac(sta)
            );
            return Ok(());
        };
        let action = match server.handle_packet(packet) {
            Ok(action) => action,
            Err(e) => {
                log::warn!("EAP error for {}: {e}", format_mac(sta));
                return Ok(());
            }
        };
        let msk = server.msk();
        let iface = self.bss[index].iface.clone();
        match action {
            EapServerAction::Respond(pdu) => {
                if let Some(socket) = &self.bss[index].eapol {
                    socket.send(sta, &EapolEapFrame::build(&pdu))?;
                }
            }
            EapServerAction::Failure(pdu) => {
                if let Some(socket) = &self.bss[index].eapol {
                    socket.send(sta, &EapolEapFrame::build(&pdu))?;
                }
                if let Some(station) = self.bss[index].stations.get_mut(&sta) {
                    station.eap = None;
                }
                log::warn!(
                    "{}: EAP authentication failed for {}",
                    iface,
                    format_mac(sta)
                );
            }
            EapServerAction::Success(pdu) => {
                let Some(msk) = msk else {
                    log::warn!(
                        "{}: EAP success without an MSK for {}",
                        iface,
                        format_mac(sta)
                    );
                    return Ok(());
                };
                let mode = self.bss[index].config.security.mode;
                let (mic_alg, desc_version, mfp) = match mode {
                    ApSecurityMode::Wpa2Eap => (
                        WifiMicAlg::HmacSha1,
                        2,
                        self.bss[index].config.security.pmf
                            != crate::config::ApPmf::Disabled,
                    ),
                    ApSecurityMode::Wpa3Eap => (WifiMicAlg::AesCmac, 3, true),
                    _ => {
                        log::warn!("{}: EAP success on a non-EAP BSS", iface);
                        return Ok(());
                    }
                };
                let mut pmk = [0u8; 32];
                pmk.copy_from_slice(&msk[..32]);
                let (peer_mfp, peer_ocv) = self.bss[index]
                    .stations
                    .get(&sta)
                    .map(|station| (station.peer_mfp, station.peer_ocv))
                    .unwrap_or((mfp, false));
                let mut auth = wpa::PskAuth::from_parts(
                    &self.bss[index].config,
                    pmk,
                    mic_alg,
                    desc_version,
                    peer_mfp,
                    &self.bss[index].group,
                );
                auth.configure_peer(
                    peer_mfp,
                    self.bss[index].config.security.ocv && peer_ocv,
                    self.bss[index].freq,
                );
                let bssid = self.bss[index].bssid;
                let handshake = wpa::StaHandshake::new(&auth, bssid, sta)?;
                let msg1 = handshake.msg1.clone();
                let Some(station) = self.bss[index].stations.get_mut(&sta)
                else {
                    return Ok(());
                };
                station.eap = None;
                station.auth = Some(auth);
                station.wpa = Some(handshake);
                if let Some(socket) = &self.bss[index].eapol {
                    socket.send(sta, &EapolEapFrame::build(&pdu))?;
                    socket.send(sta, &msg1)?;
                }
                log::info!(
                    "{}: EAP success for {} - starting 4-way handshake",
                    iface,
                    format_mac(sta)
                );
            }
            EapServerAction::Wait => {}
            _ => {}
        }
        Ok(())
    }

    async fn send_sa_query(&mut self, mac: [u8; 6]) -> ApControlResponse {
        let Some(index) =
            self.bss.iter().position(|b| b.stations.contains_key(&mac))
        else {
            return err("unknown station");
        };
        let mut txid = [0u8; 2];
        getrandom::fill(&mut txid).expect("RNG");
        let txid = u16::from_le_bytes(txid);
        let bss = &self.bss[index];
        let frame = sa_query_frame(mac, bss.bssid, txid);
        let (if_index, freq) = (bss.if_index, bss.freq);
        if let Err(e) =
            nl::send_frame(&mut self.handle, if_index, freq, frame).await
        {
            return err(&e.to_string());
        }
        self.bss[index].sa_queries.start(
            mac,
            txid,
            tokio::time::Instant::now(),
        );
        ok("sa query started")
    }

    async fn expire_sa_queries(&mut self) {
        let now = tokio::time::Instant::now();
        let due: Vec<(usize, SaQueryDue)> = self
            .bss
            .iter()
            .enumerate()
            .flat_map(|(index, bss)| {
                bss.sa_queries
                    .due(now)
                    .into_iter()
                    .map(move |due| (index, due))
            })
            .collect();
        for (index, due) in due {
            match due {
                SaQueryDue::Retry(mac) => {
                    let mut txid = [0u8; 2];
                    getrandom::fill(&mut txid).expect("RNG");
                    let txid = u16::from_le_bytes(txid);
                    let bss = &self.bss[index];
                    let frame = sa_query_frame(mac, bss.bssid, txid);
                    let (if_index, freq) = (bss.if_index, bss.freq);
                    if let Err(e) =
                        nl::send_frame(&mut self.handle, if_index, freq, frame)
                            .await
                    {
                        log::warn!(
                            "{}: failed to retry SA Query to {}: {e}",
                            self.bss[index].iface,
                            format_mac(mac)
                        );
                    }
                    if self.bss[index].sa_queries.retry(mac, txid, now) {
                        log::debug!("retried SA Query to {}", format_mac(mac));
                    }
                }
                SaQueryDue::Expire(mac) => {
                    if self.bss[index].sa_queries.remove(mac) {
                        log::warn!(
                            "SA Query to {} timed out; disassociating",
                            format_mac(mac)
                        );
                        self.disassociate(mac, 6).await;
                    }
                }
            }
        }
    }

    fn schedule_ptk_rekey(&mut self, index: usize, mac: [u8; 6]) {
        let seconds = self.bss[index].config.wpa_ptk_rekey;
        if seconds == 0 {
            return;
        }
        let iface = self.bss[index].iface.clone();
        if let Some(station) = self.bss[index].stations.get_mut(&mac)
            && station.auth.is_some()
            && station.ptk.is_some()
        {
            log::info!(
                "{}: scheduling PTK rekey for {} in {seconds}s",
                iface,
                format_mac(mac)
            );
            station.ptk_rekey = Some(PtkRekeyPending {
                deadline: tokio::time::Instant::now()
                    + std::time::Duration::from_secs(seconds.into()),
                attempts: 0,
                awaiting_msg4: false,
            });
        }
    }

    async fn run_rekey_timers(&mut self) {
        self.pmksa.remove_expired();
        let now = tokio::time::Instant::now();
        let group_due: Vec<usize> = self
            .bss
            .iter()
            .enumerate()
            .filter_map(|(index, bss)| {
                (bss.running
                    && bss
                        .group_rekey_at
                        .is_some_and(|deadline| deadline <= now)
                    && !bss.stations.values().any(station_blocks_group_rekey))
                .then_some(index)
            })
            .collect();
        for index in group_due {
            if let Err(e) = self.start_group_rekey(index).await {
                log::warn!(
                    "{}: failed to start group-key rekey: {e}",
                    self.bss[index].iface
                );
                self.bss[index].group_rekey_at = Some(
                    tokio::time::Instant::now()
                        + std::time::Duration::from_secs(5),
                );
            }
        }

        let ptk_due: Vec<(usize, [u8; 6])> = self
            .bss
            .iter()
            .enumerate()
            .flat_map(|(index, bss)| {
                bss.stations.iter().filter_map(move |(mac, station)| {
                    station
                        .ptk_rekey
                        .as_ref()
                        .is_some_and(|pending| pending.deadline <= now)
                        .then_some((index, *mac))
                })
            })
            .collect();
        for (index, mac) in ptk_due {
            self.retry_ptk_rekey(index, mac).await;
        }

        let group_retries: Vec<(usize, [u8; 6])> = self
            .bss
            .iter()
            .enumerate()
            .flat_map(|(index, bss)| {
                bss.stations.iter().filter_map(move |(mac, station)| {
                    station
                        .group_rekey
                        .as_ref()
                        .is_some_and(|pending| pending.deadline <= now)
                        .then_some((index, *mac))
                })
            })
            .collect();
        for (index, mac) in group_retries {
            self.retry_group_rekey(index, mac).await;
        }
    }

    async fn start_group_rekey(&mut self, index: usize) -> Result<(), ApError> {
        let security = self.bss[index].config.security.clone();
        let next = self.bss[index].group.rotate(&security);
        let if_index = self.bss[index].if_index;
        nl::install_gtk(
            &mut self.handle,
            if_index,
            &next.gtk,
            next.gtk_index,
            cipher_suite(security.group_cipher),
        )
        .await?;
        let mfp = security.pmf == crate::config::ApPmf::Required
            || self.bss[index]
                .stations
                .values()
                .any(|station| station.auth.as_ref().is_some_and(|a| a.mfp));
        if mfp {
            let mgmt_cipher = cipher_suite(security.group_mgmt_cipher);
            nl::install_igtk(
                &mut self.handle,
                if_index,
                &next.igtk,
                next.igtk_index,
                mgmt_cipher,
            )
            .await?;
            if security.beacon_prot {
                nl::install_bigtk(
                    &mut self.handle,
                    if_index,
                    &next.bigtk,
                    next.bigtk_index,
                    mgmt_cipher,
                )
                .await?;
            }
        }
        self.bss[index].group = next.clone();
        if let Some(psk_auth) = self.bss[index].psk_auth.as_mut() {
            psk_auth.group = next.clone();
        }
        self.bss[index].group_rekey_at = if security.mode
            == ApSecurityMode::Open
            || self.bss[index].config.wpa_group_rekey == 0
        {
            None
        } else {
            Some(
                tokio::time::Instant::now()
                    + std::time::Duration::from_secs(
                        self.bss[index].config.wpa_group_rekey.into(),
                    ),
            )
        };

        let now = tokio::time::Instant::now();
        let mut messages = Vec::new();
        let iface = self.bss[index].iface.clone();
        for (mac, station) in &mut self.bss[index].stations {
            let Some(auth) = station.auth.as_mut() else {
                continue;
            };
            let Some(ptk) = station.ptk.as_ref() else {
                continue;
            };
            auth.group = next.clone();
            station.eapol_replay =
                station.eapol_replay.saturating_add(1).max(3);
            match wpa::build_group_msg1(auth, ptk, station.eapol_replay) {
                Ok(message) => {
                    station.group_rekey = Some(GroupRekeyPending {
                        replay: station.eapol_replay,
                        message: message.clone(),
                        deadline: now + std::time::Duration::from_secs(2),
                        attempts: 1,
                    });
                    messages.push((*mac, message));
                }
                Err(e) => log::warn!(
                    "{}: failed to build group rekey for {}: {e}",
                    iface,
                    format_mac(*mac)
                ),
            }
        }
        for (mac, message) in messages {
            if let Some(socket) = &self.bss[index].eapol {
                socket.send(mac, &message)?;
            }
        }
        log::info!(
            "{}: started group-key rekey (GTK {}, IGTK {})",
            self.bss[index].iface,
            next.gtk_index,
            next.igtk_index
        );
        Ok(())
    }

    async fn retry_group_rekey(&mut self, index: usize, mac: [u8; 6]) {
        let mut timeout = false;
        let mut message = None;
        if let Some(station) = self.bss[index].stations.get_mut(&mac)
            && let Some(pending) = station.group_rekey.as_mut()
        {
            if pending.attempts >= 4 {
                timeout = true;
            } else {
                pending.attempts += 1;
                pending.deadline = tokio::time::Instant::now()
                    + std::time::Duration::from_secs(2);
                message = Some(pending.message.clone());
            }
        }
        if timeout {
            log::warn!(
                "{}: group-key rekey timed out for {}",
                self.bss[index].iface,
                format_mac(mac)
            );
            let _ = self.disassociate(mac, 14).await;
        } else if let Some(message) = message
            && let Some(socket) = &self.bss[index].eapol
            && let Err(e) = socket.send(mac, &message)
        {
            log::warn!(
                "{}: failed to retransmit group rekey to {}: {e}",
                self.bss[index].iface,
                format_mac(mac)
            );
        }
    }

    async fn retry_ptk_rekey(&mut self, index: usize, mac: [u8; 6]) {
        let mut timeout = false;
        let mut message = None;
        let bssid = self.bss[index].bssid;
        let iface = self.bss[index].iface.clone();
        if let Some(station) = self.bss[index].stations.get_mut(&mac)
            && let Some(pending) = station.ptk_rekey.as_mut()
        {
            if pending.awaiting_msg4 || pending.attempts >= 4 {
                timeout = true;
            } else if pending.attempts == 0 {
                if let Some(auth) = station.auth.clone() {
                    let replay = station.eapol_replay.saturating_add(1);
                    match wpa::StaHandshake::new_with_replay(
                        &auth, bssid, mac, replay,
                    ) {
                        Ok(handshake) => {
                            log::info!(
                                "{}: starting PTK rekey for {} (replay \
                                 {replay})",
                                iface,
                                format_mac(mac)
                            );
                            message = Some(handshake.msg1.clone());
                            station.wpa = Some(handshake);
                            pending.attempts = 1;
                            pending.deadline = tokio::time::Instant::now()
                                + std::time::Duration::from_secs(2);
                        }
                        Err(e) => {
                            log::warn!(
                                "{}: failed to start PTK rekey for {}: {e}",
                                iface,
                                format_mac(mac)
                            );
                            timeout = true;
                        }
                    }
                } else {
                    timeout = true;
                }
            } else if let Some(handshake) = station.wpa.as_mut() {
                pending.attempts += 1;
                pending.deadline = tokio::time::Instant::now()
                    + std::time::Duration::from_secs(2);
                message = Some(handshake.msg1.clone());
            }
        }
        if timeout {
            log::warn!(
                "{}: PTK rekey timed out for {}",
                self.bss[index].iface,
                format_mac(mac)
            );
            let _ = self.disassociate(mac, 15).await;
        } else if let Some(message) = message
            && let Some(socket) = &self.bss[index].eapol
            && let Err(e) = socket.send(mac, &message)
        {
            log::warn!(
                "{}: failed to retransmit PTK rekey to {}: {e}",
                self.bss[index].iface,
                format_mac(mac)
            );
        }
    }

    async fn expire_inactive_stations(&mut self) {
        let now = tokio::time::Instant::now();
        let targets: Vec<(usize, u16)> = self
            .bss
            .iter()
            .enumerate()
            .filter_map(|(index, bss)| {
                (bss.running
                    && !bss.inactivity_timer_supported
                    && bss.config.ap_max_inactivity > 0
                    && !bss.stations.is_empty()
                    && bss
                        .inactivity_check_at
                        .is_some_and(|deadline| deadline <= now))
                .then_some((index, bss.config.ap_max_inactivity))
            })
            .collect();
        for (index, timeout_secs) in targets {
            let if_index = self.bss[index].if_index;
            let known: HashSet<[u8; 6]> =
                self.bss[index].stations.keys().copied().collect();
            let mut kernel = HashSet::new();
            let mut dump = self.handle.station().dump(if_index).execute().await;
            let mut expired: Vec<[u8; 6]> = Vec::new();
            let mut next_check: Option<tokio::time::Instant> = None;
            let mut dump_complete = true;
            let timeout_ms = u32::from(timeout_secs).saturating_mul(1000);
            loop {
                match dump.try_next().await {
                    Ok(Some(msg)) => {
                        let Some(mac) = station_mac(&msg.payload) else {
                            continue;
                        };
                        kernel.insert(mac);
                        if let Some((_, inactive_ms)) =
                            station_inactive_time(&msg.payload)
                        {
                            if mlme::inactivity_expired(
                                inactive_ms,
                                timeout_secs,
                            ) {
                                expired.push(mac);
                            } else {
                                // The kernel clock is already past some of
                                // the inactivity interval. Recheck only when
                                // the remaining time has elapsed instead of
                                // polling the station dump every second.
                                let remaining_ms = timeout_ms
                                    .saturating_sub(inactive_ms)
                                    .max(1000);
                                let deadline = now
                                    + std::time::Duration::from_millis(
                                        remaining_ms.into(),
                                    );
                                next_check = earliest_deadline(
                                    next_check,
                                    Some(deadline),
                                );
                            }
                        } else {
                            // Some drivers omit the inactive-time attribute.
                            // Fall back to the configured deadline.
                            let deadline = now
                                + std::time::Duration::from_secs(
                                    timeout_secs.into(),
                                );
                            next_check =
                                earliest_deadline(next_check, Some(deadline));
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        dump_complete = false;
                        log::debug!(
                            "failed to poll inactive stations on ifindex \
                             {if_index}: {e}"
                        );
                        break;
                    }
                }
            }
            for mac in expired {
                log::info!(
                    "station {} exceeded ap_max_inactivity={} seconds",
                    format_mac(mac),
                    timeout_secs
                );
                let response = self.disassociate(mac, 4).await;
                if !response.ok {
                    log::debug!(
                        "failed to disassociate inactive station {}: {}",
                        format_mac(mac),
                        response.message
                    );
                }
            }
            if dump_complete {
                for mac in known.difference(&kernel) {
                    log::info!(
                        "{}: station {} disappeared from the kernel",
                        self.bss[index].iface,
                        format_mac(*mac)
                    );
                    self.bss[index].remove_station(*mac);
                }
            }
            let bss = &mut self.bss[index];
            bss.inactivity_check_at = if bss.stations.is_empty() {
                None
            } else if dump_complete {
                next_check.or_else(|| {
                    Some(
                        now + std::time::Duration::from_secs(
                            timeout_secs.into(),
                        ),
                    )
                })
            } else {
                Some(now + std::time::Duration::from_secs(5))
            };
        }
    }

    async fn handle_control(
        &mut self,
        request: ApControlRequest,
    ) -> ApControlResponse {
        match request {
            ApControlRequest::Status => {
                let mut lines = Vec::new();
                for bss in &self.bss {
                    lines.push(format!(
                        "{} ssid={} bssid={} ch={} running={} stations={} \
                         group_rekeys={} ptk_rekeys={} pmksa_entries={} \
                         pmksa_hits={} okc_hits={} pmksa_misses={} \
                         acl_rejections={} max_num_sta_rejections={}",
                        bss.iface,
                        bss.config.ssid,
                        format_mac(bss.bssid),
                        bss.channel,
                        bss.running,
                        bss.stations.len(),
                        bss.group_rekeys,
                        bss.ptk_rekeys,
                        self.pmksa.len(),
                        bss.pmksa_hits,
                        bss.okc_hits,
                        bss.pmksa_misses,
                        bss.acl_rejections,
                        bss.max_num_sta_rejections,
                    ));
                }
                ok(&lines.join("; "))
            }
            ApControlRequest::Stop => ok("stopping"),
            ApControlRequest::Disable(target) => {
                let indices = self.target_indices(target.as_deref());
                if indices.is_empty() {
                    return err("no matching BSS");
                }
                let mut matched = Vec::new();
                let mut io = NetlinkApIo {
                    handle: &mut self.handle,
                };
                for index in indices {
                    let bss = &mut self.bss[index];
                    if bss.running
                        && let Err(e) = stop_bss(&mut io, bss).await
                    {
                        return err(&e.to_string());
                    }
                    matched.push(self.bss[index].iface.clone());
                }
                ok(&matched.join(","))
            }
            ApControlRequest::Enable(target) => {
                let indices = self.target_indices(target.as_deref());
                if indices.is_empty() {
                    return err("no matching BSS");
                }
                let mut matched = Vec::new();
                let mut io = NetlinkApIo {
                    handle: &mut self.handle,
                };
                for index in indices {
                    let bss = &mut self.bss[index];
                    if !bss.running
                        && let Err(e) = start_bss(&mut io, bss).await
                    {
                        return err(&e.to_string());
                    }
                    matched.push(self.bss[index].iface.clone());
                }
                ok(&matched.join(","))
            }
            ApControlRequest::Disassociate { mac, reason } => {
                self.disassociate(mac, reason).await
            }
            ApControlRequest::PmksaFlush(target) => {
                let indices = self.target_indices(target.as_deref());
                if indices.is_empty() {
                    return err("no matching BSS");
                }
                let ssids: Vec<String> = indices
                    .iter()
                    .map(|index| self.bss[*index].config.ssid.clone())
                    .collect();
                self.ft_pmk_r0
                    .retain(|_, cached| !ssids.contains(&cached.ssid));
                self.pmksa.remove_ssids(&ssids);
                for index in indices {
                    self.bss[index].sae_sessions.clear();
                }
                ok("pmksa cache flushed")
            }
            ApControlRequest::SaQuery(mac) => self.send_sa_query(mac).await,
            ApControlRequest::BssTmReq { mac, args } => {
                self.send_btm_request(mac, &args).await
            }
        }
    }

    fn target_indices(&self, target: Option<&str>) -> Vec<usize> {
        self.bss
            .iter()
            .enumerate()
            .filter(|(_, bss)| target.is_none_or(|t| bss.target_matches(t)))
            .map(|(index, _)| index)
            .collect()
    }

    async fn disassociate(
        &mut self,
        mac: [u8; 6],
        reason: u16,
    ) -> ApControlResponse {
        let Some(index) =
            self.bss.iter().position(|b| b.stations.contains_key(&mac))
        else {
            return err("unknown station");
        };
        let bss = &self.bss[index];
        let mut frame = ies::mgmt_header(0x00c0, mac, bss.bssid, bss.bssid);
        frame.extend_from_slice(&reason.to_le_bytes());
        let (if_index, freq) = (bss.if_index, bss.freq);
        if let Err(e) =
            nl::send_frame(&mut self.handle, if_index, freq, frame).await
        {
            return err(&e.to_string());
        }
        let _ = nl::delete_station(&mut self.handle, if_index, mac).await;
        self.bss[index].remove_station(mac);
        ok("disassociated")
    }
}
/// First PMKID from the RSNE of an association request, if any.
fn assoc_pmkid(assoc_ies: &[u8]) -> Option<[u8; 16]> {
    let rsne = find_ie(assoc_ies, ELEMENT_ID_RSN)?;
    rsne_first_pmkid(rsne)
}

/// Interface index of an `NL80211_CMD_FRAME` event, so broadcast probe
/// requests can be attributed to the BSS that received them.
fn frame_ifindex(msg: &NetlinkMessage<RawGenlMessage>) -> Option<u32> {
    let NetlinkPayload::InnerMessage(raw) = &msg.payload else {
        return None;
    };
    let genl = raw.parse_into_genlmsg::<Nl80211Message>().ok()?;
    if genl.payload.cmd != Nl80211Command::Frame {
        return None;
    }
    genl.payload.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::IfIndex(index) => Some(*index),
        _ => None,
    })
}

fn shutdown_signal(kind: SignalKind, name: &str) -> Option<Signal> {
    match tokio::signal::unix::signal(kind) {
        Ok(signal) => Some(signal),
        Err(e) => {
            log::warn!("failed to register {name} handler: {e}");
            None
        }
    }
}

async fn recv_signal(signal: &mut Option<Signal>) {
    match signal {
        Some(signal) => {
            signal.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

fn assoc_response_replay(station: &Station, request: &[u8]) -> Option<Vec<u8>> {
    // Once EAP or the 4-way handshake has started, the stored response
    // belongs to that session. Replacing the authenticator on an
    // association retransmission would restart EAP and duplicate the TLS
    // flights already exchanged with the station.
    let handshake_in_progress = station.eap.is_some()
        || station
            .wpa
            .as_ref()
            .is_some_and(|handshake| !handshake.authorized);
    (!station.last_assoc_response.is_empty()
        && (handshake_in_progress
            || assoc_request_matches(&station.last_assoc_request, request)))
    .then(|| station.last_assoc_response.clone())
}

/// Compare association requests while ignoring the 802.11 sequence-control
/// field. A retransmitted association request can be submitted with a fresh
/// sequence number, so a byte-for-byte comparison misses the retransmission.
fn assoc_request_matches(stored: &[u8], request: &[u8]) -> bool {
    const SEQ_CTRL: std::ops::Range<usize> = 22..24;
    stored.len() == request.len()
        && stored.len() >= SEQ_CTRL.end
        && stored[..SEQ_CTRL.start] == request[..SEQ_CTRL.start]
        && stored[SEQ_CTRL.end..] == request[SEQ_CTRL.end..]
}

fn sae_commit_replay(
    session: &SaeSession,
    payload: &[u8],
) -> Option<(u16, Vec<u8>)> {
    (!session.confirmed
        && session.peer_commit.as_deref() == Some(payload)
        && session.commit_response.is_some())
    .then(|| {
        (
            session.commit_status,
            session.commit_response.clone().unwrap_or_default(),
        )
    })
}

fn remember_sae_commit(
    session: &mut SaeSession,
    payload: &[u8],
    status: u16,
    response: &[u8],
) {
    session.peer_commit = Some(payload.to_vec());
    session.commit_response = Some(response.to_vec());
    session.commit_status = status;
}

fn build_sae_challenge(
    session: &mut SaeSession,
    h2e: bool,
    group: u16,
) -> Vec<u8> {
    let mut token = vec![0u8; 16];
    getrandom::fill(&mut token).expect("RNG");
    let mut reply = Vec::new();
    reply.extend_from_slice(&group.to_le_bytes());
    if h2e {
        reply.push(255);
        reply.push((1 + token.len()) as u8);
        reply.push(93);
        reply.extend_from_slice(&token);
    } else {
        reply.extend_from_slice(&token);
    }
    session.challenged = true;
    session.token = token;
    session.h2e = h2e;
    reply
}

/// Split a SAE commit payload into (scalar, element, trailing elements),
/// validating an anti-clogging token when the exchange was challenged.
#[allow(clippy::too_many_arguments)]
fn sae_commit_body<'a>(
    payload: &'a [u8],
    scalar_len: usize,
    element_len: usize,
    h2e: bool,
    challenged: bool,
    token: &[u8],
) -> Option<(&'a [u8], &'a [u8], &'a [u8])> {
    let offset = if challenged && !h2e {
        2 + token.len()
    } else {
        2
    };
    if payload.len() < offset + scalar_len + element_len {
        return None;
    }
    let elements = &payload[offset + scalar_len + element_len..];
    if challenged && h2e && !sae_h2e_token_matches(elements, token) {
        return None;
    }
    if challenged && !h2e && (token.is_empty() || payload[2..offset] != *token)
    {
        return None;
    }
    Some((
        &payload[offset..offset + scalar_len],
        &payload[offset + scalar_len..offset + scalar_len + element_len],
        elements,
    ))
}

/// Whether the commit's extended elements contain the anti-clogging
/// token container (element 255, extension 93) with `expected`.
fn sae_h2e_token_matches(elements: &[u8], expected: &[u8]) -> bool {
    let mut offset = 0;
    while offset + 2 <= elements.len() {
        let id = elements[offset];
        let len = elements[offset + 1] as usize;
        if len == 0 || offset + 2 + len > elements.len() {
            return false;
        }
        if id == 255 && len >= 2 && elements[offset + 2] == 93 {
            return elements[offset + 3..offset + 2 + len] == *expected;
        }
        offset += 2 + len;
    }
    false
}

fn ftie_element(
    mic: &[u8; 16],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    r0kh_id: &[u8],
    bssid: &[u8; 6],
    key_subelems: &[Vec<u8>],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(0);
    body.push(key_subelems.len() as u8);
    body.extend_from_slice(mic);
    body.extend_from_slice(anonce);
    body.extend_from_slice(snonce);
    body.push(1); // R1KH-ID
    body.push(6);
    body.extend_from_slice(bssid);
    body.push(3); // R0KH-ID
    body.push(r0kh_id.len() as u8);
    body.extend_from_slice(r0kh_id);
    for subelem in key_subelems {
        body.extend_from_slice(subelem);
    }
    ies::ie(ELEMENT_ID_FTIE, &body)
}

fn extra_ies_append(out: &mut Vec<u8>, mdie: &[u8], ftie: &[u8]) {
    let mut extra = Vec::new();
    extra.extend_from_slice(mdie);
    extra.extend_from_slice(ftie);
    out.extend_from_slice(&extra);
}

/// IEs appended to an FT (re)association response after the mandatory
/// supported-rates elements. IEEE 802.11 and hostapd place the RSNE
/// before the mobility-domain and FT elements.
fn ft_assoc_ies(
    rsne: Option<Vec<u8>>,
    mdie: Vec<u8>,
    ftie: Vec<u8>,
) -> Vec<u8> {
    let mut out = rsne.unwrap_or_default();
    out.extend_from_slice(&mdie);
    out.extend_from_slice(&ftie);
    out
}

fn parse_mac_text(value: &str) -> Result<[u8; 6], ApError> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return Err(ApError::new(
            ApErrorKind::InvalidConfig,
            format!("invalid MAC address {value}"),
        ));
    }
    let mut mac = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(part, 16).map_err(|e| {
            ApError::new(
                ApErrorKind::InvalidConfig,
                format!("invalid MAC address {value}: {e}"),
            )
        })?;
    }
    Ok(mac)
}

fn sa_query_frame(mac: [u8; 6], bssid: [u8; 6], txid: u16) -> Vec<u8> {
    let body = [8u8, 0u8, txid.to_le_bytes()[0], txid.to_le_bytes()[1]];
    ies::action_frame(mac, bssid, &body)
}

fn ok(message: &str) -> ApControlResponse {
    ApControlResponse {
        ok: true,
        message: message.to_string(),
    }
}

fn err(message: &str) -> ApControlResponse {
    ApControlResponse {
        ok: false,
        message: message.to_string(),
    }
}

fn build_eap_config(
    bss: &ApBssConfig,
) -> Result<Option<BssEapConfig>, ApError> {
    if !matches!(
        bss.security.mode,
        ApSecurityMode::Wpa2Eap | ApSecurityMode::Wpa3Eap
    ) {
        return Ok(None);
    }
    let Some(eap) = bss.security.eap.as_ref() else {
        return Err(ApError::new(
            ApErrorKind::InvalidConfig,
            format!("SSID {} uses an EAP AKM without an eap section", bss.ssid),
        ));
    };
    match eap.method {
        ApEapMethod::Tls => {
            let users = match &eap.users {
                Some(path) => {
                    let text = std::fs::read_to_string(path).map_err(|e| {
                        ApError::new(
                            ApErrorKind::InvalidConfig,
                            format!("read EAP user file {path}: {e}"),
                        )
                    })?;
                    Some(parse_eap_users(&text))
                }
                None => None,
            };
            let config = EapTlsServerConfig::from_files(
                std::path::Path::new(&eap.ca_cert),
                std::path::Path::new(&eap.server_cert),
                std::path::Path::new(&eap.private_key),
                users,
            )?;
            Ok(Some(BssEapConfig::Tls(config)))
        }
        ApEapMethod::Mschapv2 => {
            let path = eap.users.as_deref().ok_or_else(|| {
                ApError::new(
                    ApErrorKind::InvalidConfig,
                    format!("SSID {} EAP-MSCHAPv2 needs a user file", bss.ssid),
                )
            })?;
            let text = std::fs::read_to_string(path).map_err(|e| {
                ApError::new(
                    ApErrorKind::InvalidConfig,
                    format!("read EAP user file {path}: {e}"),
                )
            })?;
            let users = parse_eap_credentials(&text, "MSCHAPV2")?;
            if users.is_empty() {
                return Err(ApError::new(
                    ApErrorKind::InvalidConfig,
                    format!("EAP user file {path} has no MSCHAPV2 users"),
                ));
            }
            let users = users.into_iter().filter_map(|user| {
                user.password.map(|password| (user.identity, password))
            });
            Ok(Some(BssEapConfig::Mschapv2(
                EapMschapv2ServerConfig::from_users(users),
            )))
        }
        ApEapMethod::Md5 => {
            // MD5 has no keying material and is rejected during config
            // validation for WPA AKMs.
            let text = eap
                .users
                .as_deref()
                .map(std::fs::read_to_string)
                .transpose()
                .map_err(|e| {
                    ApError::new(
                        ApErrorKind::InvalidConfig,
                        format!("read EAP user file: {e}"),
                    )
                })?
                .unwrap_or_default();
            let users = parse_eap_credentials(&text, "MD5")?;
            let users = users.into_iter().filter_map(|user| {
                user.password.map(|password| (user.identity, password))
            });
            Ok(Some(BssEapConfig::Md5(EapMd5ServerConfig::from_users(
                users,
            ))))
        }
    }
}

async fn prepare_bsses(
    handle: &mut Nl80211Handle,
    mgmt_handle: &mut Nl80211Handle,
    radios: &[RadioRuntime],
    radio: &ApRadioConfig,
    radio_index: usize,
    bsses: &mut Vec<BssRuntime>,
    eapol_tx: &mpsc::UnboundedSender<EapolFrame>,
) -> Result<(), ApError> {
    let _ = radio_index;
    let rt = &radios[radio_index];
    for (bss_index, bss) in radio.bss.iter().enumerate() {
        let iface = bss.interface.clone().unwrap_or_else(|| {
            if bss_index == 0 {
                rt.iface.clone()
            } else {
                format!("{}_{}", rt.iface, bss_index + 1)
            }
        });
        let wants_bssid = bss.bssid;
        let exists = nl::interface_exists(&iface);
        log::debug!(
            "preparing BSS {} on {} (exists={exists})",
            bss.ssid,
            iface
        );
        let (if_index, bssid, created) = if exists {
            let if_index = nl::if_index(&iface)?;
            nl::set_link_up(&iface, false)?;
            set_interface_type_ap(handle, if_index).await.map_err(|e| {
                ApError::new(
                    e.kind,
                    format!("setting {iface} to AP mode: {}", e.msg),
                )
            })?;
            let bssid = match wants_bssid {
                Some(mac) => {
                    set_interface_mac(&iface, mac)?;
                    mac
                }
                None => nl::interface_mac(&iface)?,
            };
            (if_index, bssid, false)
        } else {
            // Let the kernel pick a MAC for a new interface.
            let bssid = wants_bssid.unwrap_or([0u8; 6]);
            if bssid == [0u8; 6] {
                create_interface_without_mac(handle, rt.wiphy, &iface).await?;
            } else {
                nl::create_interface(handle, rt.wiphy, &iface, bssid).await?;
            }
            let if_index = nl::if_index(&iface)?;
            let bssid = if bssid == [0u8; 6] {
                nl::interface_mac(&iface)?
            } else {
                bssid
            };
            (if_index, bssid, true)
        };
        if let Some(bridge) = bss.bridge.as_deref() {
            nl::attach_to_bridge(&iface, bridge).await?;
            log::debug!("attached {iface} to bridge {bridge}");
        }
        nl::set_link_up(&iface, true)?;
        log::debug!("registering management frames on {iface} ({if_index})");
        register_frames(mgmt_handle, if_index).await.map_err(|e| {
            ApError::new(
                e.kind,
                format!("registering frames on {iface}: {}", e.msg),
            )
        })?;
        let group = wpa::GroupKeys::new(&bss.security);
        let acl = acl::MacAcl::load(
            bss.macaddr_acl,
            bss.accept_mac_file.as_deref(),
            bss.deny_mac_file.as_deref(),
        )?;
        let psk_auth = wpa::PskAuth::from_bss(bss, group.clone());
        let psk_file = bss
            .security
            .wpa_psk_file
            .as_deref()
            .map(|path| wpa::PskFile::load(path, &bss.ssid))
            .transpose()?;
        let eap_config = build_eap_config(bss)?;
        let mut runtime_config = bss.clone();
        if runtime_config.wmm_uapsd && !rt.ap_uapsd_supported {
            log::warn!(
                "{} requests WMM U-APSD, but wiphy {} does not advertise AP \
                 U-APSD support; advertising WMM without U-APSD",
                runtime_config.ssid,
                rt.wiphy
            );
            runtime_config.wmm_uapsd = false;
        }
        let eapol = if bss.security.mode != ApSecurityMode::Open {
            let socket = RawEapol::open(if_index)?;
            socket.spawn_reader(eapol_tx.clone());
            Some(socket)
        } else {
            None
        };
        bsses.push(BssRuntime {
            config: runtime_config,
            radio: radio.clone(),
            wiphy: rt.wiphy,
            iface,
            if_index,
            bssid,
            freq: rt.freq,
            channel: rt.channel,
            beacon_interval: rt.beacon_interval,
            rates: rt.rates.clone(),
            basic_rates: rt.basic_rates.clone(),
            inactivity_timer_supported: rt.inactivity_timer_supported,
            inactivity_check_at: None,
            legacy_band: rt.legacy_band,
            country_ie: rt.country_ie.clone(),
            phy_ies: rt.phy_ies.clone(),
            require_ht: rt.require_ht,
            require_vht: rt.require_vht,
            require_he: rt.require_he,
            require_eht: rt.require_eht,
            radar: rt.radar,
            dfs_cac_time_ms: rt.dfs_cac_time_ms,
            created,
            running: false,
            next_aid: 1,
            stations: HashMap::new(),
            sae_sessions: HashMap::new(),
            sa_queries: SaQueryTracker::default(),
            ft_sessions: HashMap::new(),
            group,
            group_rekey_at: None,
            group_rekeys: 0,
            ptk_rekeys: 0,
            pmksa_hits: 0,
            okc_hits: 0,
            pmksa_misses: 0,
            acl_rejections: 0,
            max_num_sta_rejections: 0,
            acl,
            psk_auth,
            psk_file,
            eap_config,
            eapol,
        });
    }
    Ok(())
}
async fn create_interface_without_mac(
    handle: &mut Nl80211Handle,
    wiphy: u32,
    name: &str,
) -> Result<(), ApError> {
    use wl_nl80211::{Nl80211Iftype, Nl80211NewInterface};
    let attrs =
        Nl80211NewInterface::new(wiphy, Nl80211Iftype::Ap, name.to_string())
            .build();
    nl::drain(handle.interface().add(attrs).execute().await).await
}

async fn set_interface_type_ap(
    handle: &mut Nl80211Handle,
    if_index: u32,
) -> Result<(), ApError> {
    nl::drain(
        handle
            .interface()
            .set(vec![
                Nl80211Attr::IfIndex(if_index),
                Nl80211Attr::Iftype(wl_nl80211::Nl80211Iftype::Ap),
            ])
            .execute()
            .await,
    )
    .await
}

fn set_interface_mac(name: &str, mac: [u8; 6]) -> Result<(), ApError> {
    use std::ffi::CString;
    let cname = CString::new(name).map_err(|e| {
        ApError::new(
            ApErrorKind::InvalidConfig,
            format!("invalid interface name {name}: {e}"),
        )
    })?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(ApError::new(
            ApErrorKind::Io,
            format!("socket: {}", std::io::Error::last_os_error()),
        ));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            cname.as_ptr(),
            ifr.ifr_name.as_mut_ptr(),
            cname.as_bytes().len().min(ifr.ifr_name.len() - 1),
        );
        let addr = &mut ifr.ifr_ifru.ifru_hwaddr;
        addr.sa_family = libc::ARPHRD_ETHER;
        for (i, byte) in mac.iter().enumerate() {
            addr.sa_data[i] = *byte as i8;
        }
    }
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFHWADDR, &ifr) };
    unsafe { libc::close(fd) };
    if rc < 0 {
        return Err(ApError::new(
            ApErrorKind::Io,
            format!(
                "failed to set MAC of {name}: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

async fn register_frames(
    handle: &mut Nl80211Handle,
    if_index: u32,
) -> Result<(), ApError> {
    for subtype in [
        STYPE_ASSOC_REQ,
        STYPE_REASSOC_REQ,
        STYPE_DISASSOC,
        STYPE_AUTH,
        STYPE_DEAUTH,
        STYPE_PROBE_REQ,
        STYPE_ACTION,
    ] {
        nl::register_frame(handle, if_index, FRAME_TYPE_MGMT | subtype).await?;
    }
    Ok(())
}

fn cipher_suite(cipher: crate::config::ApCipher) -> Ieee80211CipherSuite {
    match cipher {
        crate::config::ApCipher::Ccmp128 => Ieee80211CipherSuite::Ccmp128,
        crate::config::ApCipher::Ccmp256 => Ieee80211CipherSuite::Ccmp256,
        crate::config::ApCipher::Gcmp128 => Ieee80211CipherSuite::Gcmp128,
        crate::config::ApCipher::Gcmp256 => Ieee80211CipherSuite::Gcmp256,
        crate::config::ApCipher::Tkip => Ieee80211CipherSuite::Tkip,
        crate::config::ApCipher::BipCmac128 => Ieee80211CipherSuite::BipCmac128,
        crate::config::ApCipher::BipCmac256 => Ieee80211CipherSuite::BipCmac256,
        crate::config::ApCipher::BipGmac128 => Ieee80211CipherSuite::BipGmac128,
        crate::config::ApCipher::BipGmac256 => Ieee80211CipherSuite::BipGmac256,
    }
}

fn akm_suite(mode: ApSecurityMode) -> Ieee80211AkmSuite {
    match mode {
        ApSecurityMode::Open => Ieee80211AkmSuite::Psk,
        ApSecurityMode::Wpa2Psk => Ieee80211AkmSuite::Psk,
        ApSecurityMode::Wpa2PskSha256 => Ieee80211AkmSuite::PskSha256,
        ApSecurityMode::Sae => Ieee80211AkmSuite::Sae,
        ApSecurityMode::Owe => Ieee80211AkmSuite::Owe,
        ApSecurityMode::Wpa2Eap => Ieee80211AkmSuite::Ieee8021x,
        ApSecurityMode::Wpa3Eap => Ieee80211AkmSuite::Ieee8021xSha256,
        ApSecurityMode::FtPsk => Ieee80211AkmSuite::FtPsk,
        ApSecurityMode::FtSae => Ieee80211AkmSuite::FtSae,
    }
}

/// Validate the station's RSNE against the AP's security policy and
/// return the negotiated PMF/OCV capabilities.
fn validate_peer_security(
    bss: &BssRuntime,
    ies: &[u8],
) -> Result<mlme::PeerSecurity, u16> {
    let security = &bss.config.security;
    if security.mode == ApSecurityMode::Open {
        return Ok(mlme::PeerSecurity::default());
    }
    let Some(mut peer) = mlme::peer_security(ies) else {
        return Err(1);
    };
    if !peer.akm_suites.contains(&akm_suite(security.mode))
        || !peer
            .pairwise_ciphers
            .contains(&cipher_suite(security.pairwise_cipher))
        || peer.group_cipher != Some(cipher_suite(security.group_cipher))
    {
        log::warn!(
            "{}: station RSNE does not select the configured AKM or ciphers",
            bss.iface
        );
        return Err(1);
    }
    let pmf_required = matches!(
        security.mode,
        ApSecurityMode::Sae
            | ApSecurityMode::Owe
            | ApSecurityMode::Wpa3Eap
            | ApSecurityMode::FtSae
    );
    let pmf_enabled = security.pmf != ApPmf::Disabled || pmf_required;
    if (security.pmf == ApPmf::Required || pmf_required) && !peer.mfp {
        log::warn!(
            "{}: association without management frame protection is not \
             allowed",
            bss.iface
        );
        return Err(WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION);
    }
    if pmf_enabled && peer.mfp {
        if peer.group_mgmt_cipher
            != Some(cipher_suite(security.group_mgmt_cipher))
        {
            log::warn!(
                "{}: station selected an unsupported group management cipher",
                bss.iface
            );
            return Err(WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION);
        }
        if security.pairwise_cipher == crate::config::ApCipher::Tkip
            || security.group_cipher == crate::config::ApCipher::Tkip
        {
            return Err(WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION);
        }
    }
    if security.ocv && peer.ocv && !peer.mfp {
        return Err(WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION);
    }
    // A PMF-disabled BSS must not install management keys even when a
    // station copied MFPC from another BSS (hostapd behaves the same).
    peer.mfp &= pmf_enabled;
    peer.ocv &= peer.mfp && security.ocv;
    Ok(peer)
}

fn start_ap_security_attrs(security: &ApSecurityConfig) -> Vec<Nl80211Attr> {
    if security.mode == ApSecurityMode::Open {
        return Vec::new();
    }
    vec![
        Nl80211Attr::ControlPort,
        Nl80211Attr::ControlPortEthertype(
            netlink_packet_core::EthernetProtocol::Pae,
        ),
        Nl80211Attr::WpaVersions(Nl80211WpaVersions::Wpa2),
        Nl80211Attr::AkmSuites(vec![akm_suite(security.mode)]),
        Nl80211Attr::CipherSuitesPairwise(vec![cipher_suite(
            security.pairwise_cipher,
        )]),
        Nl80211Attr::CipherSuiteGroup(cipher_suite(security.group_cipher)),
    ]
}

async fn start_bss(
    io: &mut impl ApIo,
    bss: &mut BssRuntime,
) -> Result<(), ApError> {
    let head = ies::beacon_head(
        bss.bssid,
        &bss.config,
        bss.channel,
        bss.beacon_interval,
        &bss.rates,
        bss.legacy_band,
    );
    let tail = ies::beacon_tail(
        &bss.config,
        &bss.rates,
        bss.legacy_band,
        bss.country_ie.as_deref(),
        &bss.phy_ies,
    );
    let response_ies = ies::management_ies(
        &bss.config,
        bss.channel,
        &bss.rates,
        bss.legacy_band,
        bss.country_ie.as_deref(),
        &bss.phy_ies,
    );
    let hidden = nl80211_hidden_ssid_mode(&bss.config);
    let ssid = Nl80211Ssid::new(&bss.config.ssid).map_err(|e| {
        ApError::new(
            ApErrorKind::InvalidConfig,
            format!("invalid SSID {:?}: {e}", bss.config.ssid),
        )
    })?;
    let mut attrs = Nl80211StartAp::new(bss.if_index)
        .frequency(bss.freq)
        .beacon_interval(bss.beacon_interval.into())
        .dtim_period(bss.config.dtim_period.into())
        .beacon_head(head)
        .beacon_tail(tail)
        .basic_rates(bss.basic_rates.clone())
        .ssid(ssid)
        .hidden_ssid(hidden)
        .privacy(bss.config.security.mode != ApSecurityMode::Open)
        .auth_type(Nl80211AuthType::OpenSystem)
        .ap_isolate(bss.config.ap_isolate)
        .ie_probe_resp(response_ies.clone())
        .ie_assoc_resp(response_ies);
    if let Some(timeout) = inactivity_timeout(&bss.config)
        .filter(|_| bss.inactivity_timer_supported)
    {
        attrs = attrs.inactivity_timeout(timeout);
    }
    for attr in start_ap_security_attrs(&bss.config.security) {
        attrs = attrs.replace(attr);
    }
    if let Some(channel_width) = bss.phy_ies.channel_width() {
        attrs = attrs.replace(Nl80211Attr::ChannelWidth(channel_width));
        if let Some(center) = bss.phy_ies.center_frequency_mhz() {
            attrs = attrs.replace(Nl80211Attr::CenterFreq1(center));
        }
    } else if let Some(channel_type) = bss.phy_ies.channel_type() {
        attrs = attrs.replace(Nl80211Attr::WiphyChannelType(channel_type));
    }
    let attrs = attrs.build();
    log::debug!(
        "starting AP on {} (ifindex {}, freq {})",
        bss.iface,
        bss.if_index,
        bss.freq
    );
    io.start_ap(bss.if_index, attrs).await.map_err(|e| {
        ApError::new(e.kind, format!("START_AP on {}: {}", bss.iface, e.msg))
    })?;
    if bss.config.security.mode != ApSecurityMode::Open {
        io.configure_group_keys(bss.if_index, &bss.config.security, &bss.group)
            .await?;
    }
    if let Some((policy, macs)) = bss.acl.kernel_acl()
        && let Err(e) = io.set_mac_acl(bss.if_index, policy, &macs).await
    {
        log::warn!(
            "{}: driver MAC ACL unavailable; userspace enforcement remains \
             active: {e}",
            bss.iface
        );
    }
    bss.running = true;
    bss.group_rekey_at = (bss.config.security.mode != ApSecurityMode::Open
        && bss.config.wpa_group_rekey > 0)
        .then(|| {
            tokio::time::Instant::now()
                + std::time::Duration::from_secs(
                    bss.config.wpa_group_rekey.into(),
                )
        });
    log::info!(
        "started BSS {} SSID {} BSSID {} on {} MHz (beacon {} TU, DTIM {})",
        bss.iface,
        bss.config.ssid,
        format_mac(bss.bssid),
        bss.freq,
        bss.beacon_interval,
        bss.config.dtim_period
    );
    Ok(())
}

fn should_answer_probe(bss: &ApBssConfig, requested_ssid: &[u8]) -> bool {
    let matched = requested_ssid == bss.ssid.as_bytes();
    if bss.hidden_ssid_mode() == ApIgnoreBroadcastSsid::Visible {
        requested_ssid.is_empty() || matched
    } else {
        matched
    }
}

fn station_phy_capabilities(
    wmm_enabled: bool,
    assoc_ies: &[u8],
) -> nl::StationPhyCapabilities {
    nl::StationPhyCapabilities {
        ht: find_ie(assoc_ies, phy::EID_HT_CAPABILITY)
            .filter(|capability| capability.len() >= 26)
            .map(<[u8]>::to_vec),
        vht: find_ie(assoc_ies, phy::EID_VHT_CAPABILITY)
            .filter(|capability| capability.len() >= 12)
            .map(<[u8]>::to_vec),
        he: find_extension_ie(assoc_ies, phy::EXT_ID_HE_CAPABILITY)
            .filter(|capability| capability.len() >= 17)
            .map(<[u8]>::to_vec),
        eht: find_extension_ie(assoc_ies, phy::EXT_ID_EHT_CAPABILITY)
            .filter(|capability| capability.len() >= 11)
            .map(<[u8]>::to_vec),
        wmm: wmm_enabled,
    }
}

fn find_extension_ie(ies: &[u8], extension_id: u8) -> Option<&[u8]> {
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let body = offset + 2;
        if body + len > ies.len() {
            return None;
        }
        if id == 255 && len >= 1 && ies[body] == extension_id {
            return Some(&ies[body + 1..body + len]);
        }
        offset = body + len;
    }
    None
}

fn inactivity_timeout(bss: &ApBssConfig) -> Option<u16> {
    (bss.ap_max_inactivity > 0).then_some(bss.ap_max_inactivity)
}

/// Station records in a `GET_STATION` dump use `NEW_STATION`.
fn station_mac(message: &Nl80211Message) -> Option<[u8; 6]> {
    if message.cmd != Nl80211Command::NewStation {
        return None;
    }
    message.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Mac(mac) => Some(*mac),
        _ => None,
    })
}

fn station_inactive_time(message: &Nl80211Message) -> Option<([u8; 6], u32)> {
    let mac = station_mac(message)?;
    let inactive_ms =
        message.attributes.iter().find_map(|attr| match attr {
            Nl80211Attr::StaInfo(info) => {
                info.iter().find_map(|info| match info {
                    Nl80211StaInfo::InactiveTime(ms) => Some(*ms),
                    _ => None,
                })
            }
            _ => None,
        })?;
    Some((mac, inactive_ms))
}

fn nl80211_hidden_ssid_mode(bss: &ApBssConfig) -> Nl80211HiddenSsid {
    match bss.hidden_ssid_mode() {
        ApIgnoreBroadcastSsid::Visible => Nl80211HiddenSsid::NotInUse,
        ApIgnoreBroadcastSsid::ZeroLength => Nl80211HiddenSsid::ZeroLen,
        ApIgnoreBroadcastSsid::ZeroContents => Nl80211HiddenSsid::ZeroContents,
    }
}

async fn stop_bss(
    io: &mut impl ApIo,
    bss: &mut BssRuntime,
) -> Result<(), ApError> {
    io.stop_ap(bss.if_index).await?;
    bss.running = false;
    bss.group_rekey_at = None;
    bss.inactivity_check_at = None;
    bss.next_aid = 1;
    bss.stations.clear();
    bss.sa_queries.clear();
    bss.sae_sessions.clear();
    bss.ft_sessions.clear();
    log::info!("stopped BSS {}", bss.iface);
    Ok(())
}
#[allow(clippy::too_many_arguments)]
async fn send_assoc_response(
    handle: &mut Nl80211Handle,
    bss: &BssRuntime,
    sta: [u8; 6],
    resp_subtype: u16,
    capability: u16,
    aid: u16,
    status: u16,
    extra_ies: &[u8],
) -> Result<(), ApError> {
    let mut body = Vec::new();
    body.extend_from_slice(&capability.to_le_bytes());
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    if status == 0 {
        body.extend_from_slice(&ies::supported_rates_ies(&bss.rates));
        body.extend_from_slice(extra_ies);
    }
    let mut frame = ies::mgmt_header(resp_subtype, sta, bss.bssid, bss.bssid);
    frame.extend_from_slice(&body);
    nl::send_frame(handle, bss.if_index, bss.freq, frame).await
}
fn bind_control_socket(path: &Path) -> Result<UnixListener, ApError> {
    let listener = UnixListener::bind(path).map_err(|e| {
        ApError::new(
            ApErrorKind::Io,
            format!("failed to bind {}: {e}", path.display()),
        )
    })?;
    // The control protocol can disassociate stations and flush PMKSAs.
    // Keep it private to the daemon's user instead of inheriting the
    // umask-derived group/world permissions.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| {
            ApError::new(
                ApErrorKind::Io,
                format!(
                    "failed to restrict permissions of {}: {e}",
                    path.display()
                ),
            )
        })?;
    Ok(listener)
}
async fn run_control_server(
    listener: UnixListener,
    control_tx: mpsc::UnboundedSender<ControlCall>,
) {
    loop {
        let Ok((stream, _addr)) = listener.accept().await else {
            continue;
        };
        let control_tx = control_tx.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_control_client(stream, control_tx).await {
                log::debug!("control client error: {e}");
            }
        });
    }
}

async fn handle_control_client(
    stream: UnixStream,
    control_tx: mpsc::UnboundedSender<ControlCall>,
) -> Result<(), ApError> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    loop {
        let line = match read_control_line(&mut reader).await? {
            None => return Ok(()),
            Some(Ok(line)) => line,
            Some(Err(ControlLineError::TooLong)) => {
                write_response(&mut write, &err("control command too long"))
                    .await?;
                return Ok(());
            }
            Some(Err(ControlLineError::InvalidUtf8)) => {
                write_response(
                    &mut write,
                    &err("control command is not valid UTF-8"),
                )
                .await?;
                return Ok(());
            }
        };
        let request = match ApControlRequest::parse(&line) {
            Ok(request) => request,
            Err(e) => {
                let response = err(&e.to_string());
                write_response(&mut write, &response).await?;
                continue;
            }
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if control_tx.send((request, reply_tx)).is_err() {
            let response = err("daemon is shutting down");
            write_response(&mut write, &response).await?;
            return Ok(());
        }
        let response = reply_rx
            .await
            .unwrap_or_else(|_| err("daemon did not answer"));
        write_response(&mut write, &response).await?;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlLineError {
    TooLong,
    InvalidUtf8,
}

/// Read one bounded, UTF-8 control line without retaining the newline.
async fn read_control_line(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
) -> Result<Option<Result<String, ControlLineError>>, ApError> {
    let mut line = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .map_err(|e| ApError::new(ApErrorKind::Io, e.to_string()))?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            return Ok(Some(finish_control_line(&mut line)));
        }
        if let Some(newline) = available.iter().position(|byte| *byte == b'\n')
        {
            if line.len() + newline > MAX_CONTROL_LINE {
                return Ok(Some(Err(ControlLineError::TooLong)));
            }
            line.extend_from_slice(&available[..newline]);
            reader.consume(newline + 1);
            return Ok(Some(finish_control_line(&mut line)));
        }
        if line.len() + available.len() > MAX_CONTROL_LINE {
            return Ok(Some(Err(ControlLineError::TooLong)));
        }
        let len = available.len();
        line.extend_from_slice(available);
        reader.consume(len);
    }
}

fn finish_control_line(line: &mut Vec<u8>) -> Result<String, ControlLineError> {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(std::mem::take(line))
        .map_err(|_| ControlLineError::InvalidUtf8)
}

async fn write_response(
    write: &mut tokio::net::unix::OwnedWriteHalf,
    response: &ApControlResponse,
) -> Result<(), ApError> {
    let prefix = if response.ok { "OK" } else { "ERR" };
    let line = if response.message.is_empty() {
        format!("{prefix}\n")
    } else {
        format!("{prefix} {}\n", response.message)
    };
    write
        .write_all(line.as_bytes())
        .await
        .map_err(|e| ApError::new(ApErrorKind::Io, e.to_string()))
}

/// Run the daemon until it is stopped.
pub async fn run_daemon(config: ApConfig) -> Result<(), ApError> {
    let mut daemon = ApDaemon::start(config).await?;
    daemon.run().await
}
#[cfg(test)]
#[path = "unit_tests/ap.rs"]
mod unit_tests;
