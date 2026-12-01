// SPDX-License-Identifier: Apache-2.0

//! Small nl80211/netdev helpers used by the AP runtime.

use std::{ffi::CString, path::Path, time::Duration};

use futures_util::{TryStream, TryStreamExt};
use genetlink::RawGenlMessage;
use netlink_packet_core::{
    DefaultNla, NLM_F_ACK, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload, Nla,
};
use netlink_packet_generic::GenlMessage;
use shuli_core::{ErrorKind, WifiError};
use wl_nl80211::{
    Nl80211Attr, Nl80211AttrsBuilder, Nl80211BandInfo, Nl80211ChannelWidth,
    Nl80211Command, Nl80211Error, Nl80211Features, Nl80211FrequencyInfo,
    Nl80211Handle, Nl80211InterfaceType, Nl80211Message, Nl80211MulticastGroup,
    Nl80211NewInterface, Nl80211RegisterFrame,
};

const NL80211_ATTR_REG_ALPHA2: u16 = 33;
const NL80211_ATTR_REG_RULES: u16 = 34;
const REG_RULE_FLAGS: u16 = 1;
const REG_RULE_FREQ_RANGE_START: u16 = 2;
const REG_RULE_FREQ_RANGE_END: u16 = 3;
const REG_RULE_FREQ_RANGE_MAX_BW: u16 = 4;
const REG_RULE_POWER_MAX_EIRP: u16 = 6;
const NL80211_ATTR_ACL_POLICY: u16 = 165;
const NL80211_ATTR_HT_CAPABILITY: u16 = 31;
const NL80211_ATTR_VHT_CAPABILITY: u16 = 157;
const NL80211_ATTR_HE_CAPABILITY: u16 = 269;
const NL80211_ATTR_EHT_CAPABILITY: u16 = 310;
const NL80211_ATTR_RADAR_EVENT: u16 = 168;
const REGULATORY_SETTLE_TIMEOUT: Duration = Duration::from_secs(10);
const REGULATORY_DB_PATHS: [&str; 3] = [
    "/lib/firmware/regulatory.db",
    "/usr/lib/firmware/regulatory.db",
    "/usr/local/lib/firmware/regulatory.db",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RadarEventKind {
    Detected,
    CacFinished,
    CacAborted,
    NopFinished,
    PreCacExpired,
    CacStarted,
    Other(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RadarEvent {
    pub(crate) wiphy: Option<u32>,
    pub(crate) freq: u32,
    pub(crate) kind: RadarEventKind,
}

pub(crate) fn radar_event(message: &Nl80211Message) -> Option<RadarEvent> {
    if message.cmd != Nl80211Command::RadarDetect {
        return None;
    }
    let freq = message.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::WiphyFreq(freq) => Some(*freq),
        _ => None,
    })?;
    let wiphy = message.attributes.iter().find_map(|attr| match attr {
        Nl80211Attr::Wiphy(wiphy) => Some(*wiphy),
        _ => None,
    });
    let kind = message
        .attributes
        .iter()
        .find_map(|attr| match attr {
            Nl80211Attr::Other(nla)
                if nla.kind() == NL80211_ATTR_RADAR_EVENT
                    && nla.value().len() >= 4 =>
            {
                Some(u32::from_ne_bytes([
                    nla.value()[0],
                    nla.value()[1],
                    nla.value()[2],
                    nla.value()[3],
                ]))
            }
            _ => None,
        })
        .map(|event| match event {
            0 => RadarEventKind::Detected,
            1 => RadarEventKind::CacFinished,
            2 => RadarEventKind::CacAborted,
            3 => RadarEventKind::NopFinished,
            4 => RadarEventKind::PreCacExpired,
            5 => RadarEventKind::CacStarted,
            other => RadarEventKind::Other(other),
        })?;
    Some(RadarEvent { wiphy, freq, kind })
}

/// Drain a request stream to its ACK/response.
pub(crate) async fn drain<S>(stream: S) -> Result<(), WifiError>
where
    S: TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
        + Unpin,
{
    let mut stream = stream;
    while stream.try_next().await?.is_some() {}
    Ok(())
}

/// Ask cfg80211 to apply a two-letter regulatory country.
pub(crate) async fn set_regulatory_country(
    handle: &mut Nl80211Handle,
    country: [u8; 2],
) -> Result<(), WifiError> {
    if get_regulatory_country(handle).await? == Some(country) {
        return Ok(());
    }
    // Subscribe before sending the request so the kernel's asynchronous
    // regulatory change event cannot be missed.
    let (connection, _event_handle, mut events) =
        wl_nl80211::new_multicast_connection(&[
            Nl80211MulticastGroup::Regulatory,
        ])
        .map_err(|e| {
            WifiError::new(
                ErrorKind::Nl80211,
                format!("failed to subscribe to regulatory events: {e}"),
            )
        })?;
    tokio::spawn(connection);

    let mut message =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message {
            cmd: Nl80211Command::ReqSetReg,
            attributes: regulatory_country_attrs(country),
        }));
    message.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let mut responses = handle.request(message).await?;
    while let Some(response) = responses.try_next().await? {
        if let NetlinkPayload::Error(error) = response.payload
            && let Some(code) = error.code
        {
            return Err(WifiError::new(
                ErrorKind::Nl80211,
                format!(
                    "failed to set regulatory country {}: netlink error {code}",
                    String::from_utf8_lossy(&country)
                ),
            ));
        }
    }

    let deadline = tokio::time::Instant::now() + REGULATORY_SETTLE_TIMEOUT;
    loop {
        if get_regulatory_country(handle).await? == Some(country) {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, events.recv()).await {
            Ok(Ok((message, _))) => {
                if !is_regulatory_event(&message) {
                    continue;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    let current = get_regulatory_country(handle).await?;
    Err(WifiError::new(
        ErrorKind::Nl80211,
        regulatory_country_error(country, current, regulatory_db_missing()),
    ))
}

fn is_regulatory_event(message: &NetlinkMessage<RawGenlMessage>) -> bool {
    matches!(
        &message.payload,
        NetlinkPayload::InnerMessage(genl)
            if genl.header.cmd == u8::from(Nl80211Command::RegChange)
                || genl.header.cmd
                    == u8::from(Nl80211Command::WiphyRegChange)
    )
}

fn regulatory_db_missing() -> bool {
    REGULATORY_DB_PATHS
        .iter()
        .all(|path| !Path::new(path).exists())
}

fn regulatory_country_error(
    country: [u8; 2],
    current: Option<[u8; 2]>,
    db_missing: bool,
) -> String {
    let country = String::from_utf8_lossy(&country);
    let mut message =
        format!("regulatory country {country} did not become active");
    if db_missing {
        message.push_str(
            "; wireless-regdb is not installed: no regulatory.db found under              /lib/firmware or /usr/lib/firmware",
        );
    } else if current.is_none() || current == Some(*b"00") {
        message.push_str(
            "; the kernel regulatory domain is still unset (country 00),              check dmesg for regulatory database loading errors",
        );
    } else if let Some(current) = current {
        message.push_str(&format!(
            "; the kernel reports country {} instead",
            String::from_utf8_lossy(&current)
        ));
    }
    message
}

/// Start DFS channel availability check on an interface.
pub(crate) async fn start_radar_detect(
    handle: &mut Nl80211Handle,
    if_index: u32,
    freq: u32,
    width: Nl80211ChannelWidth,
    center_freq1: u32,
) -> Result<(), WifiError> {
    let mut message =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message {
            cmd: Nl80211Command::RadarDetect,
            attributes: radar_detect_attrs(if_index, freq, width, center_freq1),
        }));
    message.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let mut responses = handle.request(message).await?;
    while let Some(response) = responses.try_next().await? {
        if let NetlinkPayload::Error(error) = response.payload
            && error.code.is_some()
        {
            return Err(WifiError::new(
                ErrorKind::Nl80211,
                format!("failed to start radar detection: {error}"),
            ));
        }
    }
    Ok(())
}

fn radar_detect_attrs(
    if_index: u32,
    freq: u32,
    width: Nl80211ChannelWidth,
    center_freq1: u32,
) -> Vec<Nl80211Attr> {
    vec![
        Nl80211Attr::IfIndex(if_index),
        Nl80211Attr::WiphyFreq(freq),
        Nl80211Attr::ChannelWidth(width),
        Nl80211Attr::CenterFreq1(center_freq1),
    ]
}

/// Wait until cfg80211 marks a DFS channel available after CAC.
pub(crate) async fn wait_dfs_available(
    handle: &mut Nl80211Handle,
    freq: u32,
    cac_time_ms: u32,
) -> Result<(), WifiError> {
    let wait_ms = cac_time_ms.saturating_add(10_000).max(60_000);
    let attempts = wait_ms.div_ceil(500);
    for _ in 0..attempts {
        if dfs_channel_available(handle, freq).await? {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(WifiError::new(
        ErrorKind::Nl80211,
        format!("DFS CAC did not finish on {freq} MHz"),
    ))
}

async fn dfs_channel_available(
    handle: &mut Nl80211Handle,
    freq: u32,
) -> Result<bool, WifiError> {
    let mut dump = handle.wireless_physic().get().execute().await;
    while let Some(message) = dump.try_next().await? {
        if message.payload.cmd != Nl80211Command::NewWiphy {
            continue;
        }
        for attr in &message.payload.attributes {
            let Nl80211Attr::WiphyBands(bands) = attr else {
                continue;
            };
            for band in bands {
                for info in &band.info {
                    let Nl80211BandInfo::Freqs(entries) = info else {
                        continue;
                    };
                    for entry in entries {
                        let selected = entry.info.iter().any(|info| {
                            matches!(
                                info,
                                Nl80211FrequencyInfo::Freq(value)
                                    if *value == freq
                            )
                        });
                        if selected
                            && entry.info.iter().any(|info| {
                                matches!(
                                    info,
                                    Nl80211FrequencyInfo::DfsState(state)
                                        if u32::from(state) == 2
                                )
                            })
                        {
                            return Ok(true);
                        }
                    }
                }
            }
        }
    }
    Ok(false)
}

/// Program the kernel/driver station MAC ACL.
pub(crate) async fn set_mac_acl(
    handle: &mut Nl80211Handle,
    if_index: u32,
    policy: u32,
    macs: &[[u8; 6]],
) -> Result<(), WifiError> {
    let mut message =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message {
            cmd: Nl80211Command::SetMacAcl,
            attributes: mac_acl_attrs(if_index, policy, macs),
        }));
    message.header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let mut responses = handle.request(message).await?;
    while let Some(response) = responses.try_next().await? {
        if let NetlinkPayload::Error(error) = response.payload
            && let Some(code) = error.code
        {
            return Err(WifiError::new(
                ErrorKind::Nl80211,
                format!("failed to set station MAC ACL: netlink error {code}"),
            ));
        }
    }
    Ok(())
}

fn mac_acl_attrs(
    if_index: u32,
    policy: u32,
    macs: &[[u8; 6]],
) -> Vec<Nl80211Attr> {
    vec![
        Nl80211Attr::IfIndex(if_index),
        Nl80211Attr::MacAddrs(macs.to_vec()),
        Nl80211Attr::Other(DefaultNla::new(
            NL80211_ATTR_ACL_POLICY,
            policy.to_le_bytes().to_vec(),
        )),
    ]
}

fn regulatory_country_attrs(country: [u8; 2]) -> Vec<Nl80211Attr> {
    vec![Nl80211Attr::Other(DefaultNla::new(
        NL80211_ATTR_REG_ALPHA2,
        country.to_vec(),
    ))]
}

async fn get_regulatory_country(
    handle: &mut Nl80211Handle,
) -> Result<Option<[u8; 2]>, WifiError> {
    let mut message =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message {
            cmd: Nl80211Command::GetReg,
            attributes: Vec::new(),
        }));
    message.header.flags = NLM_F_REQUEST;
    let mut responses = handle.request(message).await?;
    while let Some(response) = responses.try_next().await? {
        let NetlinkPayload::InnerMessage(genl) = response.payload else {
            continue;
        };
        let message = genl.payload;
        if message.cmd != Nl80211Command::GetReg {
            continue;
        }
        for attr in &message.attributes {
            let Nl80211Attr::Other(nla) = attr else {
                continue;
            };
            let value = nla.value();
            if nla.kind() == NL80211_ATTR_REG_ALPHA2 && value.len() >= 2 {
                return Ok(Some([value[0], value[1]]));
            }
        }
    }
    Ok(None)
}

/// One active regulatory rule returned by `NL80211_CMD_GET_REG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RegRule {
    pub(crate) start_freq_mhz: u32,
    pub(crate) end_freq_mhz: u32,
    pub(crate) max_bandwidth_mhz: u32,
    pub(crate) max_eirp_dbm: i32,
    pub(crate) flags: u32,
}

/// Read the active regulatory rules from cfg80211.
pub(crate) async fn get_regulatory_rules(
    handle: &mut Nl80211Handle,
) -> Result<Vec<RegRule>, WifiError> {
    let mut message =
        NetlinkMessage::from(GenlMessage::from_payload(Nl80211Message {
            cmd: Nl80211Command::GetReg,
            attributes: Vec::new(),
        }));
    message.header.flags = NLM_F_REQUEST;
    let mut responses = handle.request(message).await?;
    let mut rules = Vec::new();
    while let Some(response) = responses.try_next().await? {
        let NetlinkPayload::InnerMessage(genl) = response.payload else {
            continue;
        };
        let message = genl.payload;
        if message.cmd != Nl80211Command::GetReg {
            continue;
        }
        for attr in &message.attributes {
            let Nl80211Attr::Other(nla) = attr else {
                continue;
            };
            if nla.kind() != NL80211_ATTR_REG_RULES {
                continue;
            }
            for (_, payload) in nested_attributes(nla.value()) {
                rules.push(parse_reg_rule(payload)?);
            }
        }
    }
    Ok(rules)
}

fn nested_attributes(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let mut attrs = Vec::new();
    while bytes.len() >= 4 {
        let length = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
        if length < 4 || length > bytes.len() {
            break;
        }
        let kind = u16::from_le_bytes([bytes[2], bytes[3]]);
        attrs.push((kind, &bytes[4..length]));
        let padded = (length + 3) & !3;
        if padded > bytes.len() {
            break;
        }
        bytes = &bytes[padded..];
    }
    attrs
}

fn parse_reg_rule(bytes: &[u8]) -> Result<RegRule, WifiError> {
    let mut flags = 0u32;
    let mut start = None;
    let mut end = None;
    let mut max_bw = 0u32;
    let mut max_eirp = 0i32;
    for (kind, payload) in nested_attributes(bytes) {
        match kind {
            REG_RULE_FLAGS => flags = parse_u32(payload, "regulatory flags")?,
            REG_RULE_FREQ_RANGE_START => {
                start = Some(parse_u32(payload, "regulatory range start")?)
            }
            REG_RULE_FREQ_RANGE_END => {
                end = Some(parse_u32(payload, "regulatory range end")?)
            }
            REG_RULE_FREQ_RANGE_MAX_BW => {
                max_bw = parse_u32(payload, "regulatory range bandwidth")?
            }
            REG_RULE_POWER_MAX_EIRP => {
                max_eirp = parse_i32(payload, "regulatory max EIRP")?
            }
            _ => {}
        }
    }
    let start = start.ok_or_else(|| {
        WifiError::new(
            ErrorKind::Nl80211,
            "regulatory rule has no start frequency".to_string(),
        )
    })?;
    let end = end.ok_or_else(|| {
        WifiError::new(
            ErrorKind::Nl80211,
            "regulatory rule has no end frequency".to_string(),
        )
    })?;
    Ok(RegRule {
        start_freq_mhz: start / 1000,
        end_freq_mhz: end / 1000,
        max_bandwidth_mhz: max_bw / 1000,
        max_eirp_dbm: max_eirp / 100,
        flags,
    })
}

fn parse_u32(bytes: &[u8], name: &str) -> Result<u32, WifiError> {
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
        WifiError::new(
            ErrorKind::Nl80211,
            format!("invalid {name} length {}", bytes.len()),
        )
    })?;
    Ok(u32::from_le_bytes(bytes))
}

fn parse_i32(bytes: &[u8], name: &str) -> Result<i32, WifiError> {
    let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
        WifiError::new(
            ErrorKind::Nl80211,
            format!("invalid {name} length {}", bytes.len()),
        )
    })?;
    Ok(i32::from_le_bytes(bytes))
}

/// Resolve a wiphy name (`phyN`) to its wiphy index.
pub(crate) async fn resolve_wiphy(
    handle: &mut Nl80211Handle,
    name: &str,
) -> Result<u32, WifiError> {
    let mut dump = handle.wireless_physic().get().execute().await;
    while let Some(msg) = dump.try_next().await? {
        if !matches!(msg.payload.cmd, Nl80211Command::NewWiphy) {
            continue;
        }
        let attrs = &msg.payload.attributes;
        let matches_name = attrs
            .iter()
            .any(|a| matches!(a, Nl80211Attr::WiphyName(n) if n == name));
        if !matches_name {
            continue;
        }
        return attrs
            .iter()
            .find_map(|a| match a {
                Nl80211Attr::Wiphy(i) => Some(*i),
                _ => None,
            })
            .ok_or_else(|| {
                WifiError::new(
                    ErrorKind::Nl80211,
                    format!("wiphy {name} has no index"),
                )
            });
    }
    Err(WifiError::new(
        ErrorKind::InterfaceNotFound,
        format!("wiphy {name} not found"),
    ))
}

/// Resolve a wiphy name; when no name is given use the wiphy of `iface`.
pub(crate) async fn resolve_radio_wiphy(
    handle: &mut Nl80211Handle,
    phy: Option<&str>,
    iface: Option<&str>,
) -> Result<u32, WifiError> {
    if let Some(phy) = phy {
        return resolve_wiphy(handle, phy).await;
    }
    let iface = iface.ok_or_else(|| {
        WifiError::new(
            ErrorKind::InvalidConfig,
            "radio needs either a phy or an interface",
        )
    })?;
    let if_index = if_index(iface)?;
    let mut dump = handle
        .wireless_physic()
        .get()
        .if_index(if_index)
        .execute()
        .await;
    while let Some(msg) = dump.try_next().await? {
        if let Some(wiphy) = msg.payload.attributes.iter().find_map(|a| match a
        {
            Nl80211Attr::Wiphy(i) => Some(*i),
            _ => None,
        }) {
            return Ok(wiphy);
        }
    }
    Err(WifiError::new(
        ErrorKind::InterfaceNotFound,
        format!("could not resolve the wiphy of {iface}"),
    ))
}

/// Whether `wiphy` advertises AP-side U-APSD support.
pub(crate) async fn wiphy_supports_ap_uapsd(
    handle: &mut Nl80211Handle,
    wiphy: u32,
) -> Result<bool, WifiError> {
    let mut dump = handle.wireless_physic().get().execute().await;
    while let Some(msg) = dump.try_next().await? {
        if !matches!(msg.payload.cmd, Nl80211Command::NewWiphy) {
            continue;
        }
        let attrs = &msg.payload.attributes;
        let index = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(*index),
            _ => None,
        });
        if index == Some(wiphy) {
            return Ok(attrs
                .iter()
                .any(|attr| matches!(attr, Nl80211Attr::SupportApUapsd)));
        }
    }
    Err(WifiError::new(
        ErrorKind::InterfaceNotFound,
        format!("wiphy {wiphy} disappeared while reading U-APSD support"),
    ))
}

/// Whether `wiphy` advertises the kernel station inactivity timer.
pub(crate) async fn wiphy_supports_inactivity_timer(
    handle: &mut Nl80211Handle,
    wiphy: u32,
) -> Result<bool, WifiError> {
    let mut dump = handle.wireless_physic().get().execute().await;
    while let Some(msg) = dump.try_next().await? {
        if !matches!(msg.payload.cmd, Nl80211Command::NewWiphy) {
            continue;
        }
        let attrs = &msg.payload.attributes;
        let index = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(*index),
            _ => None,
        });
        if index == Some(wiphy) {
            return Ok(attrs.iter().any(|attr| {
                matches!(
                    attr,
                    Nl80211Attr::Features(features)
                        if features.contains(Nl80211Features::InactivityTimer)
                )
            }));
        }
    }
    Err(WifiError::new(
        ErrorKind::InterfaceNotFound,
        format!(
            "wiphy {wiphy} disappeared while reading inactivity-timer support"
        ),
    ))
}

/// Whether a network interface with `name` exists.
pub(crate) fn interface_exists(name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// Interface index of `name`.
pub(crate) fn if_index(name: &str) -> Result<u32, WifiError> {
    let cname = CString::new(name).map_err(|e| {
        WifiError::new(
            ErrorKind::InvalidConfig,
            format!("invalid interface name {name}: {e}"),
        )
    })?;
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(WifiError::new(
            ErrorKind::InterfaceNotFound,
            format!(
                "interface {name} not found: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(index)
}

/// MAC address of an interface, read from sysfs.
pub(crate) fn interface_mac(name: &str) -> Result<[u8; 6], WifiError> {
    let path = format!("/sys/class/net/{name}/address");
    let text = std::fs::read_to_string(&path).map_err(|e| {
        WifiError::new(ErrorKind::Io, format!("failed to read {path}: {e}"))
    })?;
    let mut mac = [0u8; 6];
    for (i, part) in text.trim().split(':').enumerate() {
        if i >= 6 {
            break;
        }
        mac[i] = u8::from_str_radix(part, 16).map_err(|e| {
            WifiError::new(
                ErrorKind::Io,
                format!("invalid MAC address in {path}: {e}"),
            )
        })?;
    }
    Ok(mac)
}

/// Bring a network interface up or down.
pub(crate) fn set_link_up(name: &str, up: bool) -> Result<(), WifiError> {
    let cname = CString::new(name).map_err(|e| {
        WifiError::new(
            ErrorKind::InvalidConfig,
            format!("invalid interface name {name}: {e}"),
        )
    })?;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io_error("create ioctl socket"));
    }
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            cname.as_ptr(),
            ifr.ifr_name.as_mut_ptr(),
            cname.as_bytes().len().min(ifr.ifr_name.len() - 1),
        );
    }
    let rc = unsafe { libc::ioctl(fd, libc::SIOCGIFFLAGS, &mut ifr) };
    if rc < 0 {
        let e = io_error("read interface flags");
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let flags = unsafe { ifr.ifr_ifru.ifru_flags } as i32;
    let new_flags = desired_link_flags(flags, up);
    if new_flags == flags {
        unsafe { libc::close(fd) };
        return Ok(());
    }
    ifr.ifr_ifru.ifru_flags = new_flags as libc::c_short;
    let rc = unsafe { libc::ioctl(fd, libc::SIOCSIFFLAGS, &ifr) };
    unsafe { libc::close(fd) };
    if rc < 0 {
        return Err(io_error("set interface flags"));
    }
    Ok(())
}

fn desired_link_flags(flags: i32, up: bool) -> i32 {
    if up {
        flags | libc::IFF_UP
    } else {
        flags & !libc::IFF_UP
    }
}

fn io_error(what: &str) -> WifiError {
    WifiError::new(
        ErrorKind::Io,
        format!("{what}: {}", std::io::Error::last_os_error()),
    )
}

/// Attach an AP interface to a Linux bridge.
pub(crate) async fn attach_to_bridge(
    interface: &str,
    bridge: &str,
) -> Result<(), WifiError> {
    use rtnetlink::{LinkUnspec, new_connection};

    if interface == bridge {
        return Err(WifiError::new(
            ErrorKind::InvalidConfig,
            format!("interface {interface} cannot be its own bridge"),
        ));
    }
    let (connection, handle, _) = new_connection().map_err(|e| {
        WifiError::new(ErrorKind::Nl80211, format!("rtnetlink: {e}"))
    })?;
    tokio::spawn(connection);
    let mut bridge_links =
        handle.link().get().match_name(bridge.to_string()).execute();
    let bridge_link = bridge_links
        .try_next()
        .await
        .map_err(|e| {
            WifiError::new(
                ErrorKind::Nl80211,
                format!("look up bridge {bridge}: {e}"),
            )
        })?
        .ok_or_else(|| {
            WifiError::new(
                ErrorKind::InterfaceNotFound,
                format!("bridge {bridge} not found"),
            )
        })?;
    handle
        .link()
        .set(
            LinkUnspec::new_with_name(interface)
                .controller(bridge_link.header.index)
                .down()
                .build(),
        )
        .execute()
        .await
        .map_err(|e| {
            WifiError::new(
                ErrorKind::Nl80211,
                format!("attach {interface} to bridge {bridge}: {e}"),
            )
        })
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DefaultNla, Nla};
    use wl_nl80211::{Nl80211Attr, Nl80211Command, Nl80211Message};

    use super::{
        NL80211_ATTR_ACL_POLICY, NL80211_ATTR_RADAR_EVENT,
        NL80211_ATTR_REG_ALPHA2, RadarEventKind, desired_link_flags,
        mac_acl_attrs, ptk_attrs, radar_detect_attrs, radar_event,
        regulatory_country_attrs, regulatory_country_error,
    };

    #[test]
    fn link_up_change_preserves_other_flags() {
        let original = libc::IFF_BROADCAST | libc::IFF_MULTICAST;
        let up = desired_link_flags(original, true);
        assert_ne!(up, original);
        assert_eq!(desired_link_flags(up, true), up);
        assert_eq!(desired_link_flags(up, false), original);
    }

    #[test]
    fn regulatory_country_uses_alpha2_attribute() {
        let attrs = regulatory_country_attrs(*b"CN");
        let Nl80211Attr::Other(nla) = &attrs[0] else {
            panic!("expected raw REG_ALPHA2 attribute");
        };
        assert_eq!(nla.kind(), NL80211_ATTR_REG_ALPHA2);
        assert_eq!(nla.value(), b"CN");
    }

    #[test]
    fn regulatory_failure_reports_a_missing_database() {
        let error = regulatory_country_error(*b"CN", Some(*b"00"), true);
        assert!(error.contains("wireless-regdb is not installed"));

        let error = regulatory_country_error(*b"CN", None, false);
        assert!(error.contains("still unset (country 00)"));

        let error = regulatory_country_error(*b"CN", Some(*b"US"), false);
        assert!(error.contains("kernel reports country US instead"));
    }

    #[test]
    fn radar_detection_uses_the_requested_channel_plan() {
        assert_eq!(
            radar_detect_attrs(
                7,
                5260,
                wl_nl80211::Nl80211ChannelWidth::Mhz(80),
                5290,
            ),
            vec![
                Nl80211Attr::IfIndex(7),
                Nl80211Attr::WiphyFreq(5260),
                Nl80211Attr::ChannelWidth(
                    wl_nl80211::Nl80211ChannelWidth::Mhz(80)
                ),
                Nl80211Attr::CenterFreq1(5290),
            ]
        );
    }

    #[test]
    fn radar_event_decodes_detection_frequency() {
        let message = Nl80211Message {
            cmd: Nl80211Command::RadarDetect,
            attributes: vec![
                Nl80211Attr::Wiphy(3),
                Nl80211Attr::WiphyFreq(5260),
                Nl80211Attr::Other(DefaultNla::new(
                    NL80211_ATTR_RADAR_EVENT,
                    0u32.to_ne_bytes().to_vec(),
                )),
            ],
        };
        let event = radar_event(&message).expect("radar event");
        assert_eq!(event.wiphy, Some(3));
        assert_eq!(event.freq, 5260);
        assert_eq!(event.kind, RadarEventKind::Detected);
    }

    #[test]
    fn mac_acl_uses_nested_macs_and_little_endian_policy() {
        let macs = [[0x02, 0, 0, 0, 0, 9]];
        let attrs = mac_acl_attrs(7, 1, &macs);
        assert!(attrs.contains(&Nl80211Attr::IfIndex(7)));
        assert!(attrs.contains(&Nl80211Attr::MacAddrs(macs.to_vec())));
        let Some(Nl80211Attr::Other(policy)) = attrs.iter().find(|attr| {
            matches!(
                attr,
                Nl80211Attr::Other(nla)
                    if nla.kind() == NL80211_ATTR_ACL_POLICY
            )
        }) else {
            panic!("expected ACL policy attribute");
        };
        assert_eq!(policy.value(), &1u32.to_le_bytes());
    }

    #[test]
    fn pairwise_key_is_the_default_unicast_key() {
        let attrs = ptk_attrs(7, [0x02, 0, 0, 0, 0, 9], &[0x42; 16]);
        let Some(Nl80211Attr::Key(key)) = attrs
            .iter()
            .find(|attr| matches!(attr, Nl80211Attr::Key(_)))
        else {
            panic!("expected nested key attributes");
        };
        assert!(key.contains(&wl_nl80211::Nl80211KeyAttr::DefaultTypes(vec![
            wl_nl80211::Nl80211KeyDefaultType::Unicast
        ],)));
    }
}

/// Create an AP-mode interface on `wiphy`.
pub(crate) async fn create_interface(
    handle: &mut Nl80211Handle,
    wiphy: u32,
    name: &str,
    bssid: [u8; 6],
) -> Result<(), WifiError> {
    let attrs = Nl80211NewInterface::new(
        wiphy,
        Nl80211InterfaceType::Ap,
        name.to_string(),
    )
    .replace(Nl80211Attr::Mac(bssid))
    .build();
    drain(handle.interface().add(attrs).execute().await).await
}

/// Delete a wireless interface.
pub(crate) async fn delete_interface(
    handle: &mut Nl80211Handle,
    if_index: u32,
) -> Result<(), WifiError> {
    drain(
        handle
            .interface()
            .delete(vec![Nl80211Attr::IfIndex(if_index)])
            .execute()
            .await,
    )
    .await
}

/// Center frequency of a channel for 2.4/5 GHz operation.
pub(crate) fn channel_frequency(
    channel: u32,
    hw_mode: &str,
) -> Result<u32, WifiError> {
    match hw_mode {
        "g" | "b" => match channel {
            1..=13 => Ok(2407 + 5 * channel),
            14 => Ok(2484),
            _ => Err(invalid_channel(channel, hw_mode)),
        },
        "a" => match channel {
            32..=177 => Ok(5000 + 5 * channel),
            _ => Err(invalid_channel(channel, hw_mode)),
        },
        _ => Err(WifiError::new(
            ErrorKind::InvalidConfig,
            format!("unsupported hw_mode {hw_mode}"),
        )),
    }
}

fn invalid_channel(channel: u32, hw_mode: &str) -> WifiError {
    WifiError::new(
        ErrorKind::InvalidConfig,
        format!("invalid channel {channel} for hw_mode {hw_mode}"),
    )
}

/// Send one management frame on `if_index`.
pub(crate) async fn send_frame(
    handle: &mut Nl80211Handle,
    if_index: u32,
    freq: u32,
    frame: Vec<u8>,
) -> Result<(), WifiError> {
    let attrs = wl_nl80211::Nl80211Frame::new(if_index)
        .frequency(freq)
        .frame(frame)
        .build();
    let mut stream = handle.connection().frame(attrs).execute().await;
    while stream.try_next().await?.is_some() {}
    Ok(())
}

/// Register for management frames of a given type.
pub(crate) async fn register_frame(
    handle: &mut Nl80211Handle,
    if_index: u32,
    frame_type: u16,
) -> Result<(), WifiError> {
    let wdev = interface_wdev(handle, if_index).await?;
    let attrs = Nl80211AttrsBuilder::<Nl80211RegisterFrame>::new()
        .replace(Nl80211Attr::Wdev(wdev))
        .frame_type(frame_type)
        .frame_match(Vec::new())
        .build();
    drain(handle.connection().register_frame(attrs).execute().await).await
}

async fn interface_wdev(
    handle: &mut Nl80211Handle,
    if_index: u32,
) -> Result<u64, WifiError> {
    let mut stream = handle
        .interface()
        .get(vec![Nl80211Attr::IfIndex(if_index)])
        .execute()
        .await;
    while let Some(msg) = stream.try_next().await? {
        if let Some(wdev) =
            msg.payload.attributes.iter().find_map(|attr| match attr {
                Nl80211Attr::Wdev(wdev) => Some(*wdev),
                _ => None,
            })
        {
            return Ok(wdev);
        }
    }
    Err(WifiError::new(
        ErrorKind::Nl80211,
        format!("no wdev identifier for interface index {if_index}"),
    ))
}

/// Delete a station entry from an AP interface.
pub(crate) async fn delete_station(
    handle: &mut Nl80211Handle,
    if_index: u32,
    mac: [u8; 6],
) -> Result<(), WifiError> {
    drain(
        handle
            .station_del(vec![
                Nl80211Attr::IfIndex(if_index),
                Nl80211Attr::Mac(mac),
            ])
            .execute()
            .await,
    )
    .await
}

pub(crate) const NL80211_STA_FLAG_AUTHORIZED: u32 = 1 << 1;
pub(crate) const NL80211_STA_FLAG_WME: u32 = 1 << 3;
pub(crate) const NL80211_STA_FLAG_MFP: u32 = 1 << 4;
pub(crate) const NL80211_STA_FLAG_AUTHENTICATED: u32 = 1 << 5;
pub(crate) const NL80211_STA_FLAG_ASSOCIATED: u32 = 1 << 7;

/// PHY capabilities copied from a station's association request.
#[derive(Debug, Clone, Default)]
pub(crate) struct StationPhyCapabilities {
    pub(crate) ht: Option<Vec<u8>>,
    pub(crate) vht: Option<Vec<u8>>,
    pub(crate) he: Option<Vec<u8>>,
    pub(crate) eht: Option<Vec<u8>>,
    pub(crate) wmm: bool,
}

/// Add an associated station.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn add_station(
    handle: &mut Nl80211Handle,
    if_index: u32,
    mac: [u8; 6],
    aid: u16,
    capability: u16,
    listen_interval: u16,
    supported_rates: &[u8],
    authenticated: bool,
    authorized: bool,
    mfp: bool,
    phy: &StationPhyCapabilities,
) -> Result<(), WifiError> {
    use wl_nl80211::{Nl80211StationAdd, Nl80211StationFlagUpdate};

    let mut set = 0u32;
    let mut mask = 0u32;
    if authenticated {
        set |= NL80211_STA_FLAG_AUTHENTICATED;
        mask |= NL80211_STA_FLAG_AUTHENTICATED;
    }
    if authorized {
        set |= NL80211_STA_FLAG_AUTHORIZED;
        mask |= NL80211_STA_FLAG_AUTHORIZED;
    }
    if mfp {
        set |= NL80211_STA_FLAG_MFP;
        mask |= NL80211_STA_FLAG_MFP;
    }
    if phy.wmm {
        set |= NL80211_STA_FLAG_WME;
        mask |= NL80211_STA_FLAG_WME;
    }
    set |= NL80211_STA_FLAG_ASSOCIATED;
    mask |= NL80211_STA_FLAG_ASSOCIATED;

    let flags = Nl80211StationFlagUpdate {
        mask: wl_nl80211::Nl80211StationFlags::from_bits_retain(mask),
        set: wl_nl80211::Nl80211StationFlags::from_bits_retain(set),
    };
    let mut attrs = Nl80211StationAdd::new(if_index, mac)
        .aid(aid)
        .listen_interval(listen_interval)
        .capability(capability)
        .supported_rates(supported_rates.to_vec())
        .flags2(flags)
        .build();
    if let Some(ht) = &phy.ht {
        attrs.push(Nl80211Attr::Other(DefaultNla::new(
            NL80211_ATTR_HT_CAPABILITY,
            ht.clone(),
        )));
    }
    if let Some(vht) = &phy.vht {
        attrs.push(Nl80211Attr::Other(DefaultNla::new(
            NL80211_ATTR_VHT_CAPABILITY,
            vht.clone(),
        )));
    }
    if let Some(he) = &phy.he {
        attrs.push(Nl80211Attr::Other(DefaultNla::new(
            NL80211_ATTR_HE_CAPABILITY,
            he.clone(),
        )));
    }
    if let Some(eht) = &phy.eht {
        attrs.push(Nl80211Attr::Other(DefaultNla::new(
            NL80211_ATTR_EHT_CAPABILITY,
            eht.clone(),
        )));
    }
    match drain(handle.station_add(attrs.clone()).execute().await).await {
        Ok(()) => Ok(()),
        Err(e) if e.msg.contains("File exists") => {
            // A stale station entry (e.g. from a client that disconnected
            // without a visible deauthentication frame) makes the kernel
            // reject the new association. Replace it.
            let _ = delete_station(handle, if_index, mac).await;
            drain(handle.station_add(attrs).execute().await).await
        }
        Err(e) => Err(e),
    }
}

/// Install the pairwise transient key (PTK) for a station.
pub(crate) async fn install_ptk(
    handle: &mut Nl80211Handle,
    if_index: u32,
    mac: [u8; 6],
    tk: &[u8],
) -> Result<(), WifiError> {
    let attrs = ptk_attrs(if_index, mac, tk);
    drain(handle.connection().new_key(attrs).execute().await).await
}

fn ptk_attrs(if_index: u32, mac: [u8; 6], tk: &[u8]) -> Vec<Nl80211Attr> {
    wl_nl80211::Nl80211Key::new_ptk(if_index, mac, tk.to_vec())
        .default_types(vec![wl_nl80211::Nl80211KeyDefaultType::Unicast])
        .build()
}

/// Install the group temporal key (GTK).
pub(crate) async fn install_gtk(
    handle: &mut Nl80211Handle,
    if_index: u32,
    gtk: &[u8],
    index: u8,
) -> Result<(), WifiError> {
    let attrs =
        wl_nl80211::Nl80211Key::new_gtk(if_index, gtk.to_vec(), index).build();
    drain(handle.connection().new_key(attrs).execute().await).await
}

/// Install the integrity group temporal key (IGTK) with `cipher`.
pub(crate) async fn install_igtk(
    handle: &mut Nl80211Handle,
    if_index: u32,
    igtk: &[u8],
    index: u8,
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Result<(), WifiError> {
    use wl_nl80211::{Nl80211Key, Nl80211KeyType};
    let attrs = Nl80211Key::new(if_index)
        .key_data(igtk.to_vec())
        .key_index(index)
        .cipher(cipher)
        .seq(vec![0u8; 6])
        .key_type(Nl80211KeyType::Group)
        .default_mgmt(true)
        .build();
    drain(handle.connection().new_key(attrs).execute().await).await
}

/// Authorize a station after the 4-way handshake.
pub(crate) async fn set_station_authorized(
    handle: &mut Nl80211Handle,
    if_index: u32,
    mac: [u8; 6],
) -> Result<(), WifiError> {
    use wl_nl80211::{Nl80211StationFlagUpdate, Nl80211StationSet};

    let flags = Nl80211StationFlagUpdate {
        mask: wl_nl80211::Nl80211StationFlags::Authorized,
        set: wl_nl80211::Nl80211StationFlags::Authorized,
    };
    let attrs = Nl80211StationSet::new(if_index, mac).flags2(flags).build();
    drain(handle.station_set(attrs).execute().await).await
}
