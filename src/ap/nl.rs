// SPDX-License-Identifier: Apache-2.0

//! Small nl80211/netdev helpers used by the AP runtime.
//!
//! Dump requests must be read to completion. The kernel allows only one
//! active netlink dump per socket, so abandoning a dump after its first
//! matching message makes the next dump on that socket fail with `EBUSY`.

use std::{ffi::CString, path::Path, time::Duration};

use futures_util::{StreamExt, TryStreamExt};
use netlink_packet_core::Parseable;
use wl_nl80211::{
    Ieee80211ElementVhtCap, Nl80211AclPolicy, Nl80211Attr, Nl80211AttrsBuilder,
    Nl80211BandAttr, Nl80211ChannelWidth, Nl80211Command, Nl80211Error,
    Nl80211Event, Nl80211EventKind, Nl80211ExtFeature, Nl80211Features,
    Nl80211FrequencyAttr, Nl80211Handle, Nl80211Iftype, Nl80211MacAcl,
    Nl80211MulticastGroup, Nl80211NewInterface, Nl80211RadarDetect, Nl80211Reg,
    Nl80211RegRule, Nl80211RegRuleAttr, Nl80211RegisterFrame,
};

use crate::{ApError, ApErrorKind};

const REGULATORY_SETTLE_TIMEOUT: Duration = Duration::from_secs(10);
const REGULATORY_DB_PATHS: [&str; 3] = [
    "/lib/firmware/regulatory.db",
    "/usr/lib/firmware/regulatory.db",
    "/usr/local/lib/firmware/regulatory.db",
];

/// Convert an ACK-only nl80211 request result into [`ApError`].
pub(crate) async fn drain(
    result: Result<(), Nl80211Error>,
) -> Result<(), ApError> {
    result.map_err(Into::into)
}

/// Ask cfg80211 to apply a two-letter regulatory country.
pub(crate) async fn set_regulatory_country(
    handle: &mut Nl80211Handle,
    country: [u8; 2],
) -> Result<(), ApError> {
    if get_regulatory_country(handle).await? == Some(country) {
        return Ok(());
    }
    // Subscribe before sending the request so the kernel's asynchronous
    // regulatory change event cannot be missed.
    let (connection, _event_handle, mut events) =
        wl_nl80211::new_multicast_connection(&[
            Nl80211MulticastGroup::Regulatory,
        ])
        .await
        .map_err(|e| {
            ApError::new(
                ApErrorKind::Nl80211,
                format!("failed to subscribe to regulatory events: {e}"),
            )
        })?;
    tokio::spawn(connection);

    drain(
        handle
            .reg()
            .set(Nl80211Reg::new(country).build())
            .execute()
            .await,
    )
    .await
    .map_err(|e| {
        ApError::new(
            e.kind,
            format!(
                "failed to set regulatory country {}: {}",
                String::from_utf8_lossy(&country),
                e.msg
            ),
        )
    })?;

    let deadline = tokio::time::Instant::now() + REGULATORY_SETTLE_TIMEOUT;
    loop {
        if get_regulatory_country(handle).await? == Some(country) {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, events.next()).await {
            Ok(Some(Ok((message, _)))) => match Nl80211Event::parse(message) {
                Ok(event)
                    if matches!(
                        event.kind,
                        Nl80211EventKind::RegChange(_)
                            | Nl80211EventKind::WiphyRegChange(_)
                    ) => {}
                _ => continue,
            },
            Ok(Some(Err(_))) | Ok(None) | Err(_) => break,
        }
    }
    let current = get_regulatory_country(handle).await?;
    Err(ApError::new(
        ApErrorKind::Nl80211,
        regulatory_country_error(country, current, regulatory_db_missing()),
    ))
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
) -> Result<(), ApError> {
    let attrs = Nl80211RadarDetect::new(if_index)
        .frequency(freq)
        .channel_width(width)
        .center_frequency(center_freq1)
        .build();
    drain(handle.ap().radar_detect(attrs).execute().await)
        .await
        .map_err(|e| {
            ApError::new(
                e.kind,
                format!("failed to start radar detection: {}", e.msg),
            )
        })
}

/// Wait until cfg80211 marks a DFS channel available after CAC.
pub(crate) async fn wait_dfs_available(
    handle: &mut Nl80211Handle,
    freq: u32,
    cac_time_ms: u32,
) -> Result<(), ApError> {
    let wait_ms = cac_time_ms.saturating_add(10_000).max(60_000);
    let attempts = wait_ms.div_ceil(500);
    for _ in 0..attempts {
        if dfs_channel_available(handle, freq).await? {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    Err(ApError::new(
        ApErrorKind::Nl80211,
        format!("DFS CAC did not finish on {freq} MHz"),
    ))
}

async fn dfs_channel_available(
    handle: &mut Nl80211Handle,
    freq: u32,
) -> Result<bool, ApError> {
    let mut dump = handle.wiphy().get().execute().await;
    let mut available = false;
    while let Some(message) = dump.try_next().await? {
        if message.payload.cmd != Nl80211Command::NewWiphy {
            continue;
        }
        for attr in &message.payload.attributes {
            let Nl80211Attr::WiphyBands(bands) = attr else {
                continue;
            };
            for band in bands {
                for info in &band.attributes {
                    let Nl80211BandAttr::Freqs(entries) = info else {
                        continue;
                    };
                    for entry in entries {
                        let selected = entry.attributes.iter().any(|info| {
                            matches!(
                                info,
                                Nl80211FrequencyAttr::Freq(value)
                                    if *value == freq
                            )
                        });
                        if selected
                            && entry.attributes.iter().any(|info| {
                                matches!(
                                    info,
                                    Nl80211FrequencyAttr::DfsState(state)
                                        if u32::from(*state) == 2
                                )
                            })
                        {
                            available = true;
                        }
                    }
                }
            }
        }
    }
    Ok(available)
}

/// Program the kernel/driver station MAC ACL.
pub(crate) async fn set_mac_acl(
    handle: &mut Nl80211Handle,
    if_index: u32,
    policy: u32,
    macs: &[[u8; 6]],
) -> Result<(), ApError> {
    let attrs = Nl80211MacAcl::new(if_index)
        .policy(Nl80211AclPolicy::from(policy))
        .macs(macs.to_vec())
        .build();
    drain(handle.ap().set_mac_acl(attrs).execute().await)
        .await
        .map_err(|e| {
            ApError::new(
                e.kind,
                format!("failed to set station MAC ACL: {}", e.msg),
            )
        })
}

async fn get_regulatory_country(
    handle: &mut Nl80211Handle,
) -> Result<Option<[u8; 2]>, ApError> {
    let mut responses = handle.reg().get().execute().await;
    while let Some(message) = responses.try_next().await? {
        if message.payload.cmd != Nl80211Command::GetReg {
            continue;
        }
        for attr in &message.payload.attributes {
            if let Nl80211Attr::RegAlpha2(country) = attr {
                return Ok(Some(*country));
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
) -> Result<Vec<RegRule>, ApError> {
    let mut responses = handle.reg().get().execute().await;
    let mut rules = Vec::new();
    while let Some(message) = responses.try_next().await? {
        if message.payload.cmd != Nl80211Command::GetReg {
            continue;
        }
        for attr in &message.payload.attributes {
            if let Nl80211Attr::RegRules(wl_rules) = attr {
                for rule in wl_rules {
                    rules.push(reg_rule_from_wl(rule)?);
                }
            }
        }
    }
    Ok(rules)
}

fn reg_rule_from_wl(rule: &Nl80211RegRule) -> Result<RegRule, ApError> {
    let mut flags = 0u32;
    let mut start = None;
    let mut end = None;
    let mut max_bw = 0u32;
    let mut max_eirp = 0i32;
    for attr in rule.0.iter() {
        match attr {
            Nl80211RegRuleAttr::Flags(value) => flags = value.bits(),
            Nl80211RegRuleAttr::FreqRangeStart(value) => start = Some(*value),
            Nl80211RegRuleAttr::FreqRangeEnd(value) => end = Some(*value),
            Nl80211RegRuleAttr::FreqRangeMaxBw(value) => max_bw = *value,
            Nl80211RegRuleAttr::PowerRuleMaxEirp(value) => {
                max_eirp = *value as i32
            }
            _ => {}
        }
    }
    let start = start.ok_or_else(|| {
        ApError::new(
            ApErrorKind::Nl80211,
            "regulatory rule has no start frequency".to_string(),
        )
    })?;
    let end = end.ok_or_else(|| {
        ApError::new(
            ApErrorKind::Nl80211,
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

/// Resolve a wiphy name (`phyN`) to its wiphy index.
pub(crate) async fn resolve_wiphy(
    handle: &mut Nl80211Handle,
    name: &str,
) -> Result<u32, ApError> {
    let wiphys = handle.wiphy().get().execute_parsed().await?;
    if let Some(wiphy) = wiphys
        .into_iter()
        .find(|wiphy| wiphy.wiphy_name.as_deref() == Some(name))
    {
        return wiphy.wiphy.ok_or_else(|| {
            ApError::new(
                ApErrorKind::Nl80211,
                format!("wiphy {name} has no index"),
            )
        });
    }
    Err(ApError::new(
        ApErrorKind::InterfaceNotFound,
        format!("wiphy {name} not found"),
    ))
}

/// Resolve a wiphy name; when no name is given use the wiphy of `iface`.
pub(crate) async fn resolve_radio_wiphy(
    handle: &mut Nl80211Handle,
    phy: Option<&str>,
    iface: Option<&str>,
) -> Result<u32, ApError> {
    if let Some(phy) = phy {
        return resolve_wiphy(handle, phy).await;
    }
    let iface = iface.ok_or_else(|| {
        ApError::new(
            ApErrorKind::InvalidConfig,
            "radio needs either a phy or an interface",
        )
    })?;
    let if_index = if_index(iface)?;
    let wiphys = handle
        .wiphy()
        .get()
        .if_index(if_index)
        .execute_parsed()
        .await?;
    wiphys
        .into_iter()
        .find_map(|wiphy| wiphy.wiphy)
        .ok_or_else(|| {
            ApError::new(
                ApErrorKind::InterfaceNotFound,
                format!("could not resolve the wiphy of {iface}"),
            )
        })
}

/// Whether `wiphy` advertises AP-side U-APSD support.
pub(crate) async fn wiphy_supports_ap_uapsd(
    handle: &mut Nl80211Handle,
    wiphy: u32,
) -> Result<bool, ApError> {
    let mut dump = handle.wiphy().get().execute().await;
    let mut supported = None;
    while let Some(msg) = dump.try_next().await? {
        if !matches!(msg.payload.cmd, Nl80211Command::NewWiphy) {
            continue;
        }
        let attrs = &msg.payload.attributes;
        let index = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(index),
            _ => None,
        });
        if index == Some(&wiphy) {
            let message_supported = attrs
                .iter()
                .any(|attr| matches!(attr, Nl80211Attr::SupportApUapsd));
            supported = Some(supported.unwrap_or(false) || message_supported);
        }
    }
    supported.ok_or_else(|| {
        ApError::new(
            ApErrorKind::InterfaceNotFound,
            format!("wiphy {wiphy} disappeared while reading U-APSD support"),
        )
    })
}

/// Whether `wiphy` advertises AP-side beacon protection.
fn has_beacon_protection(attrs: &[Nl80211Attr]) -> bool {
    attrs.iter().any(|attr| {
        matches!(
            attr,
            Nl80211Attr::ExtFeatures(features)
                if features.contains(&Nl80211ExtFeature::BeaconProtection)
        )
    })
}

/// Whether `wiphy` advertises AP-side beacon protection.
pub(crate) async fn wiphy_supports_beacon_protection(
    handle: &mut Nl80211Handle,
    wiphy: u32,
) -> Result<bool, ApError> {
    let mut dump = handle.wiphy().get().execute().await;
    let mut supported = None;
    while let Some(msg) = dump.try_next().await? {
        if !matches!(msg.payload.cmd, Nl80211Command::NewWiphy) {
            continue;
        }
        let attrs = &msg.payload.attributes;
        let index = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(index),
            _ => None,
        });
        if index == Some(&wiphy) {
            let message_supported = has_beacon_protection(attrs);
            supported = Some(supported.unwrap_or(false) || message_supported);
        }
    }
    supported.ok_or_else(|| {
        ApError::new(
            ApErrorKind::InterfaceNotFound,
            format!(
                "wiphy {wiphy} disappeared while reading beacon-protection \
                 support"
            ),
        )
    })
}

/// Whether `wiphy` advertises the kernel station inactivity timer.
pub(crate) async fn wiphy_supports_inactivity_timer(
    handle: &mut Nl80211Handle,
    wiphy: u32,
) -> Result<bool, ApError> {
    let mut dump = handle.wiphy().get().execute().await;
    let mut supported = None;
    while let Some(msg) = dump.try_next().await? {
        if !matches!(msg.payload.cmd, Nl80211Command::NewWiphy) {
            continue;
        }
        let attrs = &msg.payload.attributes;
        let index = attrs.iter().find_map(|attr| match attr {
            Nl80211Attr::Wiphy(index) => Some(index),
            _ => None,
        });
        if index == Some(&wiphy) {
            let message_supported = attrs.iter().any(|attr| {
                matches!(
                    attr,
                    Nl80211Attr::FeatureFlags(features)
                        if features.contains(Nl80211Features::InactivityTimer)
                )
            });
            supported = Some(supported.unwrap_or(false) || message_supported);
        }
    }
    supported.ok_or_else(|| {
        ApError::new(
            ApErrorKind::InterfaceNotFound,
            format!(
                "wiphy {wiphy} disappeared while reading inactivity-timer \
                 support"
            ),
        )
    })
}

/// Whether a network interface with `name` exists.
pub(crate) fn interface_exists(name: &str) -> bool {
    let Ok(name) = CString::new(name) else {
        return false;
    };
    unsafe { libc::if_nametoindex(name.as_ptr()) != 0 }
}

/// Interface index of `name`.
pub(crate) fn if_index(name: &str) -> Result<u32, ApError> {
    let cname = CString::new(name).map_err(|e| {
        ApError::new(
            ApErrorKind::InvalidConfig,
            format!("invalid interface name {name}: {e}"),
        )
    })?;
    let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
    if index == 0 {
        return Err(ApError::new(
            ApErrorKind::InterfaceNotFound,
            format!(
                "interface {name} not found: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(index)
}

/// MAC address of an interface, read from sysfs.
pub(crate) fn interface_mac(name: &str) -> Result<[u8; 6], ApError> {
    let path = format!("/sys/class/net/{name}/address");
    let text = std::fs::read_to_string(&path).map_err(|e| {
        ApError::new(ApErrorKind::Io, format!("failed to read {path}: {e}"))
    })?;
    let mut mac = [0u8; 6];
    for (i, part) in text.trim().split(':').enumerate() {
        if i >= 6 {
            break;
        }
        mac[i] = u8::from_str_radix(part, 16).map_err(|e| {
            ApError::new(
                ApErrorKind::Io,
                format!("invalid MAC address in {path}: {e}"),
            )
        })?;
    }
    Ok(mac)
}

/// Bring a network interface up or down.
pub(crate) fn set_link_up(name: &str, up: bool) -> Result<(), ApError> {
    let cname = CString::new(name).map_err(|e| {
        ApError::new(
            ApErrorKind::InvalidConfig,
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

fn io_error(what: &str) -> ApError {
    ApError::new(
        ApErrorKind::Io,
        format!("{what}: {}", std::io::Error::last_os_error()),
    )
}

/// Attach an AP interface to a Linux bridge.
pub(crate) async fn attach_to_bridge(
    interface: &str,
    bridge: &str,
) -> Result<(), ApError> {
    use rtnetlink::{LinkUnspec, new_connection};

    if interface == bridge {
        return Err(ApError::new(
            ApErrorKind::InvalidConfig,
            format!("interface {interface} cannot be its own bridge"),
        ));
    }
    let (connection, handle, _) = new_connection().map_err(|e| {
        ApError::new(ApErrorKind::Nl80211, format!("rtnetlink: {e}"))
    })?;
    tokio::spawn(connection);
    let mut bridge_links = handle
        .link()
        .dump()
        .match_name(bridge.to_string())
        .execute();
    let bridge_link = bridge_links
        .try_next()
        .await
        .map_err(|e| {
            ApError::new(
                ApErrorKind::Nl80211,
                format!("look up bridge {bridge}: {e}"),
            )
        })?
        .ok_or_else(|| {
            ApError::new(
                ApErrorKind::InterfaceNotFound,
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
            ApError::new(
                ApErrorKind::Nl80211,
                format!("attach {interface} to bridge {bridge}: {e}"),
            )
        })
}

/// Create an AP-mode interface on `wiphy`.
pub(crate) async fn create_interface(
    handle: &mut Nl80211Handle,
    wiphy: u32,
    name: &str,
    bssid: [u8; 6],
) -> Result<(), ApError> {
    let attrs =
        Nl80211NewInterface::new(wiphy, Nl80211Iftype::Ap, name.to_string())
            .replace(Nl80211Attr::Mac(bssid))
            .build();
    drain(handle.interface().add(attrs).execute().await).await
}

/// Delete a wireless interface.
pub(crate) async fn delete_interface(
    handle: &mut Nl80211Handle,
    if_index: u32,
) -> Result<(), ApError> {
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
) -> Result<u32, ApError> {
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
        _ => Err(ApError::new(
            ApErrorKind::InvalidConfig,
            format!("unsupported hw_mode {hw_mode}"),
        )),
    }
}

fn invalid_channel(channel: u32, hw_mode: &str) -> ApError {
    ApError::new(
        ApErrorKind::InvalidConfig,
        format!("invalid channel {channel} for hw_mode {hw_mode}"),
    )
}

/// Send one management frame on `if_index`.
pub(crate) async fn send_frame(
    handle: &mut Nl80211Handle,
    if_index: u32,
    freq: u32,
    frame: Vec<u8>,
) -> Result<(), ApError> {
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
) -> Result<(), ApError> {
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
) -> Result<u64, ApError> {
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
    Err(ApError::new(
        ApErrorKind::Nl80211,
        format!("no wdev identifier for interface index {if_index}"),
    ))
}

/// Delete a station entry from an AP interface.
pub(crate) async fn delete_station(
    handle: &mut Nl80211Handle,
    if_index: u32,
    mac: [u8; 6],
) -> Result<(), ApError> {
    drain(
        handle
            .station()
            .delete(vec![Nl80211Attr::IfIndex(if_index), Nl80211Attr::Mac(mac)])
            .execute()
            .await,
    )
    .await
}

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
) -> Result<(), ApError> {
    use wl_nl80211::{
        Nl80211StaFlagUpdate, Nl80211StaFlags, Nl80211StationAdd,
    };

    let mut set = Nl80211StaFlags::empty();
    let mut mask = Nl80211StaFlags::empty();
    if authenticated {
        set |= Nl80211StaFlags::Authenticated;
        mask |= Nl80211StaFlags::Authenticated;
    }
    if authorized {
        set |= Nl80211StaFlags::Authorized;
        mask |= Nl80211StaFlags::Authorized;
    }
    if mfp {
        set |= Nl80211StaFlags::Mfp;
        mask |= Nl80211StaFlags::Mfp;
    }
    if phy.wmm {
        set |= Nl80211StaFlags::Wme;
        mask |= Nl80211StaFlags::Wme;
    }
    set |= Nl80211StaFlags::Associated;
    mask |= Nl80211StaFlags::Associated;

    let flags = Nl80211StaFlagUpdate { mask, set };
    let mut builder = Nl80211StationAdd::new(if_index, mac)
        .aid(aid)
        .listen_interval(listen_interval)
        .capability(wl_nl80211::Ieee80211CapabilityInfo::from_bits_retain(
            capability,
        ))
        .supported_rates(supported_rates.to_vec())
        .flags2(flags);
    if let Some(ht) = &phy.ht {
        let capability = wl_nl80211::Ieee80211ElementHtCap::parse(
            ht.as_slice(),
        )
        .map_err(|e| {
            ApError::new(
                ApErrorKind::Nl80211,
                format!("invalid HT capability: {e}"),
            )
        })?;
        builder = builder.ht_capability(capability);
    }
    if let Some(vht) = &phy.vht {
        let capability = Ieee80211ElementVhtCap::parse(vht.as_slice())
            .map_err(|e| {
                ApError::new(
                    ApErrorKind::Nl80211,
                    format!("invalid VHT capability: {e}"),
                )
            })?;
        builder = builder.replace(Nl80211Attr::VhtCapability(capability));
    }
    if let Some(he) = &phy.he {
        let capability = wl_nl80211::Ieee80211ElementHeCap::parse(
            he.as_slice(),
        )
        .map_err(|e| {
            ApError::new(
                ApErrorKind::Nl80211,
                format!("invalid HE capability: {e}"),
            )
        })?;
        builder = builder.he_capability(capability);
    }
    if let Some(eht) = &phy.eht {
        builder = builder.replace(Nl80211Attr::EhtCapability(eht.clone()));
    }
    let attrs = builder.build();
    match drain(handle.station().add(attrs.clone()).execute().await).await {
        Ok(()) => Ok(()),
        Err(e) if e.msg.contains("File exists") => {
            // A stale station entry (e.g. from a client that disconnected
            // without a visible deauthentication frame) makes the kernel
            // reject the new association. Replace it.
            let _ = delete_station(handle, if_index, mac).await;
            drain(handle.station().add(attrs).execute().await).await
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
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Result<(), ApError> {
    let attrs = ptk_attrs(if_index, mac, tk, cipher);
    drain(handle.connection().new_key(attrs).execute().await).await
}

fn ptk_attrs(
    if_index: u32,
    mac: [u8; 6],
    tk: &[u8],
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Vec<Nl80211Attr> {
    wl_nl80211::Nl80211Key::new_ptk(if_index, mac, tk.to_vec())
        .cipher(cipher)
        .default_types(vec![wl_nl80211::Nl80211KeyDefaultType::Unicast])
        .build()
}

/// Install the group temporal key (GTK).
pub(crate) async fn install_gtk(
    handle: &mut Nl80211Handle,
    if_index: u32,
    gtk: &[u8],
    index: u8,
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Result<(), ApError> {
    let attrs = gtk_attrs(if_index, gtk, index, cipher);
    drain(handle.connection().new_key(attrs).execute().await).await?;
    drain(
        handle
            .connection()
            .set_key(gtk_default_attrs(if_index, index))
            .execute()
            .await,
    )
    .await
}

fn gtk_attrs(
    if_index: u32,
    gtk: &[u8],
    index: u8,
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Vec<Nl80211Attr> {
    wl_nl80211::Nl80211Key::new_gtk(if_index, gtk.to_vec(), index)
        .cipher(cipher)
        .build()
}

fn gtk_default_attrs(if_index: u32, index: u8) -> Vec<Nl80211Attr> {
    wl_nl80211::Nl80211Key::new(if_index)
        .key_index(index)
        .default(true)
        .default_types(vec![wl_nl80211::Nl80211KeyDefaultType::Multicast])
        .build()
}

fn igtk_default_attrs(if_index: u32, index: u8) -> Vec<Nl80211Attr> {
    wl_nl80211::Nl80211Key::new(if_index)
        .key_index(index)
        .default_mgmt(true)
        .build()
}

fn bigtk_default_attrs(if_index: u32, index: u8) -> Vec<Nl80211Attr> {
    wl_nl80211::Nl80211Key::new(if_index)
        .key_index(index)
        .default_beacon(true)
        .default_types(vec![wl_nl80211::Nl80211KeyDefaultType::Multicast])
        .build()
}

/// Install the integrity group temporal key (IGTK) with `cipher`.
pub(crate) async fn install_igtk(
    handle: &mut Nl80211Handle,
    if_index: u32,
    igtk: &[u8],
    index: u8,
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Result<(), ApError> {
    let attrs = wl_nl80211::Nl80211Key::new_igtk(
        if_index,
        igtk.to_vec(),
        index,
        vec![0u8; 6],
    )
    .cipher(cipher)
    .build();
    drain(handle.connection().new_key(attrs).execute().await).await?;
    drain(
        handle
            .connection()
            .set_key(igtk_default_attrs(if_index, index))
            .execute()
            .await,
    )
    .await
}

/// Install the Beacon Integrity GTK (BIGTK) and mark it as the default
/// beacon key.
pub(crate) async fn install_bigtk(
    handle: &mut Nl80211Handle,
    if_index: u32,
    bigtk: &[u8],
    index: u8,
    cipher: wl_nl80211::Ieee80211CipherSuite,
) -> Result<(), ApError> {
    let attrs = wl_nl80211::Nl80211Key::new_bigtk(
        if_index,
        bigtk.to_vec(),
        index,
        vec![0u8; 6],
    )
    .cipher(cipher)
    .default_types(vec![wl_nl80211::Nl80211KeyDefaultType::Multicast])
    .default_beacon(true)
    .build();
    drain(handle.connection().new_key(attrs).execute().await).await?;
    drain(
        handle
            .connection()
            .set_key(bigtk_default_attrs(if_index, index))
            .execute()
            .await,
    )
    .await
}

/// Authorize a station after the 4-way handshake.
pub(crate) async fn set_station_authorized(
    handle: &mut Nl80211Handle,
    if_index: u32,
    mac: [u8; 6],
) -> Result<(), ApError> {
    use wl_nl80211::{Nl80211StaFlagUpdate, Nl80211StationSet};

    let flags = Nl80211StaFlagUpdate {
        mask: wl_nl80211::Nl80211StaFlags::Authorized,
        set: wl_nl80211::Nl80211StaFlags::Authorized,
    };
    let attrs = Nl80211StationSet::new(if_index, mac).flags2(flags).build();
    drain(handle.station().set(attrs).execute().await).await
}

#[cfg(test)]
#[path = "unit_tests/nl.rs"]
mod unit_tests;
