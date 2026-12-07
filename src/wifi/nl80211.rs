// SPDX-License-Identifier: Apache-2.0

use futures_util::{TryStream, TryStreamExt};
use netlink_packet_core::{
    DefaultNla, EthernetProtocol, NLA_F_NESTED, NLM_F_ACK, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload,
};
use netlink_packet_generic::GenlMessage;
use wl_nl80211::{
    Ieee80211CapabilityInfo, Ieee80211Element, Ieee80211Elements, Nl80211Attr,
    Nl80211BssInfo, Nl80211Command, Nl80211ConnectionHandle,
    Nl80211ControlPortFrame, Nl80211Error, Nl80211Handle, Nl80211Message,
    Nl80211ScanFlags,
};

use crate::{ETH_ALEN, ErrorKind, WifiError};

/// `NL80211_ATTR_STA_FLAGS2` (the driver must authorize the station for
/// data after a userspace 4-way handshake).
const NL80211_ATTR_STA_FLAGS2: u16 = 67;
/// `NL80211_ATTR_CONTROL_PORT`: keep the data port closed until
/// userspace authorizes the station.
pub(crate) const NL80211_ATTR_CONTROL_PORT: u16 = 68;
/// `BIT(NL80211_STA_FLAG_AUTHORIZED)`.
const NL80211_STA_FLAG_AUTHORIZED: u32 = 1 << 1;
/// `NL80211_ATTR_SCAN_SSIDS`: nested list of per-scan SSIDs.
const NL80211_ATTR_SCAN_SSIDS: u16 = 45;

/// Drain a nl80211 request stream until the kernel ACK/response is
/// consumed, converting errors into [`WifiError`].
pub(crate) async fn drain_request<S>(stream: S) -> Result<(), WifiError>
where
    S: TryStream<Ok = GenlMessage<Nl80211Message>, Error = Nl80211Error>
        + Unpin,
{
    let mut stream = stream;
    while let Some(_msg) = stream.try_next().await? {}
    Ok(())
}

/// Whether the netlink error is `-EALREADY` ("Operation already in
/// progress"), which `NL80211_CMD_AUTHENTICATE` returns while cfg80211
/// still holds a connection state for the interface. Netlink NACK codes
/// carry the negated errno.
fn is_ealready(e: &Nl80211Error) -> bool {
    matches!(
        e,
        Nl80211Error::NetlinkError(err)
            if err.code == std::num::NonZeroI32::new(-114)
    )
}

/// One nl80211 connection plus the interface/wiphy metadata shuli
/// resolved from it.
///
/// The connection owns both the generic request handle and the
/// connection handle (they share the same socket), so every nl80211
/// operation on an interface goes through this type instead of being
/// scattered across free helper functions.
#[derive(Debug)]
pub(crate) struct ShuliNl80211Connection {
    pub(crate) handle: Nl80211Handle,
    pub(crate) conn_handle: Nl80211ConnectionHandle,
    pub(crate) if_index: u32,
    pub(crate) mac: [u8; ETH_ALEN],
    pub(crate) wiphy_index: u32,
    pub(crate) wiphy_max_scan_count: u8,
}

impl ShuliNl80211Connection {
    /// Open a dedicated nl80211 connection for `iface_name` and resolve
    /// the interface metadata. Used by the standalone [`WifiClient::scan`]
    /// path, which must not share the client's multicast event socket.
    pub(crate) async fn new(iface_name: &str) -> Result<Self, WifiError> {
        let (conn, handle, _) = wl_nl80211::new_connection()
            .map_err(|e| WifiError::new(ErrorKind::Nl80211, e.to_string()))?;
        tokio::spawn(conn);
        let conn_handle = handle.connection();
        let (if_index, mac, wiphy_index) =
            get_if_index_and_mac(&handle, iface_name).await?;
        let wiphy_max_scan_count =
            wiphy_max_scan_count(&handle, wiphy_index).await?;
        Ok(Self {
            handle,
            conn_handle,
            if_index,
            mac,
            wiphy_index,
            wiphy_max_scan_count,
        })
    }

    /// Wrap an existing shared nl80211 handle (used by every interface
    /// of a multi-interface [`crate::WifiClient`]).
    ///
    /// The per-scan SSID cap is best-effort here: a wiphy that fails to
    /// answer keeps the previous wildcard-only fallback instead of
    /// failing the whole client.
    pub(crate) async fn from_handle(
        handle: Nl80211Handle,
        iface_name: &str,
    ) -> Result<Self, WifiError> {
        let conn_handle = handle.connection();
        let (if_index, mac, wiphy_index) =
            get_if_index_and_mac(&handle, iface_name).await?;
        let wiphy_max_scan_count =
            match wiphy_max_scan_count(&handle, wiphy_index).await {
                Ok(n) => n,
                Err(e) => {
                    log::debug!(
                        "could not query max scan SSIDs: {e}; using \
                         wildcard-only scans"
                    );
                    0
                }
            };
        Ok(Self {
            handle,
            conn_handle,
            if_index,
            mac,
            wiphy_index,
            wiphy_max_scan_count,
        })
    }

    // coverage: integration-only-start
    /// Trigger an active scan probing for `ssids` (all of them in one
    /// scan); `None` or an empty list performs a passive scan instead.
    /// `freqs` restricts the scan to the given channels - the fast path
    /// used by roaming, which only needs to re-check the frequencies where
    /// the ESS has already been seen instead of sweeping the whole band.
    pub(crate) async fn trigger_scan(
        &mut self,
        ssids: Option<&[String]>,
        freqs: Option<&[u32]>,
    ) -> Result<(), WifiError> {
        let mut builder = wl_nl80211::Nl80211Scan::new(self.if_index);
        match ssids {
            Some(ssids) if !ssids.is_empty() => {
                // `Nl80211Scan::new()` seeds a non-nested `ScanSsids`
                // attribute. Replace both forms; the builder keys its map by
                // the full attribute kind, including `NLA_F_NESTED`.
                builder = builder
                    .remove(NL80211_ATTR_SCAN_SSIDS)
                    .remove(NL80211_ATTR_SCAN_SSIDS | NLA_F_NESTED)
                    .replace(scan_ssids_attr(ssids))
                    .scan_flags(Nl80211ScanFlags::Colocated6Ghz);
                if ssids.iter().any(|ssid| !ssid.is_empty()) {
                    builder = builder.replace(Nl80211Attr::Ie(scan_ies()));
                }
            }
            _ => builder = builder.passive(true),
        }
        if let Some(freqs) = freqs {
            builder = builder.scan_frequencies(freqs.to_vec());
        }
        let attrs = builder.build();
        drain_request(self.handle.scan().trigger(attrs).execute().await).await
    }
    // coverage: integration-only-end

    /// Dump the current scan results for this interface.
    pub(crate) async fn get_scan_results(
        &mut self,
    ) -> Result<Vec<Vec<Nl80211BssInfo>>, WifiError> {
        let mut dump = self.handle.scan().dump(self.if_index).execute().await;
        let mut bss_list = Vec::new();
        while let Some(msg) = dump.try_next().await? {
            for attr in &msg.payload.attributes {
                if let Nl80211Attr::Bss(bss_infos) = attr {
                    bss_list.push(bss_infos.clone());
                }
            }
        }
        Ok(bss_list)
    }

    /// Tear down the current connection with `NL80211_CMD_DISCONNECT`.
    pub(crate) async fn disconnect(&mut self) -> Result<(), WifiError> {
        let attrs = wl_nl80211::Nl80211Disconnect::new(self.if_index).build();
        drain_request(self.conn_handle.disconnect(attrs).execute().await).await
    }

    /// Whether the kernel currently has a station entry for this
    /// interface.
    ///
    /// This is the `iw dev <iface> station dump` equivalent: a connected
    /// managed interface has one entry (the AP), a disconnected one has
    /// none. It reflects the kernel's own view of the association,
    /// unlike the client's cached state which can be stale after a
    /// missed disconnect event.
    pub(crate) async fn is_associated(&mut self) -> Result<bool, WifiError> {
        let mut dump =
            self.handle.station().dump(self.if_index).execute().await;
        Ok(dump.try_next().await?.is_some())
    }

    /// Send a `CMD_AUTHENTICATE`, recovering from a stale kernel
    /// association.
    ///
    /// cfg80211 rejects `CMD_AUTHENTICATE` with `-EALREADY` while it
    /// still holds a connection state for the interface (e.g. a previous
    /// daemon died without disconnecting, or a network update dropped
    /// the current SSID without a clean `CMD_DISCONNECT`). Disconnect to
    /// clear that state and retry once instead of letting the caller
    /// spin in an authenticate -> `-EALREADY` retry loop.
    pub(crate) async fn authenticate(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        match self.authenticate_raw(attrs.clone()).await {
            Ok(()) => Ok(()),
            Err(e) if is_ealready(&e) => {
                log::warn!(
                    "AUTHENTICATE rejected with -EALREADY (stale kernel \
                     association); disconnecting and retrying"
                );
                if let Err(e) = self.disconnect().await {
                    log::debug!(
                        "disconnect before the -EALREADY retry failed: {e}"
                    );
                }
                self.authenticate_raw(attrs).await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Send a `CMD_AUTHENTICATE` and return the raw nl80211 error so
    /// callers can tell `-EALREADY` (a stale kernel association) from
    /// transient failures.
    pub(crate) async fn authenticate_raw(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let mut stream = self.conn_handle.authenticate(attrs).execute().await;
        while let Some(_msg) = stream.try_next().await? {}
        Ok(())
    }

    pub(crate) async fn associate(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.associate(attrs).execute().await).await
    }

    /// Send `NL80211_CMD_CONNECT`, recovering from a stale kernel
    /// association the same way `authenticate()` does.
    pub(crate) async fn connect(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        match self.connect_raw(attrs.clone()).await {
            Ok(()) => Ok(()),
            Err(e) if is_ealready(&e) => {
                log::warn!(
                    "CONNECT rejected with -EALREADY (stale kernel \
                     association); disconnecting and retrying"
                );
                if let Err(e) = self.disconnect().await {
                    log::debug!(
                        "disconnect before the -EALREADY retry failed: {e}"
                    );
                }
                self.connect_raw(attrs).await?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn connect_raw(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let mut stream = self.conn_handle.connect(attrs).execute().await;
        while let Some(_msg) = stream.try_next().await? {}
        Ok(())
    }

    /// Authorize the station (`NL80211_CMD_SET_STATION`) so the driver
    /// opens the data port after a userspace 4-way handshake.
    pub(crate) async fn set_station_authorized(
        &mut self,
        bssid: [u8; ETH_ALEN],
    ) -> Result<(), WifiError> {
        let mut flags = Vec::with_capacity(8);
        flags.extend_from_slice(&NL80211_STA_FLAG_AUTHORIZED.to_ne_bytes());
        flags.extend_from_slice(&NL80211_STA_FLAG_AUTHORIZED.to_ne_bytes());
        let attrs = vec![
            Nl80211Attr::IfIndex(self.if_index),
            Nl80211Attr::Mac(bssid),
            Nl80211Attr::Other(DefaultNla::new(NL80211_ATTR_STA_FLAGS2, flags)),
        ];
        self.set_station_raw(attrs).await.map_err(Into::into)
    }

    async fn set_station_raw(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let nl_msg = Nl80211Message {
            cmd: Nl80211Command::SetStation,
            attributes: attrs,
        };
        let mut msg = NetlinkMessage::from(GenlMessage::from_payload(nl_msg));
        msg.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        let mut stream = self.handle.request(msg).await?;
        while let Some(response) = stream.try_next().await? {
            if let NetlinkPayload::Error(err) = response.payload {
                return Err(Nl80211Error::NetlinkError(err));
            }
        }
        Ok(())
    }

    pub(crate) async fn register_frame(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.register_frame(attrs).execute().await)
            .await
    }

    pub(crate) async fn send_frame(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.frame(attrs).execute().await).await
    }

    pub(crate) async fn send_ctrl_port_frame(
        &mut self,
        bssid: [u8; ETH_ALEN],
        frame: &[u8],
    ) -> Result<(), WifiError> {
        let attrs = Nl80211ControlPortFrame::new(self.if_index)
            .mac(bssid)
            .frame(frame.to_vec())
            .control_port_ethertype(EthernetProtocol::Pae)
            .build();
        drain_request(
            self.conn_handle.control_port_frame(attrs).execute().await,
        )
        .await
    }

    pub(crate) async fn new_key(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.new_key(attrs).execute().await).await
    }

    pub(crate) async fn set_wowlan(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.set_wowlan(attrs).execute().await).await
    }

    /// Configure the kernel connection quality monitor. Returns the raw
    /// nl80211 error so callers can distinguish `-EOPNOTSUPP` from
    /// transient setup failures.
    pub(crate) async fn set_cqm(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let mut stream = self.conn_handle.set_cqm(attrs).execute().await;
        while let Some(_msg) = stream.try_next().await? {}
        Ok(())
    }

    pub(crate) async fn set_pmksa(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.set_pmksa(attrs).execute().await).await
    }

    pub(crate) async fn del_pmksa(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.del_pmksa(attrs).execute().await).await
    }

    pub(crate) async fn set_rekey_offload(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), WifiError> {
        drain_request(self.conn_handle.set_rekey_offload(attrs).execute().await)
            .await
    }

    /// Start a hardware scheduled scan (PNO). Returns the raw nl80211
    /// error so callers can distinguish `-EOPNOTSUPP` from transient
    /// failures.
    pub(crate) async fn start_sched_scan(
        &mut self,
        attrs: Vec<Nl80211Attr>,
    ) -> Result<(), Nl80211Error> {
        let mut stream =
            self.handle.scan().schedule_start(attrs).execute().await;
        while let Some(_msg) = stream.try_next().await? {}
        Ok(())
    }

    /// Stop every hardware scheduled scan on this interface.
    pub(crate) async fn stop_sched_scan(&mut self) -> Result<(), WifiError> {
        drain_request(
            self.handle
                .scan()
                .schedule_stop_all(self.if_index)
                .execute()
                .await,
        )
        .await
    }
}

/// Extract the RSN element (ID 48) from a raw information-elements
/// buffer, including its ID and length octets.
pub(crate) fn extract_rsn_from_ies(ies: &[u8]) -> Option<Vec<u8>> {
    const ELEMENT_ID_RSN: u8 = 48;
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let end = offset + 2 + len;
        if end > ies.len() {
            break;
        }
        if id == ELEMENT_ID_RSN {
            return Some(ies[offset..end].to_vec());
        }
        offset = end;
    }
    None
}

/// RSNE to use for the 4-way Message 2 after a FullMAC CONNECT result.
///
/// Drivers may rewrite the association request IEs and report the final
/// bytes in `NL80211_ATTR_REQ_IE`. Prefer the RSNE found there, but keep
/// the locally built association RSNE when the report is absent,
/// truncated, or carries no RSN element.
pub(crate) fn rsn_from_req_ie_or(
    req_ies: Option<&[u8]>,
    fallback: &[u8],
) -> Vec<u8> {
    req_ies
        .and_then(extract_rsn_from_ies)
        .unwrap_or_else(|| fallback.to_vec())
}

/// Extract the SSID from a raw information-elements buffer.
pub(crate) fn extract_ssid_from_ies(ies: &[u8]) -> Option<String> {
    let elements = Ieee80211Elements::parse(ies).ok()?;
    for element in elements.0 {
        if let Ieee80211Element::Ssid(ssid) = element {
            return ssid.as_str().map(str::to_string);
        }
    }
    None
}

/// Extract signal strength in dBm from a BSS info entry list. The kernel
/// reports scan BSS signal in mBm (100 * dBm); convert it to dBm so the
/// value matches its name everywhere it is stored and logged.
pub(crate) fn extract_signal_dbm(bss: &[Nl80211BssInfo]) -> Option<i32> {
    for info in bss {
        if let Nl80211BssInfo::SignalMbm(signal) = info {
            return Some(*signal / 100);
        }
    }
    None
}

/// Extract frequency from a BSS info entry list.
pub(crate) fn extract_freq(bss: &[Nl80211BssInfo]) -> Option<u32> {
    for info in bss {
        if let Nl80211BssInfo::Frequency(freq) = info {
            return Some(*freq);
        }
    }
    None
}

/// Extract raw IEs from a BSS info entry list (probe response or beacon).
pub(crate) fn extract_ies(bss: &[Nl80211BssInfo]) -> Option<&[u8]> {
    for info in bss {
        match info {
            Nl80211BssInfo::RawInformationElements(ies) => return Some(ies),
            Nl80211BssInfo::RawBeaconInformationElements(ies) => {
                return Some(ies);
            }
            _ => {}
        }
    }
    None
}

/// Whether the BSS privacy bit is set (WEP or an RSNE-protected BSS).
pub(crate) fn extract_privacy(bss: &[Nl80211BssInfo]) -> bool {
    for info in bss {
        if let Nl80211BssInfo::Capability(capability) = info {
            return capability.contains(Ieee80211CapabilityInfo::Privacy);
        }
    }
    false
}

/// Extract BSSID from a BSS info entry list.
pub(crate) fn extract_bssid(bss: &[Nl80211BssInfo]) -> Option<[u8; 6]> {
    for info in bss {
        if let Nl80211BssInfo::Bssid(bssid) = info {
            return Some(*bssid);
        }
    }
    None
}

async fn get_if_index_and_mac(
    handle: &Nl80211Handle,
    ifname: &str,
) -> Result<(u32, [u8; ETH_ALEN], u32), WifiError> {
    let mut dump = handle.interface().get(vec![]).execute().await;
    while let Some(msg) = dump.try_next().await? {
        if msg.payload.attributes.iter().any(
            |attr| matches!(attr, Nl80211Attr::IfName(name) if name == ifname),
        ) {
            let mut index = 0;
            let mut mac = [0u8; ETH_ALEN];
            let mut wiphy = None;
            for attr in &msg.payload.attributes {
                if let Nl80211Attr::IfIndex(idx) = attr {
                    index = *idx;
                } else if let Nl80211Attr::Mac(mac_addr) = attr {
                    mac.copy_from_slice(mac_addr);
                } else if let Nl80211Attr::Wiphy(w) = attr {
                    wiphy = Some(*w);
                }
            }
            if index != 0 && mac != [0u8; ETH_ALEN] {
                return match wiphy {
                    Some(w) => Ok((index, mac, w)),
                    None => Err(WifiError::new(
                        ErrorKind::Nl80211,
                        format!(
                            "interface {ifname}: wiphy index missing from \
                             netlink message: {msg:?}",
                        ),
                    )),
                };
            } else {
                return Err(WifiError::new(
                    ErrorKind::InterfaceNotFound,
                    format!(
                        "interface {ifname}: index or mac not found in \
                         netlink message: {msg:?}",
                    ),
                ));
            }
        }
    }
    Err(WifiError::new(
        ErrorKind::InterfaceNotFound,
        format!("interface {ifname} not found"),
    ))
}

/// IEs used when a scan asks the driver to send directed probes.
///
/// The MT7921U firmware only emits directed probe requests during a hardware
/// scan when the scan IE buffer contains a P2P Capability attribute. Keep the
/// capability at zero: this is a probe-template workaround, not an
/// advertisement that shuli implements Wi-Fi Direct. Also carry the extended
/// capabilities wpa_supplicant uses in its probe requests.
fn scan_ies() -> Vec<u8> {
    vec![
        0x7f, 0x0b, 0x04, 0x00, 0x0a, 0x02, 0x01, 0x00, 0x40, 0x40, 0x00, 0x00,
        0x20, // Extended Capabilities
        0xdd, 0x08, 0x50, 0x6f, 0x9a, 0x09, 0x02, 0x02, 0x00,
        0x00, // P2P Capability (device 0, group 0)
    ]
}

pub(crate) fn hidden_scan_ies_attr() -> Nl80211Attr {
    Nl80211Attr::Ie(scan_ies())
}

/// Build `NL80211_ATTR_SCAN_SSIDS` with the nested flag the kernel
/// expects for the list of per-scan SSIDs.
///
/// `netlink-packet-nl80211`'s `Nl80211Attr::ScanSsids` emits the same child
/// attributes without `NLA_F_NESTED`. cfg80211 accepts the request but
/// ignores the SSID list, which turns a hidden-network scan into a passive
/// scan. Emit the attribute ourselves until the crate marks it nested.
pub(crate) fn scan_ssids_attr(ssids: &[String]) -> Nl80211Attr {
    let mut value = Vec::new();
    for (index, ssid) in ssids.iter().enumerate() {
        let length = 4 + ssid.len();
        value.extend_from_slice(&(length as u16).to_ne_bytes());
        value.extend_from_slice(&((index as u16 + 1).to_ne_bytes()));
        value.extend_from_slice(ssid.as_bytes());
        while !value.len().is_multiple_of(4) {
            value.push(0);
        }
    }
    Nl80211Attr::Other(DefaultNla::new(
        NL80211_ATTR_SCAN_SSIDS | NLA_F_NESTED,
        value,
    ))
}

/// The maximum number of SSIDs the wiphy accepts in one scan request
/// (`NL80211_ATTR_MAX_NUM_SCAN_SSIDS`). Returns 0 when the kernel did
/// not advertise the attribute.
async fn wiphy_max_scan_count(
    handle: &Nl80211Handle,
    wiphy_idx: u32,
) -> Result<u8, WifiError> {
    let mut dump = handle.wiphy().get().wiphy_index(wiphy_idx).execute().await;
    while let Some(msg) = dump.try_next().await? {
        for attr in &msg.payload.attributes {
            if let Nl80211Attr::MaxNumScanSsids(n) = attr {
                return Ok(*n);
            }
        }
    }
    Ok(0)
}

#[cfg(test)]
#[path = "unit_tests/nl80211.rs"]
mod unit_tests;
