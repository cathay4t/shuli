// SPDX-License-Identifier: Apache-2.0

//! Scan flow: trigger a scan, wait for results, then pick the strongest BSS
//! matching the configured SSIDs. When a network is marked `prefered`, its
//! strongest BSS wins over a stronger BSS of a non-preferred SSID whenever
//! the preferred SSID is found.

use std::collections::{HashMap, HashSet};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use wl_nl80211::{
    ELEMENT_ID_MDIE, ELEMENT_ID_RSN, ELEMENT_ID_RSN_EXT, Ieee80211AkmSuite,
    Ieee80211CipherSuite, Ieee80211ElementBuffer, Ieee80211ElementRsn,
    Ieee80211RsnCapbilities, Nl80211BssInfo, Nl80211Event,
    ap_rsne_supports_ext_key_id, ap_rsne_supports_ocv,
    ap_rsnxe_supports_sae_h2e, ap_supports_btm, ap_supports_rm_neighbor_report,
    ie_at, parse_group_mgmt_cipher, parse_mdie,
};

use crate::{
    DEFAULT_SWITCH_SSID_LOWER_THAN_DBM, ETH_ALEN, ErrorKind, NetworkConfig,
    ShuliNl80211Connection, WifiClient, WifiError, WifiIface, WifiState,
    client::{MlmeMode, WifiEvent},
    nl80211::{
        extract_bssid, extract_freq, extract_ies, extract_privacy,
        extract_signal_dbm, extract_ssid_from_ies,
    },
};

const SCAN_SLEEP_SECS: u64 = 3;
/// Cap on specific-SSID probes in one scan request, matching
/// wpa_supplicant's `WPAS_MAX_SCAN_SSIDS` (16): shuli never asks a
/// driver for more hidden SSIDs than the reference implementation would.
const MAX_SCAN_SSIDS: usize = 16;
/// Bounds how long [`WifiIface::wait_scan_finish`] waits for the
/// `NL80211_CMD_NEW_SCAN_RESULTS` completion event before giving up and
/// dumping the scan results anyway.  Generous on purpose: the event is the
/// completion signal (a busy environment can keep a scan running for
/// several seconds), the timeout only guards against a missed event.
const SCAN_COMPLETE_TIMEOUT_SECS: u64 = 15;

/// Security type detected from the BSS's RSNE in scan results.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SecurityType {
    /// No RSNE — open / no encryption.
    #[default]
    Open,
    /// RSNE with AKM 00-0F-AC:2 — WPA2-PSK.
    Wpa2Psk,
    /// RSNE with AKM 00-0F-AC:6 — WPA2-Personal with SHA-256
    /// algorithms (PSK-SHA256): KDF-Hash-Length + AES-CMAC.
    Wpa2PskSha256,
    /// RSNE with AKM 00-0F-AC:1 — WPA2-Enterprise (802.1X).
    Wpa2Ent,
    /// RSNE with AKM 00-0F-AC:5 — WPA2-Enterprise with SHA-256
    /// algorithms (802.1X-SHA256).
    Wpa2EntSha256,
    /// RSNE with AKM 00-0F-AC:18 — OWE (opportunistic encryption).
    Owe,
    /// RSNE with AKM 00-0F-AC:8 — WPA3-SAE.
    Sae,
    /// RSNE with AKM 00-0F-AC:4 — FT over WPA2-PSK (802.11r).
    FtPsk,
    /// RSNE with AKM 00-0F-AC:9 — FT over WPA3-SAE (802.11r).
    FtSae,
    /// RSNE with AKM 00-0F-AC:24 — SAE-EXT-KEY (SAE with the
    /// AKM-defined 4-way key hierarchy).
    SaeExtKey,
    /// RSNE with AKM 00-0F-AC:25 — FT over SAE-EXT-KEY (802.11r).
    FtSaeExtKey,
    /// Encrypted with a security mode shuli does not support (e.g.
    /// WPA-Enterprise / 802.1X, WPA1/TKIP). Never connect to such a
    /// BSS: it must not be treated as open.
    Unsupported,
}

impl SecurityType {
    /// Whether this security type supports Fast BSS Transition.
    pub(crate) fn is_ft(&self) -> bool {
        matches!(
            self,
            SecurityType::FtPsk
                | SecurityType::FtSae
                | SecurityType::FtSaeExtKey
        )
    }

    /// The non-FT counterpart of an FT AKM (used to match a roam
    /// candidate against the network's authentication method).
    pub(crate) fn base(&self) -> SecurityType {
        match self {
            SecurityType::FtPsk => SecurityType::Wpa2Psk,
            SecurityType::FtSae => SecurityType::Sae,
            SecurityType::FtSaeExtKey => SecurityType::SaeExtKey,
            other => *other,
        }
    }
}

/// Mobility Domain element contents (802.11-2020 §9.4.2.47).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MdieInfo {
    pub mdid: [u8; 2],
    pub ft_capab: u8,
}

/// The best BSS candidate for the configured SSID.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BssInfo {
    pub bssid: [u8; ETH_ALEN],
    pub freq_mhz: u32,
    /// Signal strength of the BSS in dBm (converted from the kernel's
    /// mBm scan signal).
    pub signal_dbm: i32,
    pub security: SecurityType,
    /// The AP's RSNE as a full element (ID + length + body) from the
    /// beacon / probe response; empty on open BSSes. Used to validate
    /// 4-way handshake Message 3 against downgrade attacks.
    pub ap_rsne: Vec<u8>,
    /// The AP's RSNXE as a full element (ID 244), empty when the AP
    /// advertises none.
    pub ap_rsnxe: Vec<u8>,
    /// Negotiated group management (BIP) cipher:
    /// best supported suite the AP advertises, defaulting to
    /// BIP-CMAC-128.
    pub(crate) group_mgmt_cipher: Ieee80211CipherSuite,
    /// Mobility Domain (present only on FT-capable BSSes).
    pub mdie: Option<MdieInfo>,
    /// Whether the AP hides its SSID in beacons while still answering
    /// directed probe requests with the SSID.
    pub hidden: bool,
    /// Beacon interval in time units, or zero when the scan result did
    /// not carry it.
    pub beacon_interval: u16,
    /// DTIM period from the TIM element, or zero when unavailable.
    pub dtim_period: u8,
    /// Supported legacy rates in 100 kbit/s units.
    pub supported_rates_100kbps: Vec<u16>,
    /// Basic legacy rates in 100 kbit/s units.
    pub basic_rates_100kbps: Vec<u16>,
    /// Whether the BSS advertises a WMM Parameter element.
    pub wmm: bool,
    /// Whether the WMM QoS Info field advertises U-APSD.
    pub wmm_uapsd: bool,
    /// IEEE 802.11d Country element country code.
    pub country_code: Option<[u8; 2]>,
    /// Whether the AP advertises the BSS Transition (802.11v)
    /// capability (Extended Capabilities bit 19).
    pub btm_support: bool,
    /// Whether the AP advertises the Neighbor Report (802.11k)
    /// capability (RM Enabled Capabilities octet 0 bit 1).
    pub rm_neighbor_report: bool,
    /// Whether the BSS advertises HT capabilities.
    pub ht: bool,
    /// Whether the BSS advertises VHT capabilities.
    pub vht: bool,
    /// Whether the BSS advertises HE capabilities.
    pub he: bool,
    /// Whether the BSS advertises EHT capabilities.
    pub eht: bool,
    /// Current channel width in MHz, or zero when unavailable.
    pub channel_width_mhz: u16,
}

impl Default for BssInfo {
    fn default() -> Self {
        Self {
            bssid: [0; ETH_ALEN],
            freq_mhz: 0,
            signal_dbm: 0,
            security: SecurityType::Open,
            ap_rsne: Vec::new(),
            ap_rsnxe: Vec::new(),
            group_mgmt_cipher: Ieee80211CipherSuite::BipCmac128,
            mdie: None,
            hidden: false,
            beacon_interval: 0,
            dtim_period: 0,
            supported_rates_100kbps: Vec::new(),
            basic_rates_100kbps: Vec::new(),
            wmm: false,
            wmm_uapsd: false,
            country_code: None,
            btm_support: false,
            rm_neighbor_report: false,
            ht: false,
            vht: false,
            he: false,
            eht: false,
            channel_width_mhz: 0,
        }
    }
}

impl BssInfo {
    /// Whether the AP advertises management frame protection (IEEE
    /// 802.11w) in its RSNE capabilities: MFPC (optional) or MFPR
    /// (required). When true, shuli requests MFP at association time -
    /// `NL80211_CMD_ASSOCIATE` only accepts `NL80211_MFP_REQUIRED` or
    /// no MFP (iwd resolves "optional PMF" the same way).
    pub(crate) fn ap_mfp_capable(&self) -> bool {
        rsne_mfp_capable(&self.ap_rsne)
    }

    /// Whether the AP's RSNXE (beacon/probe response) advertises SAE
    /// Hash-to-Element support. Used to pick H2E vs. hunting-and-pecking
    /// up front instead of guessing.
    pub(crate) fn ap_supports_sae_h2e(&self) -> bool {
        ap_rsnxe_supports_sae_h2e(&self.ap_rsnxe)
    }

    /// Whether the AP advertises the OCVC RSN capability (Operating
    /// Channel Validation). Enabling OCV against an AP
    /// that doesn't advertise this always fails the 4-way handshake
    /// (no OCI KDE in Message 3), so it must be gated on this check
    /// rather than on local network config alone.
    pub(crate) fn ap_ocv_capable(&self) -> bool {
        ap_rsne_supports_ocv(&self.ap_rsne)
    }

    /// Whether the AP advertises the Extended Key ID RSN capability.
    /// Requesting Extended Key ID against an AP that
    /// doesn't advertise this always fails the 4-way handshake (no Key
    /// ID KDE in Message 3), so it must be gated on this check rather
    /// than on local network config alone.
    pub(crate) fn ap_ext_key_id_capable(&self) -> bool {
        ap_rsne_supports_ext_key_id(&self.ap_rsne)
    }

    /// Whether the AP advertises a capability that makes a client
    /// signal-triggered roam meaningful: 802.11v BSS Transition or
    /// 802.11k Neighbor Report. APs advertising neither do not
    /// participate in managed roaming, so scanning for a roam target
    /// against them is skipped (the connected link is only ever
    /// abandoned on an actual failure).
    pub(crate) fn ap_supports_signal_roam(&self) -> bool {
        self.btm_support || self.rm_neighbor_report
    }
}

/// Parse an RSNE element (ID + length + body) and report the MFPC/MFPR
/// bits of its RSN capabilities field.
fn rsne_mfp_capable(rsne: &[u8]) -> bool {
    if rsne.len() < 2 {
        return false;
    }
    let len = rsne[1] as usize;
    if rsne.len() < len + 2 {
        return false;
    }
    Ieee80211ElementRsn::parse(&rsne[2..len + 2])
        .ok()
        .and_then(|rsn| rsn.rsn_capbilities)
        .is_some_and(|capab| {
            capab.intersects(
                Ieee80211RsnCapbilities::Mfpr | Ieee80211RsnCapbilities::Mfpc,
            )
        })
}

// Prefer the strongest signal; break ties by frequency (higher band first),
// then BSSID for a stable total order.
impl Ord for BssInfo {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.signal_dbm, self.freq_mhz, self.bssid).cmp(&(
            other.signal_dbm,
            other.freq_mhz,
            other.bssid,
        ))
    }
}

impl PartialOrd for BssInfo {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Union of the frequency hints configured for every network
/// (`frequencies_mhz` plus every known-BSS frequency), sorted and
/// de-duplicated. Zero is dropped because it means "unknown" in
/// shuli's BSS bookkeeping.
fn configured_hint_frequencies(networks: &[NetworkConfig]) -> Vec<u32> {
    let mut freqs: Vec<u32> = networks
        .iter()
        .flat_map(|network| {
            network.hints.frequencies_mhz.iter().copied().chain(
                network
                    .hints
                    .known_bss
                    .iter()
                    .map(|known| known.frequency_mhz),
            )
        })
        .filter(|freq| *freq != 0)
        .collect();
    freqs.sort_unstable();
    freqs.dedup();
    freqs
}

/// Pick the BSS to connect to from the latest scan results.
///
/// A `prefered` SSID wins as long as it appears: the strongest BSS of a
/// preferred network is selected before any stronger BSS of a
/// non-preferred network. A preferred SSID whose signal is below
/// `DEFAULT_SWITCH_SSID_LOWER_THAN_DBM` is ignored, so a weak preferred
/// network never beats a stronger configured one. When no qualifying
/// preferred SSID is found, the strongest BSS among all configured
/// networks is selected.
fn best_scan_candidate(
    candidates: &[(BssInfo, NetworkConfig)],
) -> Option<(BssInfo, NetworkConfig)> {
    best_scan_candidate_filtered(candidates, |_| true)
}

/// [`best_scan_candidate`] with an `include` predicate applied before the
/// strongest-BSS ordering. Used to skip BSSIDs on the temporary ignore
/// list (wpa_supplicant's `bssid_ignore` ordering rule) while keeping the
/// preferred-SSID logic intact. A network pinned to a BSSID only ever
/// matches that BSS, whatever the predicate says.
pub(crate) fn best_scan_candidate_filtered(
    candidates: &[(BssInfo, NetworkConfig)],
    include: impl Fn(&BssInfo) -> bool,
) -> Option<(BssInfo, NetworkConfig)> {
    candidates
        .iter()
        .filter(|(bss, network)| {
            include(bss)
                && network.matches_bssid(&bss.bssid)
                && network.accepts_security(bss.security)
                && network.prefered
                && bss.signal_dbm >= DEFAULT_SWITCH_SSID_LOWER_THAN_DBM
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .or_else(|| {
            candidates
                .iter()
                .filter(|(bss, network)| {
                    include(bss)
                        && network.matches_bssid(&bss.bssid)
                        && network.accepts_security(bss.security)
                })
                .max_by(|a, b| a.0.cmp(&b.0))
        })
        .cloned()
}

/// Best candidate among the BSSes the configured networks already know
/// (`NetworkConfigHints::known_bss`), applying the same preferred /
/// strongest-signal ordering as [`best_scan_candidate_filtered`].
///
/// Returns `None` when no scan result matches a known BSS.
fn best_hinted_candidate_filtered(
    candidates: &[(BssInfo, NetworkConfig)],
    include: impl Fn(&BssInfo) -> bool,
) -> Option<(BssInfo, NetworkConfig)> {
    let hinted: Vec<(BssInfo, NetworkConfig)> = candidates
        .iter()
        .filter(|(bss, network)| network.hints.knows_bssid(&bss.bssid))
        .cloned()
        .collect();
    best_scan_candidate_filtered(&hinted, include)
}

/// Best candidate among the networks explicitly requested as
/// `prefered`, with the known-BSS hint preference applied within that
/// subset.
///
/// An explicit request (`npt up <SSID>`) must be searched on every
/// channel before any fallback: another configured network's visible or
/// known BSS must not hijack it. Returns `None` when no preferred
/// network has a visible BSS, which the hinted-scan caller treats as a
/// miss to trigger a full scan.
fn best_prefered_candidate_filtered(
    candidates: &[(BssInfo, NetworkConfig)],
    include: impl Fn(&BssInfo) -> bool,
) -> Option<(BssInfo, NetworkConfig)> {
    let prefered: Vec<(BssInfo, NetworkConfig)> = candidates
        .iter()
        .filter(|(_, network)| network.prefered)
        .cloned()
        .collect();
    best_hinted_candidate_filtered(&prefered, |bss| include(bss))
        .or_else(|| best_scan_candidate_filtered(&prefered, |bss| include(bss)))
}

/// Best untried BSS of the same ESS after a connection attempt to
/// `failed_bssid` failed. Only BSSes carrying the same SSID and the same
/// security family as the failed attempt qualify, ignored BSSIDs are
/// skipped so every other AP is tried before one that just rejected us
/// (wpa_supplicant's fast-associate behavior), and a network pinned to a
/// BSSID never falls over to another BSS of the SSID.
pub(crate) fn best_retry_candidate(
    candidates: &[(BssInfo, NetworkConfig)],
    failed_bssid: [u8; ETH_ALEN],
    ssid: &str,
    security_base: SecurityType,
    is_ignored: impl Fn(&[u8; ETH_ALEN]) -> bool,
) -> Option<(BssInfo, NetworkConfig)> {
    candidates
        .iter()
        .filter(|(bss, network)| {
            bss.bssid != failed_bssid
                && network.ssid == ssid
                && network.matches_bssid(&bss.bssid)
                && bss.security.base() == security_base.base()
                && !is_ignored(&bss.bssid)
        })
        .max_by(|a, b| a.0.cmp(&b.0))
        .cloned()
}

impl WifiIface {
    /// Why `security` cannot be joined on the detected MLME path.
    pub(crate) fn mlme_security_unsupported(
        &self,
        security: SecurityType,
    ) -> Option<&'static str> {
        if self.caps.mlme == MlmeMode::SoftMac {
            return None;
        }
        match security {
            SecurityType::Sae
            | SecurityType::SaeExtKey
            | SecurityType::FtSae
            | SecurityType::FtSaeExtKey => Some(
                "WPA3-SAE requires a SoftMAC driver (NL80211_CMD_AUTHENTICATE)",
            ),
            SecurityType::FtPsk => {
                Some("802.11r FT-PSK requires a SoftMAC driver")
            }
            SecurityType::Owe => {
                Some("OWE is not supported on FullMAC drivers yet")
            }
            _ => None,
        }
    }

    pub(crate) async fn send_out_scan_request(
        &mut self,
    ) -> Result<(), WifiError> {
        // A fresh scan starts a fresh completion timer.
        self.clear_wait_deadline();
        // Like wpa_supplicant: probe hidden SSIDs within the driver's
        // per-scan cap and always keep one wildcard entry, so every scan
        // also finds all visible networks. The hidden list rotates across
        // scans when it does not fit in one request.
        let hidden_ssids: Vec<String> = self
            .core
            .config
            .hidden_ssids()
            .map(str::to_string)
            .collect();
        let ssids = next_scan_ssids(
            &hidden_ssids,
            &mut self.scan.scan_ssid_cursor,
            &mut self.scan.scan_wildcard_next,
            self.caps.max_scan_ssids,
        );
        // Roam scans start as *quick* scans restricted to frequencies
        // where the ESS has already been seen (last scan results + BTM
        // neighbor-report entries); only the full-scan fallback sweeps
        // every channel. A non-roam scan tries the configured network
        // hints first (e.g. last-known frequencies) and falls back to a
        // full scan when the hinted channels miss.
        let freqs = if self.roam.roam_scan {
            if !self.roam.roam_scan_full {
                let freqs: Vec<u32> = self
                    .roam
                    .roam_freqs
                    .iter()
                    .copied()
                    .filter(|freq| *freq != 0)
                    .collect();
                if freqs.is_empty() { None } else { Some(freqs) }
            } else {
                None
            }
        } else if self.scan.hint_scan {
            let freqs = configured_hint_frequencies(&self.core.config.networks);
            if freqs.is_empty() {
                // No usable hints: do not enter the hinted-scan state.
                self.scan.hint_scan = false;
                None
            } else {
                Some(freqs)
            }
        } else {
            None
        };
        match (&freqs, self.roam.roam_scan) {
            (Some(freqs), true) => log::trace!(
                "roam quick scan for SSIDs [{}] on {} known frequencies [{}]",
                format_ssids(&ssids),
                freqs.len(),
                freqs
                    .iter()
                    .map(|freq| freq.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            (None, true) => {
                log::trace!(
                    "roam full scan for SSIDs [{}]",
                    format_ssids(&ssids)
                )
            }
            (Some(freqs), false) => log::info!(
                "scanning for SSIDs [{}] on hinted frequencies [{}]",
                format_ssids(&ssids),
                freqs
                    .iter()
                    .map(|freq| freq.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            (None, false) => {
                log::info!("scanning for SSIDs [{}]", format_ssids(&ssids))
            }
        }
        self.core
            .nl
            .trigger_scan(Some(&ssids), freqs.as_deref())
            .await
    }

    // Wait for the kernel's `NL80211_CMD_NEW_SCAN_RESULTS` multicast event
    // instead of a fixed sleep: a scan can finish in well under a second in
    // a quiet environment and take several in a busy one, and the client is
    // already subscribed to the `Scan` group.  The wait is bounded by
    // `SCAN_COMPLETE_TIMEOUT_SECS` (generous: the event is the completion
    // signal, the timeout only guards against a missed event) and falls
    // back to dumping the results when the event never arrives.  Other
    // events observed while scanning (e.g. a disconnect during a roam
    // scan) are fed to the state machine so they are not lost.
    pub(crate) async fn wait_scan_finish(&mut self) {
        log::trace!("Waiting for scan to finish");
        let wait = self.wait_remaining(std::time::Duration::from_secs(
            SCAN_COMPLETE_TIMEOUT_SECS,
        ));
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let remaining =
                deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(
                remaining,
                self.core.event_receiver.next(),
            )
            .await
            {
                Ok(Some(WifiEvent::Eapol(frame))) => {
                    self.handle_raw_eapol(frame).await;
                }
                Ok(Some(WifiEvent::Kernel(raw_msg))) => {
                    let info = self.disconnect_info(&raw_msg);
                    if let Some(event) = Nl80211Event::parse(raw_msg) {
                        match event {
                            Nl80211Event::NewScanResults => {
                                if self.roam.roam_scan {
                                    log::trace!("scan finished");
                                } else {
                                    log::debug!("scan finished");
                                }
                                self.clear_wait_deadline();
                                return;
                            }
                            other => {
                                self.handle_client_event(other, info).await;
                                if self.state != WifiState::Scanning {
                                    // An event (e.g. an AP disconnect
                                    // during a roam scan) ended the
                                    // scan's purpose; let the state
                                    // machine drive on instead of
                                    // waiting for results that no
                                    // longer matter.
                                    self.clear_wait_deadline();
                                    return;
                                }
                            }
                        }
                    }
                }
                Ok(None) => {
                    // Event channel closed; proceed to the results dump
                    // (the state machine will surface the error if the
                    // channel is truly gone).
                    break;
                }
                Err(_) => break, // event timeout; proceed to the results dump
            }
        }
        self.clear_wait_deadline();
    }

    /// Dump the scan results and keep the strongest BSS matching any of
    /// the configured networks; the matched network (with its passphrase)
    /// is recorded for the authentication phase.
    pub(crate) async fn process_scan_results(
        &mut self,
    ) -> Result<(), WifiError> {
        self.collect_scan_candidates().await?;

        // A retry scan (started after the target ESS ran out of untried
        // BSSes, see `WifiIface::retry_with_next_bss()`) exists to find
        // another configured SSID right away. Never select the BSSID that
        // just failed in that case - not even after its ignore-list entry
        // expired, which a slow scan can outlast - and never fall back to
        // a BSSID on the ignore list: either would retry the rejecting AP
        // with no backoff at all.
        let retry_scan = self.scan.retry_scan;
        let failed_bssid = self.link.bss_info.bssid;

        // A roam that fell back to full reconnection steers the retry
        // loop to its target BSSID. An explicitly preferred network
        // (`npt up <SSID>`) outranks every hint: while a hinted quick
        // scan runs, only a visible BSS of a preferred network counts
        // as a hit - another configured network's visible or known BSS
        // must not hijack the request, or the requested hidden SSID
        // would never be probed beyond the other network's hinted
        // channels. When no network is preferred, a BSS the client
        // already knows from the hints wins; only then does the normal
        // preferred / strongest-signal selection decide.
        let hinted_roam = self.roam.roam_target.take().and_then(|hint| {
            self.roam
                .last_scan_candidates
                .iter()
                .find(|(bss, network)| {
                    bss.bssid == hint && network.matches_bssid(&bss.bssid)
                })
                .cloned()
        });
        let prefered_configured = self
            .core
            .config
            .networks
            .iter()
            .any(|network| network.prefered);
        let hinted_prefered = if self.scan.hint_scan && prefered_configured {
            best_prefered_candidate_filtered(
                &self.roam.last_scan_candidates,
                |bss| !self.bssid_ignore.is_ignored(&bss.bssid),
            )
        } else {
            None
        };
        let hinted_known = if self.scan.hint_scan && !prefered_configured {
            best_hinted_candidate_filtered(
                &self.roam.last_scan_candidates,
                |bss| !self.bssid_ignore.is_ignored(&bss.bssid),
            )
        } else {
            None
        };
        // When the hints carry known BSSes but none is visible on the
        // hinted channels, report "not found" so the caller retries
        // once with a full scan (moved AP / another BSS of the ESS)
        // instead of settling for an unknown BSS of the same SSID. The
        // same applies to an explicit request whose network was not
        // seen: only a full scan can tell whether it is on a channel
        // the hints of the other networks do not cover.
        let hinted_missed = self.scan.hint_scan
            && if prefered_configured {
                hinted_prefered.is_none()
            } else {
                self.core
                    .config
                    .networks
                    .iter()
                    .any(|network| !network.hints.known_bss.is_empty())
            };
        let best =
            hinted_roam
                .or(hinted_prefered)
                .or(hinted_known)
                .or_else(|| {
                    if hinted_missed {
                        None
                    } else {
                        best_scan_candidate_filtered(
                            &self.roam.last_scan_candidates,
                            |bss| {
                                !self.bssid_ignore.is_ignored(&bss.bssid)
                                    && !(retry_scan
                                        && bss.bssid == failed_bssid)
                            },
                        )
                        .or_else(|| {
                            if retry_scan {
                                None
                            } else {
                                best_scan_candidate(
                                    &self.roam.last_scan_candidates,
                                )
                            }
                        })
                    }
                });
        let Some((bss_info, network)) = best else {
            // The scan saw a configured SSID encrypted in a way shuli
            // cannot join (e.g. the AP's group cipher is TKIP): report
            // that precisely instead of a generic "SSID not found" so the
            // API user can tell "AP present but unsupported" from "AP
            // absent" and surface an actionable error.
            if let Some((unsupported_ssid, reason)) =
                self.scan.unsupported_security.as_ref()
                && self
                    .core
                    .config
                    .networks
                    .iter()
                    .any(|network| network.ssid == *unsupported_ssid)
            {
                return Err(WifiError::new(
                    ErrorKind::NoSupport,
                    reason.clone(),
                )
                .with_ssid(unsupported_ssid.clone()));
            }
            return Err(WifiError::new(
                ErrorKind::SsidNotFound,
                format!(
                    "no configured SSID ([{}]) found in scan results",
                    self.core.config.ssids().collect::<Vec<_>>().join(", ")
                ),
            ));
        };
        self.link.bss_info = bss_info;
        self.link.network = network;
        // A new association must arm CQM with this network's threshold
        // instead of inheriting the previous link's monitor state.
        self.roam.cqm_armed = false;
        self.roam.post_connect_scan = false;
        log::info!(
            "selected BSS: ssid={}, bssid={:02x?}, freq={} MHz, signal={} dBm",
            self.link.network.ssid,
            self.link.bss_info.bssid,
            self.link.bss_info.freq_mhz,
            self.link.bss_info.signal_dbm
        );
        Ok(())
    }

    /// Roam scan results: pick the best roam candidate and start roaming
    /// to it; stay put when no candidate qualifies. Same-network
    /// candidates are BSSes of the same security family that are not
    /// weaker than the current one (the low-frequency background scan
    /// requires a strictly stronger one, so equal-signal BSSes do not
    /// ping-pong on every scan interval). When the current link is
    /// critical (signal below `switch_ssid_lower_than_dbm`), a
    /// well-signalled BSS of a *different* configured SSID also qualifies
    /// - switching SSIDs terminates the current session.
    pub(crate) async fn process_roam_scan_results(&mut self) {
        // The post-connect best-BSS scan is one shot; clear its flag
        // before any early return so it cannot steer a later roam scan.
        let post_connect = self.roam.post_connect_scan;
        self.roam.post_connect_scan = false;
        if let Err(e) = self.collect_scan_candidates().await {
            log::warn!("roam scan failed: {e}");
            return;
        }
        self.roam.roam_scan_count += 1;
        let current_base = self.link.bss_info.security.base();
        let current_ssid = self.link.network.ssid.clone();
        // The scan was started because the signal measured below the roam
        // threshold (CQM LOW / poll), but the live signal of the current
        // BSS may have recovered while the scan ran - the scan dump of the
        // *associated* BSS is measured while the radio is off-channel and
        // can report a much weaker value than the actual live signal (e.g.
        // a scan dump of -73 dBm while CQM measured the same BSS at
        // -57 dBm). Use the live signal for the "not weaker" baseline;
        // when it is back above the roam threshold, the current link is
        // healthy again, so stay instead of roaming to a possibly weaker
        // BSS.
        let scan_dump_current = self
            .roam
            .last_scan_candidates
            .iter()
            .find(|(bss, _)| bss.bssid == self.link.bss_info.bssid)
            .map(|(bss, _)| bss.signal_dbm)
            .unwrap_or(self.link.bss_info.signal_dbm);
        let current_signal = match self.current_signal_dbm().await {
            Ok(Some(live)) => {
                // The current link is healthy again - stay instead of
                // roaming to a possibly weaker BSS. The post-connect
                // best-BSS scan deliberately ignores a healthy signal:
                // it exists to move to a strictly stronger BSS even when
                // the current one is perfectly usable.
                if !post_connect
                    && let Some(threshold) = self.roam_threshold()
                    && live >= threshold
                {
                    return;
                }
                // Scan-dump measurement of the current BSS is taken while
                // the radio is off-channel and can be much weaker than the
                // live signal; the stronger of the two is the safe baseline
                // so the client never trades down to a weaker BSS.
                live.max(scan_dump_current)
            }
            _ => scan_dump_current,
        };
        let strict = self.roam.background_scan;
        // Same-network candidates: any BSS of the *connected* SSID (its
        // security family, FT or not) that is not weaker than the current
        // one. A different configured SSID only qualifies through the
        // critical-link branch below.
        let best = self
            .roam
            .last_scan_candidates
            .iter()
            .filter(|(bss, network)| {
                bss.bssid != self.link.bss_info.bssid
                    && network.ssid == current_ssid
                    && network.matches_bssid(&bss.bssid)
                    && bss.security.base() == current_base
                    && if strict {
                        bss.signal_dbm > current_signal
                    } else {
                        bss.signal_dbm >= current_signal
                    }
            })
            .max_by(|(a, _), (b, _)| a.cmp(b))
            .map(|(bss, _)| bss.clone());
        let mut target = best;
        let mut target_network = self.link.network.clone();
        if target.is_none()
            && current_signal < self.link.network.switch_ssid_lower_than_dbm
        {
            // The current link is critical: abandon it for a
            // well-signalled BSS of a different configured SSID, even
            // though switching terminates the current session.
            let good_signal = self
                .roam_threshold()
                .unwrap_or(self.link.network.switch_ssid_lower_than_dbm);
            if let Some((bss, network)) = self
                .roam
                .last_scan_candidates
                .iter()
                .filter(|(bss, network)| {
                    bss.bssid != self.link.bss_info.bssid
                        && network.ssid != current_ssid
                        && network.matches_bssid(&bss.bssid)
                        && bss.signal_dbm >= good_signal
                        && network.can_roam_to_security(bss.security)
                })
                .max_by(|(a, _), (b, _)| a.signal_dbm.cmp(&b.signal_dbm))
            {
                log::info!(
                    "current signal {current_signal} dBm is below the \
                     critical {} dBm; switching to configured SSID {} (bssid \
                     {:02x?}, signal {} dBm)",
                    self.link.network.switch_ssid_lower_than_dbm,
                    network.ssid,
                    bss.bssid,
                    bss.signal_dbm
                );
                target = Some(bss.clone());
                target_network = network.clone();
            }
        }
        let Some(target) = target else {
            // Quick scan first, full scan only when the limited scan
            // found nothing and the signal is still below the roam
            // threshold (iwd escalates the same way in
            // `station_roam_failed`). The full scan runs at most once
            // per episode.
            if !self.roam.roam_scan_full
                && self
                    .roam_threshold()
                    .is_some_and(|threshold| current_signal < threshold)
            {
                log::info!(
                    "roam quick scan found no better BSS on {} known \
                     frequencies; falling back to a full scan",
                    self.roam.roam_freqs.len()
                );
                self.trigger_roam_scan(true).await;
                return;
            }
            log::trace!("roam scan found no better BSS; staying");
            return;
        };
        log::info!(
            "roam scan selected bssid={:02x?}, freq={} MHz, signal={} dBm",
            target.bssid,
            target.freq_mhz,
            target.signal_dbm
        );
        self.start_roam(target, target_network).await;
    }

    /// Dump the scan results and record every BSS whose SSID matches a
    /// configured network in `last_scan_candidates`.
    async fn collect_scan_candidates(&mut self) -> Result<(), WifiError> {
        let bss_list = self.core.nl.get_scan_results().await?;
        log::trace!("scan dump returned {} BSS entries", bss_list.len());

        // Remember (for this dump only) whether a configured SSID was
        // seen with a security mode shuli cannot join. When the dump
        // yields no joinable candidate, this turns the generic "SSID not
        // found" into a precise NoSupport error for the API user.
        self.scan.unsupported_security = None;
        let mut candidates: Vec<(BssInfo, NetworkConfig)> = Vec::new();
        for bss in &bss_list {
            let Some(ies) = extract_ies(bss) else {
                continue;
            };
            let Some(bss_ssid) = extract_ssid_from_ies(ies) else {
                continue;
            };
            let Some(network) = self
                .core
                .config
                .networks
                .iter()
                .find(|network| network.ssid == bss_ssid)
                .cloned()
            else {
                continue;
            };
            let (Some(bssid), Some(freq_mhz), Some(signal_dbm)) = (
                extract_bssid(bss),
                extract_freq(bss),
                extract_signal_dbm(bss),
            ) else {
                log::trace!("BSS missing bssid/freq/signal; skipping");
                continue;
            };
            log::trace!(
                "candidate BSS: ssid={bss_ssid}, bssid={bssid:02x?}, \
                 freq={freq_mhz} MHz, signal={signal_dbm}"
            );
            let bss_security =
                detect_security_with_privacy(ies, extract_privacy(bss));
            let beacon_ies = extract_beacon_ies(bss).unwrap_or(ies);
            let (supported_rates_100kbps, basic_rates_100kbps) =
                extract_rates(ies);
            let wmm_qos = extract_wmm(ies);
            let phy = extract_phy_metadata(ies);
            if bss_security.security != SecurityType::Unsupported
                && !network.accepts_security(bss_security.security)
            {
                let reason = credential_mismatch_reason(bss_security.security);
                log::info!(
                    "BSS {bssid:02x?} (ssid={bss_ssid}): {reason}; skipping"
                );
                if self.scan.unsupported_security.is_none() {
                    self.scan.unsupported_security =
                        Some((bss_ssid.clone(), reason));
                }
                continue;
            }
            // never present an AP shuli cannot actually join
            // (WPA1/TKIP, ...) as a connection candidate - classifying
            // it open would make the client associate without
            // encryption.
            if bss_security.security == SecurityType::Unsupported {
                let reason = bss_security
                    .unsupported_reason
                    .unwrap_or_else(|| "unsupported security mode".to_string());
                log::info!(
                    "BSS {bssid:02x?} (ssid={bss_ssid}) has no supported \
                     security mode ({reason}); skipping"
                );
                if self.scan.unsupported_security.is_none() {
                    self.scan.unsupported_security =
                        Some((bss_ssid.clone(), reason));
                }
                continue;
            }
            if let Some(reason) =
                self.mlme_security_unsupported(bss_security.security)
            {
                log::info!(
                    "BSS {bssid:02x?} (ssid={bss_ssid}) cannot be joined on                      the detected MLME path: {reason}; skipping"
                );
                if self.scan.unsupported_security.is_none() {
                    self.scan.unsupported_security =
                        Some((bss_ssid.clone(), reason.to_string()));
                }
                continue;
            }
            candidates.push((
                BssInfo {
                    bssid,
                    freq_mhz,
                    signal_dbm,
                    security: bss_security.security,
                    ap_rsne: bss_security.ap_rsne,
                    ap_rsnxe: bss_security.ap_rsnxe,
                    group_mgmt_cipher: bss_security.group_mgmt_cipher,
                    mdie: bss_security.mdie,
                    hidden: beacon_is_hidden(bss),
                    beacon_interval: extract_beacon_interval(bss),
                    dtim_period: extract_dtim_period(beacon_ies),
                    supported_rates_100kbps,
                    basic_rates_100kbps,
                    wmm: wmm_qos.is_some(),
                    wmm_uapsd: wmm_qos.is_some_and(|qos| qos & 0x80 != 0),
                    country_code: extract_country(ies),
                    btm_support: ap_supports_btm(ies),
                    rm_neighbor_report: ap_supports_rm_neighbor_report(ies),
                    ht: phy.ht,
                    vht: phy.vht,
                    he: phy.he,
                    eht: phy.eht,
                    channel_width_mhz: phy.channel_width_mhz,
                },
                network,
            ));
        }

        self.roam.last_scan_candidates = candidates;
        // Keep the channels where the ESS has been seen so the next
        // signal-triggered roam starts with a quick scan instead of a
        // full multi-band sweep (iwd / wpa_supplicant bgscan=learn do
        // the same). The current BSS frequency is included so a
        // same-channel peer is probed too.
        let mut freqs: Vec<u32> = self
            .roam
            .last_scan_candidates
            .iter()
            .map(|(bss, _)| bss.freq_mhz)
            .collect();
        // The default BSS (before the first scan selects one) carries
        // freq 0; never let a zero frequency into the kernel's
        // NL80211_ATTR_SCAN_FREQUENCIES (it rejects the scan with
        // EINVAL, silently downgrading every quick scan to a full one).
        if self.link.bss_info.freq_mhz != 0 {
            freqs.push(self.link.bss_info.freq_mhz);
        }
        freqs.sort_unstable();
        freqs.dedup();
        self.roam.roam_freqs = freqs
            .into_iter()
            .take(crate::roam::ROAM_QUICK_SCAN_MAX_FREQS)
            .collect();
        Ok(())
    }
}

/// Element ID of a vendor specific element; the WPA IE below uses it.
const IE_ID_VENDOR: u8 = 0xDD;
/// WPA vendor IE OUI (Microsoft): 00:50:F2, type 1 = WPA (WPA1/TKIP).
const WPA_IE_OUI: [u8; 3] = [0x00, 0x50, 0xF2];
const WPA_IE_TYPE: u8 = 1;

/// Negotiate the group management (BIP) cipher with the AP: the best
/// supported suite the AP advertises, defaulting to BIP-CMAC-128. The
/// preference order matches iwd: GMAC-256 > CMAC-256 > GMAC-128 >
/// CMAC-128.
pub(crate) fn negotiate_group_mgmt_cipher(
    ap_rsne: &[u8],
) -> Ieee80211CipherSuite {
    let Some(ap) = parse_group_mgmt_cipher(ap_rsne) else {
        return Ieee80211CipherSuite::BipCmac128;
    };
    for preferred in [
        Ieee80211CipherSuite::BipGmac256,
        Ieee80211CipherSuite::BipCmac256,
        Ieee80211CipherSuite::BipGmac128,
        Ieee80211CipherSuite::BipCmac128,
    ] {
        if ap == preferred {
            return preferred;
        }
    }
    Ieee80211CipherSuite::BipCmac128
}

/// Security facts about a BSS collected from its scan IEs.
pub(crate) struct BssScanSecurity {
    pub(crate) security: SecurityType,
    pub(crate) ap_rsne: Vec<u8>,
    pub(crate) ap_rsnxe: Vec<u8>,
    pub(crate) group_mgmt_cipher: Ieee80211CipherSuite,
    pub(crate) mdie: Option<MdieInfo>,
    /// Why `security` is [`SecurityType::Unsupported`], e.g.
    /// `TKIP WPA2 is deprecated and not supported by shuli`. `None` when
    /// the BSS is joinable or open.
    pub(crate) unsupported_reason: Option<String>,
}

/// Human-readable description of a supported security type, used to
/// name the protocol in an unsupported-security reason (e.g. the
/// `WPA2` in `TKIP WPA2 is deprecated and not supported by shuli`).
fn security_name(security: SecurityType) -> &'static str {
    match security {
        SecurityType::Open => "Open",
        SecurityType::Wpa2Psk | SecurityType::Wpa2PskSha256 => "WPA2",
        SecurityType::Wpa2Ent | SecurityType::Wpa2EntSha256 => {
            "WPA2-Enterprise"
        }
        SecurityType::Owe => "OWE",
        SecurityType::Sae | SecurityType::SaeExtKey => "WPA3",
        SecurityType::FtPsk => "WPA2",
        SecurityType::FtSae | SecurityType::FtSaeExtKey => "WPA3",
        // The named security types cover every joinable AKM;
        // `Unsupported` has no protocol name.
        SecurityType::Unsupported => "WPA",
    }
}

/// Walk an 802.11 IE buffer and determine the security type from the
/// RSNE's AKM suites. Also collects the raw RSNE / RSNXE elements (ID +
/// length + body) for the 4-way handshake Message 3 downgrade check and
/// the Mobility Domain element for FT; all are empty/None when absent.
///
/// A BSS is `Unsupported` when it is encrypted in a way shuli cannot
/// join - an RSNE whose AKMs are all unknown, an RSNE with a TKIP
/// group cipher, or a WPA1 AP (vendor WPA IE, no RSNE). Such a BSS
/// must never fall through to `Open`, which would make the client
/// associate without encryption. `unsupported_reason` carries a
/// user-facing explanation for the caller to surface.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn detect_security(ies: &[u8]) -> BssScanSecurity {
    detect_security_with_privacy(ies, false)
}

/// [`detect_security`] with the BSS Capability Information privacy bit,
/// which identifies WEP and other privacy-only BSSes without an RSNE.
pub(crate) fn detect_security_with_privacy(
    ies: &[u8],
    privacy: bool,
) -> BssScanSecurity {
    let mut rsne = Vec::new();
    let mut rsnxe = Vec::new();
    let mut mdie = None;
    let mut wpa_ie = false;
    let mut pos = 0;
    // An element that is not complete - trailing bytes that are too
    // short for their Length field - ends the parse.
    while let Ok((header, body)) = Ieee80211ElementBuffer::split(&ies[pos..]) {
        match header.element_id {
            ELEMENT_ID_RSN if rsne.is_empty() => {
                rsne = ie_at(ies, pos).to_vec();
            }
            ELEMENT_ID_RSN_EXT if rsnxe.is_empty() => {
                rsnxe = ie_at(ies, pos).to_vec();
            }
            ELEMENT_ID_MDIE if mdie.is_none() => {
                mdie = parse_mdie(body)
                    .map(|(mdid, ft_capab)| MdieInfo { mdid, ft_capab });
            }
            IE_ID_VENDOR if !wpa_ie => {
                // Vendor-specific: WPA (OUI 00:50:F2, type 1) marks a
                // WPA1/TKIP AP - encrypted, but not joinable by shuli.
                wpa_ie = body.len() >= 4
                    && body[..3] == WPA_IE_OUI
                    && body[3] == WPA_IE_TYPE;
            }
            _ => {}
        }
        pos += header.buffer_len();
    }
    let (security, unsupported_reason) = if rsne.len() > 2 {
        security_from_rsne(&rsne[2..])
    } else if wpa_ie {
        (
            SecurityType::Unsupported,
            Some("WPA1 is not supported".to_string()),
        )
    } else if privacy {
        (
            SecurityType::Unsupported,
            Some("WEP/privacy-only networks are not supported".to_string()),
        )
    } else {
        (SecurityType::Open, None)
    };
    let group_mgmt_cipher = if rsne.len() > 2 {
        negotiate_group_mgmt_cipher(&rsne)
    } else {
        Ieee80211CipherSuite::BipCmac128
    };
    BssScanSecurity {
        security,
        ap_rsne: rsne,
        ap_rsnxe: rsnxe,
        group_mgmt_cipher,
        mdie,
        unsupported_reason,
    }
}

/// Rank for choosing among several advertised AKMs: FT variants win so
/// shuli can roam within the mobility domain, then SAE, then the
/// personal/OWE AKMs, and finally 802.1X (a network configured with a
/// passphrase must not pick an enterprise AKM it has no EAP
/// credentials for).
fn akm_rank(security: SecurityType) -> u8 {
    match security {
        SecurityType::FtSae => 5,
        SecurityType::FtSaeExtKey => 5,
        SecurityType::FtPsk => 4,
        SecurityType::Sae => 4,
        SecurityType::SaeExtKey => 4,
        SecurityType::Wpa2PskSha256 => 3,
        SecurityType::Owe | SecurityType::Wpa2Psk => 2,
        SecurityType::Wpa2EntSha256 | SecurityType::Wpa2Ent => 1,
        SecurityType::Open | SecurityType::Unsupported => 0,
    }
}

/// Parse the RSNE body (after element ID + length) and check its AKM
/// suites with the `wl-nl80211` typed RSN model.
///
/// The caller only passes a body from an actual RSNE element, so a
/// result of `Open` would mean "no usable security information": every
/// parse failure and every all-unsupported AKM list maps to
/// `Unsupported` instead (an encrypted AP shuli cannot join must not be
/// treated as open).
///
/// Returns the detected security type plus, when it is `Unsupported`, a
/// user-facing reason (e.g. `TKIP WPA2 is deprecated and not supported
/// by shuli`).
fn security_from_rsne(body: &[u8]) -> (SecurityType, Option<String>) {
    let Ok(rsn) = Ieee80211ElementRsn::parse(body) else {
        return (
            SecurityType::Unsupported,
            Some("unparsable security information".to_string()),
        );
    };
    let mut best = SecurityType::Open;
    for akm in &rsn.akm_suits {
        let candidate = match akm {
            Ieee80211AkmSuite::FtSae => SecurityType::FtSae,
            Ieee80211AkmSuite::FtSaeGroupDependentHash => {
                SecurityType::FtSaeExtKey
            }
            Ieee80211AkmSuite::FtPsk => SecurityType::FtPsk,
            Ieee80211AkmSuite::Sae => SecurityType::Sae,
            Ieee80211AkmSuite::SaeGroupDependentHash => SecurityType::SaeExtKey,
            Ieee80211AkmSuite::Owe => SecurityType::Owe,
            Ieee80211AkmSuite::Psk => SecurityType::Wpa2Psk,
            Ieee80211AkmSuite::PskSha256 => SecurityType::Wpa2PskSha256,
            Ieee80211AkmSuite::Ieee8021x => SecurityType::Wpa2Ent,
            Ieee80211AkmSuite::Ieee8021xSha256 => SecurityType::Wpa2EntSha256,
            // AKMs shuli cannot join (FT-802.1X, TDLS, WPA3-Enterprise
            // 192-bit, other OUIs and vendor suites) contribute nothing.
            _ => continue,
        };
        if akm_rank(candidate) > akm_rank(best) {
            best = candidate;
        }
    }
    // TKIP as the group cipher means a WPA1/WPA2 hybrid or TKIP-only
    // AP - shuli does not implement TKIP and must not connect. The
    // protocol in the reason is derived from the AP's AKM suites so the
    // caller can say what exactly is unsupported.
    if rsn.group_cipher == Some(Ieee80211CipherSuite::Tkip) {
        let reason = if best == SecurityType::Open {
            // No supported AKM: TKIP itself is the unsupported protocol.
            "TKIP is deprecated and not supported by shuli".to_string()
        } else {
            format!(
                "TKIP {} is deprecated and not supported by shuli",
                security_name(best)
            )
        };
        return (SecurityType::Unsupported, Some(reason));
    }
    // No supported AKM suite among the advertised ones: an encrypted
    // AP shuli cannot join.
    if best == SecurityType::Open {
        (
            SecurityType::Unsupported,
            Some("unsupported security mode".to_string()),
        )
    } else {
        (best, None)
    }
}

fn credential_mismatch_reason(security: SecurityType) -> String {
    #[cfg(not(feature = "enterprise"))]
    if matches!(
        security,
        SecurityType::Wpa2Ent | SecurityType::Wpa2EntSha256
    ) {
        return format!(
            "BSS uses {security:?}, but shuli-wifi was built without the \
             `enterprise` feature"
        );
    }
    format!("BSS uses {security:?} but the configured credentials do not match")
}

fn extract_beacon_interval(bss: &[Nl80211BssInfo]) -> u16 {
    bss.iter()
        .find_map(|info| match info {
            Nl80211BssInfo::BeaconInterval(interval) => Some(*interval),
            _ => None,
        })
        .unwrap_or(0)
}

fn extract_beacon_ies(bss: &[Nl80211BssInfo]) -> Option<&[u8]> {
    bss.iter().find_map(|info| match info {
        Nl80211BssInfo::RawBeaconInformationElements(ies) => {
            Some(ies.as_slice())
        }
        _ => None,
    })
}

fn beacon_is_hidden(bss: &[Nl80211BssInfo]) -> bool {
    extract_beacon_ies(bss)
        .and_then(extract_ssid_from_ies)
        .is_some_and(|ssid| ssid_element_is_hidden(&ssid))
}

fn ssid_element_is_hidden(ssid: &str) -> bool {
    ssid.bytes().all(|byte| byte == 0)
}

fn extract_dtim_period(ies: &[u8]) -> u8 {
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let body = offset + 2;
        if body + len > ies.len() {
            break;
        }
        if id == 5 && len >= 2 {
            return ies[body + 1];
        }
        offset = body + len;
    }
    0
}

fn extract_rates(ies: &[u8]) -> (Vec<u16>, Vec<u16>) {
    let mut supported = Vec::new();
    let mut basic = Vec::new();
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let body = offset + 2;
        if body + len > ies.len() {
            break;
        }
        if matches!(id, 1 | 50) {
            for encoded in &ies[body..body + len] {
                let encoded_rate = encoded & 0x7f;
                // Values above 108 (54 Mbps) are reserved BSS Membership
                // Selectors for HT/VHT/HE/EHT, not legacy rates. In
                // particular, 0xfa..=0xff have bit 7 set and must not be
                // mistaken for basic rates.
                if !(1..=108).contains(&encoded_rate) {
                    continue;
                }
                let rate = u16::from(encoded_rate) * 5;
                if !supported.contains(&rate) {
                    supported.push(rate);
                }
                if encoded & 0x80 != 0 && !basic.contains(&rate) {
                    basic.push(rate);
                }
            }
        }
        offset = body + len;
    }
    (supported, basic)
}

fn extract_wmm(ies: &[u8]) -> Option<u8> {
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let body = offset + 2;
        if body + len > ies.len() {
            break;
        }
        let ie = &ies[body..body + len];
        if id == 221
            && ie.len() >= 7
            && ie[..3] == [0x00, 0x50, 0xf2]
            && ie[3] == 0x02
            && ie[4] == 0x01
        {
            return Some(ie[6]);
        }
        offset = body + len;
    }
    None
}

fn extract_country(ies: &[u8]) -> Option<[u8; 2]> {
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let body = offset + 2;
        if body + len > ies.len() {
            break;
        }
        if id == 7 && len >= 2 {
            return Some([ies[body], ies[body + 1]]);
        }
        offset = body + len;
    }
    None
}

#[derive(Default)]
struct PhyMetadata {
    ht: bool,
    vht: bool,
    he: bool,
    eht: bool,
    channel_width_mhz: u16,
}

fn extract_phy_metadata(ies: &[u8]) -> PhyMetadata {
    let mut metadata = PhyMetadata {
        // A BSS with no HT/VHT/HE operation element is a legacy 20 MHz
        // channel. The zero value is reserved for metadata that was never
        // extracted from a beacon or probe response.
        channel_width_mhz: 20,
        ..PhyMetadata::default()
    };
    let mut offset = 0usize;
    while offset + 2 <= ies.len() {
        let id = ies[offset];
        let len = ies[offset + 1] as usize;
        let body = offset + 2;
        if body + len > ies.len() {
            break;
        }
        let value = &ies[body..body + len];
        match id {
            45 => metadata.ht = true,
            61 if len >= 2 && value[1] & 0x04 != 0 => {
                metadata.channel_width_mhz = 40;
            }
            191 => metadata.vht = true,
            192 if len >= 1 => {
                metadata.channel_width_mhz = match value[0] {
                    0 if metadata.channel_width_mhz == 40 => 40,
                    1 => 80,
                    2 => 160,
                    3 => 160, // 80+80 uses the same PHY width.
                    _ => 20,
                };
            }
            255 if len >= 1 && value[0] == 35 => metadata.he = true,
            255 if len >= 12 && value[0] == 36 => {
                let parameters = u32::from_le_bytes([
                    value[1], value[2], value[3], value[4],
                ]);
                if parameters & (1 << 17) != 0 {
                    metadata.channel_width_mhz = match value[8] & 0x03 {
                        0 => 20,
                        1 => 40,
                        2 => 80,
                        3 => 160,
                        _ => unreachable!(),
                    };
                }
            }
            255 if len >= 1 && value[0] == 108 => metadata.eht = true,
            _ => {}
        }
        offset = body + len;
    }
    metadata
}

/// Convert a kernel scan dump (the raw `NL80211_CMD_GET_SCAN` BSS list)
/// into `(BssInfo, raw IE buffer)` entries, one per BSS.
pub(crate) fn scan_results_from_bss_list(
    bss_list: &[Vec<Nl80211BssInfo>],
) -> Vec<(BssInfo, Vec<u8>)> {
    // A hidden AP answers directed probe requests with its SSID while its
    // beacons carry none; remember which BSSes had a beacon SSID so the
    // caller can tell a hidden network from a visible one.
    let mut beacon_has_ssid: HashMap<[u8; ETH_ALEN], bool> = HashMap::new();
    for bss in bss_list {
        let Some(bssid) = extract_bssid(bss) else {
            continue;
        };
        for info in bss {
            if let Nl80211BssInfo::RawBeaconInformationElements(ies) = info {
                let ssid = extract_ssid_from_ies(ies);
                beacon_has_ssid.insert(
                    bssid,
                    ssid.is_some_and(|ssid| !ssid_element_is_hidden(&ssid)),
                );
            }
        }
    }
    let mut results = Vec::new();
    let mut seen_bssids = HashSet::new();
    for bss in bss_list {
        let Some(ies) = extract_ies(bss) else {
            continue;
        };
        let Some(ssid) = extract_ssid_from_ies(ies) else {
            continue;
        };
        if ssid.is_empty() {
            continue;
        }
        let (Some(bssid), Some(freq_mhz), Some(signal_dbm)) = (
            extract_bssid(bss),
            extract_freq(bss),
            extract_signal_dbm(bss),
        ) else {
            continue;
        };
        let bss_security =
            detect_security_with_privacy(ies, extract_privacy(bss));
        let beacon_ies = extract_beacon_ies(bss).unwrap_or(ies);
        let (supported_rates_100kbps, basic_rates_100kbps) = extract_rates(ies);
        let wmm_qos = extract_wmm(ies);
        let phy = extract_phy_metadata(ies);
        let info = BssInfo {
            bssid,
            freq_mhz,
            signal_dbm,
            security: bss_security.security,
            ap_rsne: bss_security.ap_rsne,
            ap_rsnxe: bss_security.ap_rsnxe,
            group_mgmt_cipher: bss_security.group_mgmt_cipher,
            mdie: bss_security.mdie,
            hidden: beacon_has_ssid.get(&bssid) == Some(&false),
            beacon_interval: extract_beacon_interval(bss),
            dtim_period: extract_dtim_period(beacon_ies),
            supported_rates_100kbps,
            basic_rates_100kbps,
            wmm: wmm_qos.is_some(),
            wmm_uapsd: wmm_qos.is_some_and(|qos| qos & 0x80 != 0),
            country_code: extract_country(ies),
            btm_support: ap_supports_btm(ies),
            rm_neighbor_report: ap_supports_rm_neighbor_report(ies),
            ht: phy.ht,
            vht: phy.vht,
            he: phy.he,
            eht: phy.eht,
            channel_width_mhz: phy.channel_width_mhz,
        };
        if seen_bssids.insert(bssid) {
            results.push((info, ies.to_vec()));
        }
    }
    results
}

impl WifiClient {
    /// Dump the scan results the kernel already has for `iface_name`
    /// without triggering a new scan - the
    /// `iw dev <iface> scan dump` equivalent.
    ///
    /// The returned entries carry the same `(BssInfo, raw IE buffer)`
    /// shape as [`WifiClient::scan()`]. Hidden networks appear only when
    /// the kernel cache holds their SSID (e.g. from an earlier probe or
    /// association).
    pub async fn get_scan_result(
        iface_name: &str,
    ) -> Result<Vec<(BssInfo, Vec<u8>)>, WifiError> {
        let mut nl_conn = ShuliNl80211Connection::new(iface_name).await?;
        let bss_list = nl_conn.get_scan_results().await?;
        log::trace!(
            "scan dump on {iface_name} returned {} BSS entries",
            bss_list.len()
        );
        Ok(scan_results_from_bss_list(&bss_list))
    }

    /// Standalone scan: create a nl80211 handle, trigger a scan on the
    /// given interface, wait, and return all discovered BSSes with their
    /// raw IE buffers (for generation detection by the caller). Hidden
    /// SSIDs are probed by name (wpa_supplicant's `scan_ssid=1`); every
    /// scan also carries a wildcard entry so visible networks are found
    /// too, and the hidden list is chunked when the driver's per-scan SSID
    /// cap is smaller than the list.
    pub async fn scan(
        iface_name: &str,
        hidden_ssids: Vec<String>,
    ) -> Result<Vec<(BssInfo, Vec<u8>)>, WifiError> {
        let mut nl_conn = ShuliNl80211Connection::new(iface_name).await?;

        let max_ssids = nl_conn
            .wiphy_max_scan_count
            .clamp(1, MAX_SCAN_SSIDS as u8) as usize;

        if max_ssids == 1 {
            // One-SSID drivers cannot carry wildcard and specific SSIDs in
            // the same request: probe the wildcard once for visible networks,
            // then each hidden SSID by itself.
            nl_conn.trigger_scan(Some(&[String::new()]), None).await?;
            tokio::time::sleep(std::time::Duration::from_secs(SCAN_SLEEP_SECS))
                .await;
            for hidden in &hidden_ssids {
                nl_conn
                    .trigger_scan(Some(std::slice::from_ref(hidden)), None)
                    .await?;
                tokio::time::sleep(std::time::Duration::from_secs(
                    SCAN_SLEEP_SECS,
                ))
                .await;
            }
        } else {
            // Rotate through the hidden list in chunks of max_ssids - 1,
            // keeping a wildcard entry in every request, until all hidden
            // SSIDs have been probed.
            let mut cursor = 0usize;
            let mut wildcard_next = true;
            let max_rounds = hidden_ssids.len().saturating_add(1);
            let mut rounds = 0usize;
            loop {
                let ssids = next_scan_ssids(
                    &hidden_ssids,
                    &mut cursor,
                    &mut wildcard_next,
                    max_ssids,
                );
                nl_conn.trigger_scan(Some(&ssids), None).await?;
                tokio::time::sleep(std::time::Duration::from_secs(
                    SCAN_SLEEP_SECS,
                ))
                .await;
                rounds += 1;
                if hidden_ssids.is_empty()
                    || cursor == 0
                    || rounds >= max_rounds
                {
                    break;
                }
            }
        }

        let bss_list = nl_conn.get_scan_results().await?;
        Ok(scan_results_from_bss_list(&bss_list))
    }
}

/// Build the SSID list for the next scan the way wpa_supplicant does:
/// keep one wildcard entry (empty SSID) so every scan finds all visible
/// networks, and rotate through `hidden_ssids` within the driver's
/// per-scan cap (`max_ssids`, itself capped at `MAX_SCAN_SSIDS`).
/// Drivers that accept only one SSID per scan interleave wildcard and
/// specific-SSID scans via `wildcard_next`.
fn next_scan_ssids(
    hidden_ssids: &[String],
    cursor: &mut usize,
    wildcard_next: &mut bool,
    max_ssids: usize,
) -> Vec<String> {
    let max_ssids = max_ssids.clamp(1, MAX_SCAN_SSIDS);

    if max_ssids == 1 {
        if hidden_ssids.is_empty() || *wildcard_next {
            *wildcard_next = false;
            return vec![String::new()];
        }
        let idx = *cursor % hidden_ssids.len();
        *cursor = (idx + 1) % hidden_ssids.len();
        *wildcard_next = true;
        return vec![hidden_ssids[idx].clone()];
    }

    // Reserve the last slot for the wildcard entry.
    let capacity = max_ssids - 1;
    let start = *cursor;
    let mut ssids = Vec::with_capacity(max_ssids);
    let mut used = 0usize;
    if !hidden_ssids.is_empty() {
        let mut idx = start % hidden_ssids.len();
        while used < capacity {
            ssids.push(hidden_ssids[idx].clone());
            used += 1;
            idx = (idx + 1) % hidden_ssids.len();
            if idx == start {
                break;
            }
        }
    }
    // When every hidden SSID fits in one round, start over each scan;
    // otherwise continue from the first SSID not yet probed.
    if used < capacity || hidden_ssids.is_empty() {
        *cursor = 0;
    } else {
        *cursor = (start + used) % hidden_ssids.len();
    }
    ssids.push(String::new());
    ssids
}

/// Format an SSID list for logging, showing the wildcard entry as `*`.
pub(crate) fn format_ssids(ssids: &[String]) -> String {
    ssids
        .iter()
        .map(|ssid| {
            if ssid.is_empty() {
                "*".to_string()
            } else {
                ssid.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::{
        BssInfo, MAX_SCAN_SSIDS, SecurityType, best_hinted_candidate_filtered,
        best_prefered_candidate_filtered, best_retry_candidate,
        best_scan_candidate, configured_hint_frequencies, extract_phy_metadata,
        extract_rates, next_scan_ssids,
    };
    use crate::{KnownBss, NetworkConfig};

    fn ssids(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn legacy_ssid_without_phy_operation_is_twenty_mhz() {
        let ies = [0, 4, b't', b'e', b's', b't', 1, 1, 6];
        let phy = extract_phy_metadata(&ies);
        assert!(!phy.ht);
        assert!(!phy.vht);
        assert!(!phy.he);
        assert!(!phy.eht);
        assert_eq!(phy.channel_width_mhz, 20);
    }

    #[test]
    fn vht_operation_width_zero_preserves_ht40() {
        let mut ies = vec![61, 22, 36, 5];
        ies.resize(2 + 22, 0);
        ies.extend_from_slice(&[191, 12]);
        ies.resize(ies.len() + 12, 0);
        ies.extend_from_slice(&[192, 5, 0, 40, 0, 0xfc, 0xff]);
        let phy = extract_phy_metadata(&ies);
        assert!(phy.vht);
        assert_eq!(phy.channel_width_mhz, 40);
    }

    #[test]
    fn phy_membership_selectors_are_not_legacy_rates() {
        let ies = [
            1, 4, 0x82, 0x84, 0x0b, 0x16, // 1, 2, 5.5, 11 Mbps
            50, 3, 0xff, 0xfe, 0xfa, // HT, VHT, HE membership selectors
        ];
        let (supported, basic) = extract_rates(&ies);
        assert_eq!(supported, vec![10, 20, 55, 110]);
        assert_eq!(basic, vec![10, 20]);
    }

    #[test]
    fn parses_six_ghz_he_operation_width() {
        let ies = [
            255, 18, 35, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            255, 12, 36, 0, 0, 2, 0, 0xfc, 0xff, 37, 2, 47, 0, 6,
        ];
        let phy = extract_phy_metadata(&ies);
        assert!(phy.he);
        assert_eq!(phy.channel_width_mhz, 80);
    }

    #[test]
    fn wildcard_only_when_no_hidden_networks() {
        let hidden = Vec::new();
        let mut cursor = 0;
        let mut wildcard_next = true;
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
            ssids(&[""])
        );
        assert_eq!(cursor, 0);
    }

    #[test]
    fn rotates_hidden_ssids_with_wildcard_reserved() {
        let hidden = ssids(&["A", "B", "C", "D"]);
        let mut cursor = 0;
        let mut wildcard_next = true;
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
            ssids(&["A", "B", "C", ""])
        );
        assert_eq!(cursor, 3);
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
            ssids(&["D", "A", "B", ""])
        );
        assert_eq!(cursor, 2);
    }

    #[test]
    fn all_hidden_ssids_fit_in_one_scan() {
        let hidden = ssids(&["A", "B"]);
        let mut cursor = 0;
        let mut wildcard_next = true;
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 4),
            ssids(&["A", "B", ""])
        );
        assert_eq!(cursor, 0);
    }

    #[test]
    fn one_ssid_driver_interleaves_wildcard() {
        let hidden = ssids(&["A", "B"]);
        let mut cursor = 0;
        let mut wildcard_next = true;
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
            ssids(&[""])
        );
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
            ssids(&["A"])
        );
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
            ssids(&[""])
        );
        assert_eq!(
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 1),
            ssids(&["B"])
        );
        assert_eq!(cursor, 0);
        assert!(wildcard_next);
    }

    #[test]
    fn caps_at_wpa_supplicant_max() {
        let hidden = (0..20).map(|i| format!("S{i:02}")).collect::<Vec<_>>();
        let mut cursor = 0;
        let mut wildcard_next = true;
        let round =
            next_scan_ssids(&hidden, &mut cursor, &mut wildcard_next, 255);
        assert_eq!(round.len(), MAX_SCAN_SSIDS);
        assert_eq!(round.last().map(String::as_str), Some(""));
        assert_eq!(round[0], "S00");
        assert_eq!(round[14], "S14");
        assert_eq!(cursor, 15);
    }

    #[test]
    fn hint_frequencies_are_union_sorted_deduped_and_drop_zero() {
        let mut a = NetworkConfig::new("A");
        a.hints.frequencies_mhz = vec![5765, 5180, 0, 5765];
        let mut b = NetworkConfig::new("B");
        b.hints.frequencies_mhz = vec![2412];
        // Known-BSS frequencies participate in the union even when no
        // explicit frequency hint is set.
        let mut c = NetworkConfig::new("C");
        c.hints.known_bss =
            vec![KnownBss::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0c], 5745)];
        let d = NetworkConfig::new("D");

        assert_eq!(
            configured_hint_frequencies(&[a, b, c, d]),
            vec![2412, 5180, 5745, 5765]
        );
    }

    fn candidate(
        ssid: &str,
        signal_dbm: i32,
        bssid_last: u8,
        prefered: bool,
    ) -> (BssInfo, NetworkConfig) {
        let mut network = NetworkConfig::new(ssid);
        network.prefered = prefered;
        (
            BssInfo {
                bssid: [0x02, 0x00, 0x00, 0x00, 0x01, bssid_last],
                signal_dbm,
                ..Default::default()
            },
            network,
        )
    }

    #[test]
    fn preferred_ssid_beats_stronger_non_preferred_signal() {
        let candidates = vec![
            candidate("Strong", -50, 1, false),
            candidate("Preferred", -70, 2, true),
        ];
        let (bss, network) =
            best_scan_candidate(&candidates).expect("candidate selected");
        assert_eq!(network.ssid, "Preferred");
        assert_eq!(bss.signal_dbm, -70);
    }

    /// Like [`candidate`], with the BSSID also recorded in the
    /// network's known-BSS hints.
    fn known_candidate(
        ssid: &str,
        signal_dbm: i32,
        bssid_last: u8,
        prefered: bool,
    ) -> (BssInfo, NetworkConfig) {
        let (bss, mut network) =
            candidate(ssid, signal_dbm, bssid_last, prefered);
        network.hints.known_bss = vec![KnownBss::new(bss.bssid, 2412)];
        (bss, network)
    }

    #[test]
    fn hinted_selection_prefers_a_known_bss_over_a_stronger_unknown() {
        let candidates = vec![
            candidate("Home-SSID", -40, 2, false),
            known_candidate("Home-SSID", -60, 1, false),
        ];
        let (bss, _) = best_hinted_candidate_filtered(&candidates, |_| true)
            .expect("the known BSS must be selected");
        assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x01, 1]);
        assert_eq!(bss.signal_dbm, -60);
    }

    #[test]
    fn hinted_selection_picks_the_strongest_known_bss() {
        let candidates = vec![
            known_candidate("Home-SSID", -70, 1, false),
            known_candidate("Office-SSID", -50, 2, false),
            candidate("Other-SSID", -30, 3, false),
        ];
        let (bss, network) =
            best_hinted_candidate_filtered(&candidates, |_| true)
                .expect("a known BSS must be selected");
        assert_eq!(network.ssid, "Office-SSID");
        assert_eq!(bss.signal_dbm, -50);
    }

    #[test]
    fn hinted_selection_honors_prefered_within_known_bss() {
        let candidates = vec![
            known_candidate("Home-SSID", -50, 1, false),
            known_candidate("Office-SSID", -70, 2, true),
        ];
        let (bss, network) =
            best_hinted_candidate_filtered(&candidates, |_| true)
                .expect("a known BSS must be selected");
        assert_eq!(network.ssid, "Office-SSID");
        assert_eq!(bss.signal_dbm, -70);
    }

    #[test]
    fn hinted_selection_returns_none_without_a_visible_known_bss() {
        let candidates = vec![candidate("Home-SSID", -40, 1, false)];
        assert!(
            best_hinted_candidate_filtered(&candidates, |_| true).is_none(),
            "an unknown BSS must not be selected as a hinted candidate"
        );
    }

    #[test]
    fn prefered_selection_outranks_a_known_bss_of_another_network() {
        let candidates = vec![
            known_candidate("Home-SSID", -40, 1, false),
            candidate("Requested-SSID", -80, 2, true),
        ];
        let (bss, network) =
            best_prefered_candidate_filtered(&candidates, |_| true)
                .expect("the preferred network must be selected");
        assert_eq!(network.ssid, "Requested-SSID");
        assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x01, 2]);
    }

    #[test]
    fn prefered_selection_prefers_the_requested_networks_known_bss() {
        let candidates = vec![
            known_candidate("Requested-SSID", -70, 1, true),
            candidate("Requested-SSID", -40, 2, true),
        ];
        let (bss, network) =
            best_prefered_candidate_filtered(&candidates, |_| true)
                .expect("the preferred known BSS must be selected");
        assert_eq!(network.ssid, "Requested-SSID");
        assert_eq!(bss.bssid, [0x02, 0x00, 0x00, 0x00, 0x01, 1]);
    }

    #[test]
    fn prefered_selection_returns_none_without_a_visible_prefered_bss() {
        let candidates = vec![known_candidate("Home-SSID", -40, 1, false)];
        assert!(
            best_prefered_candidate_filtered(&candidates, |_| true).is_none(),
            "another network's BSS must not satisfy an explicit request"
        );
    }

    #[test]
    fn weak_preferred_ssid_is_ignored() {
        let candidates = vec![
            candidate("Strong", -50, 1, false),
            candidate(
                "Preferred",
                crate::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM - 1,
                2,
                true,
            ),
        ];
        let (bss, network) =
            best_scan_candidate(&candidates).expect("candidate selected");
        assert_eq!(network.ssid, "Strong");
        assert_eq!(bss.signal_dbm, -50);
    }

    #[test]
    fn preferred_ssid_at_critical_threshold_still_wins() {
        let candidates = vec![
            candidate("Strong", -50, 1, false),
            candidate(
                "Preferred",
                crate::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM,
                2,
                true,
            ),
        ];
        let (bss, network) =
            best_scan_candidate(&candidates).expect("candidate selected");
        assert_eq!(network.ssid, "Preferred");
        assert_eq!(bss.signal_dbm, -80);
    }

    #[test]
    fn strongest_bss_wins_when_no_preferred_ssid_is_found() {
        let candidates = vec![
            candidate("Weak", -80, 1, false),
            candidate("Strong", -40, 2, false),
        ];
        let (bss, network) =
            best_scan_candidate(&candidates).expect("candidate selected");
        assert_eq!(network.ssid, "Strong");
        assert_eq!(bss.signal_dbm, -40);
    }

    #[test]
    fn weak_preferred_ssid_does_not_block_stronger_preferred_ssid() {
        let candidates = vec![
            candidate(
                "Preferred-Weak",
                crate::DEFAULT_SWITCH_SSID_LOWER_THAN_DBM - 5,
                1,
                true,
            ),
            candidate("Preferred-Strong", -75, 2, true),
            candidate("Non-Preferred", -40, 3, false),
        ];
        let (bss, network) =
            best_scan_candidate(&candidates).expect("candidate selected");
        assert_eq!(network.ssid, "Preferred-Strong");
        assert_eq!(bss.signal_dbm, -75);
    }

    #[test]
    fn strongest_bss_of_preferred_ssids_wins() {
        let candidates = vec![
            candidate("Preferred-A", -70, 1, true),
            candidate("Preferred-B", -60, 2, true),
            candidate("Strong", -40, 3, false),
        ];
        let (bss, network) =
            best_scan_candidate(&candidates).expect("candidate selected");
        assert_eq!(network.ssid, "Preferred-B");
        assert_eq!(bss.signal_dbm, -60);
    }

    #[test]
    fn best_scan_candidate_returns_none_for_empty_results() {
        assert!(best_scan_candidate(&[]).is_none());
    }

    #[test]
    fn pinned_network_selects_only_the_pinned_bss() {
        let (strong, _) = candidate("Home-SSID", -40, 2, false);
        let (weak, mut network) = candidate("Home-SSID", -60, 1, false);
        let pinned_bssid = weak.bssid;
        network.set_bssid(Some(pinned_bssid));
        let candidates =
            vec![(strong.clone(), network.clone()), (weak, network.clone())];

        // The pinned (weaker) BSS wins over the stronger one of the
        // same network even when `prefered` would not.
        let (bss, _) = best_scan_candidate(&candidates)
            .expect("the pinned BSS must be selected");
        assert_eq!(bss.bssid, pinned_bssid);
        assert_eq!(bss.signal_dbm, -60);

        // Pinned to a BSS missing from the scan: the network
        // contributes no candidate at all, however strong the visible
        // BSS of the same SSID is.
        let mut missing = NetworkConfig::new("Home-SSID");
        missing.set_bssid(Some([0x02, 0x00, 0x00, 0x00, 0x01, 9]));
        let candidates = vec![(strong, missing)];
        assert!(best_scan_candidate(&candidates).is_none());
    }

    #[test]
    fn pinned_network_never_fails_over_to_another_bss() {
        let (failed, mut network) = candidate("Home-SSID", -40, 1, false);
        let failed_bssid = failed.bssid;
        network.set_bssid(Some(failed_bssid));
        let (other, _) = candidate("Home-SSID", -50, 2, false);
        let candidates = vec![(failed, network.clone()), (other, network)];

        assert!(
            best_retry_candidate(
                &candidates,
                failed_bssid,
                "Home-SSID",
                SecurityType::Open,
                |_| false,
            )
            .is_none(),
            "a pinned network must not fail over to another BSS of the SSID"
        );
    }

    #[test]
    fn retry_candidate_skips_failed_bssid() {
        let candidates = vec![
            candidate("Same", -40, 1, false),
            candidate("Same", -50, 2, false),
            candidate("Same", -60, 3, false),
        ];
        let failed = candidates[0].0.bssid;
        let (bss, network) = best_retry_candidate(
            &candidates,
            failed,
            "Same",
            SecurityType::Open,
            |_| false,
        )
        .expect("alternative selected");
        assert_eq!(network.ssid, "Same");
        assert_eq!(bss.signal_dbm, -50);
    }

    #[test]
    fn retry_candidate_skips_other_ignored_bsses() {
        let candidates = vec![
            candidate("Same", -40, 1, false),
            candidate("Same", -50, 2, false),
            candidate("Same", -60, 3, false),
        ];
        let failed = candidates[0].0.bssid;
        let ignored_second = candidates[1].0.bssid;
        let (bss, _) = best_retry_candidate(
            &candidates,
            failed,
            "Same",
            SecurityType::Open,
            |bssid| *bssid == ignored_second,
        )
        .expect("alternative selected");
        assert_eq!(bss.signal_dbm, -60);
    }

    #[test]
    fn retry_candidate_requires_same_ssid_and_security() {
        let mut candidates = vec![
            candidate("Same", -50, 1, false),
            candidate("Other", -40, 2, false),
            candidate("Same", -55, 3, true),
        ];
        let mut strong_wpa2 = candidate("Same", -45, 4, false);
        strong_wpa2.0.security = SecurityType::Wpa2Psk;
        candidates.push(strong_wpa2);

        let failed = candidates[0].0.bssid;
        let (bss, network) = best_retry_candidate(
            &candidates,
            failed,
            "Same",
            SecurityType::Open,
            |_| false,
        )
        .expect("open alternative selected");
        assert_eq!(network.ssid, "Same");
        assert_eq!(bss.signal_dbm, -55);
        assert_eq!(bss.security, SecurityType::Open);
    }

    #[test]
    fn retry_candidate_matches_ft_bsses_of_the_same_ess() {
        let mut first = candidate("FT", -40, 1, false);
        first.0.security = SecurityType::FtPsk;
        let failed = first.0.bssid;
        let mut second = candidate("FT", -55, 2, false);
        second.0.security = SecurityType::FtPsk;
        let candidates = vec![first, second];

        let (bss, _) = best_retry_candidate(
            &candidates,
            failed,
            "FT",
            SecurityType::FtPsk,
            |_| false,
        )
        .expect("FT alternative selected");
        assert_eq!(bss.signal_dbm, -55);
        assert_eq!(bss.security, SecurityType::FtPsk);
    }

    #[test]
    fn retry_candidate_returns_none_when_all_bsses_tried() {
        let candidates = vec![candidate("Same", -40, 1, false)];
        let failed = candidates[0].0.bssid;
        assert!(
            best_retry_candidate(
                &candidates,
                failed,
                "Same",
                SecurityType::Open,
                |_| false,
            )
            .is_none()
        );
    }
}
