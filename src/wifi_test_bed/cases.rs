// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use shuli_ap::{
    ApConfig, BssConfig, ChannelWidth, Cipher, EapServerConfig, FtConfig, Pmf,
    R0khEntry, R1khEntry, RadioBand, RadioConfig, SaePwe as ApSaePwe,
    SecurityConfig, SecurityMode,
};

use crate::cli::ApOptions;

#[derive(Debug, Clone)]
pub(crate) struct Case {
    pub name: &'static str,
    pub description: &'static str,
    pub channel: u32,
    pub hw_mode: &'static str,
    pub band: RadioBand,
    pub channel_width: u16,
    pub secondary_channel: Option<i8>,
    pub center_channel: Option<u32>,
    pub ieee80211n: bool,
    pub require_ht: bool,
    pub ieee80211ac: bool,
    pub require_vht: bool,
    pub ieee80211ax: bool,
    pub require_he: bool,
    pub ieee80211be: bool,
    pub require_eht: bool,
    pub acs: bool,
    pub ieee80211h: bool,
    pub country: Option<&'static str>,
    pub ieee80211d: bool,
    pub beacon_int: u16,
    pub supported_rates: Option<Vec<u16>>,
    pub basic_rates: Option<Vec<u16>>,
    pub bsses: Vec<Bss>,
    pub station: Station,
    pub expects_roam: bool,
    pub expect_inactivity: bool,
    pub expected_group_rekeys: u64,
    pub expected_ptk_rekeys: u64,
    pub expected_okc_hits: u64,
    pub wait_pmksa_expiry: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Bss {
    pub ssid: String,
    pub bssid: Option<String>,
    pub hidden: bool,
    pub ignore_broadcast_ssid: u8,
    pub dtim_period: u8,
    pub wmm_enabled: bool,
    pub wmm_uapsd: bool,
    pub max_num_sta: u16,
    pub ap_max_inactivity: u16,
    pub max_listen_interval: u16,
    pub bridge: bool,
    pub ap_isolate: bool,
    pub mac_acl: Option<&'static str>,
    pub wpa_group_rekey: u32,
    pub wpa_ptk_rekey: u32,
    pub bss_transition: bool,
    pub rrm_neighbor_report: bool,
    pub nas_identifier: Option<String>,
    pub security: Security,
}

#[derive(Debug, Clone)]
pub(crate) struct Security {
    pub mode: &'static str,
    pub passphrase: Option<&'static str>,
    pub psk_file: bool,
    pub sae_password: Option<&'static str>,
    pub sae_password_id: Option<&'static str>,
    pub sae_pwe: Option<&'static str>,
    pub sae_groups: Option<Vec<u16>>,
    pub pmf: Option<&'static str>,
    pub pairwise_cipher: Option<&'static str>,
    pub group_cipher: Option<&'static str>,
    pub group_mgmt_cipher: Option<&'static str>,
    pub transition_disable: Option<u8>,
    pub extended_key_id: bool,
    pub anti_clogging_threshold: Option<u32>,
    pub pmksa_cache_lifetime: Option<u32>,
    pub okc: bool,
    pub ft: Option<Ft>,
    pub eap: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            mode: "open",
            passphrase: None,
            psk_file: false,
            sae_password: None,
            sae_password_id: None,
            sae_pwe: None,
            sae_groups: None,
            pmf: None,
            pairwise_cipher: None,
            group_cipher: None,
            group_mgmt_cipher: None,
            transition_disable: None,
            extended_key_id: false,
            anti_clogging_threshold: None,
            pmksa_cache_lifetime: None,
            okc: false,
            ft: None,
            eap: false,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Ft {
    pub mobility_domain: &'static str,
    pub key_holders: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct Station {
    pub ssid: String,
    pub password: Option<&'static str>,
    pub hidden: bool,
    pub sae_pwe: Option<&'static str>,
    pub sae_password_id: Option<&'static str>,
    pub ext_key_id: bool,
    pub eap: bool,
    pub expect_rejection: bool,
}

pub(crate) const PASS: &str = "12345678";
pub(crate) const EAP_ID: &str = "shuli-test";
pub(crate) const EAP_USER_FILE: &str = "eap-users";
pub(crate) const PSK_FILE: &str = "wpa-psk-file";
pub(crate) const MAC_FILE: &str = "mac-acl";
const CERT_DIR: &str = "testdata/certs";
const FT_KEY: &str =
    "000102030405060708090a0b0c0d0e0f000102030405060708090a0b0c0d0e0f";

pub(crate) fn selected(names: &[String]) -> Result<Vec<Case>, String> {
    let all = all_cases();
    let mut selected = Vec::new();
    for name in names {
        if name == "all" {
            return Ok(all);
        }
        let case = all
            .iter()
            .find(|case| case.name == name)
            .cloned()
            .ok_or_else(|| format!("unknown case {name}; use `--list`"))?;
        if !selected
            .iter()
            .any(|existing: &Case| existing.name == case.name)
        {
            selected.push(case);
        }
    }
    Ok(selected)
}

pub(crate) fn print_list() {
    println!("Available cases:");
    for case in all_cases() {
        println!("  {:<24} {}", case.name, case.description);
    }
    println!(
        "\nOut of scope: WEP, WPA1/TKIP, SAE-PK, FILS, DPP, WPS, RADIUS,\nand \
         FullMAC-only firmware offloads."
    );
}

pub(crate) struct EapPaths {
    pub ca_cert: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
}

pub(crate) fn eap_paths(repo: &Path) -> EapPaths {
    let dir = repo.join(CERT_DIR);
    EapPaths {
        ca_cert: dir.join("ca.pem"),
        server_cert: dir.join("server.pem"),
        server_key: dir.join("server.key"),
        client_cert: dir.join("client.pem"),
        client_key: dir.join("client.key"),
    }
}

pub(crate) fn eap_user_contents() -> String {
    format!("\"{EAP_ID}\" TLS\n")
}

impl Case {
    pub(crate) fn ap_config(
        &self,
        interface: &str,
        primary_bssid: Option<[u8; 6]>,
        options: &ApOptions,
        control_socket: &Path,
        eap_user_file: &Path,
        eap: &EapPaths,
    ) -> ApConfig {
        let channel = options.channel.unwrap_or(self.channel);
        let hw_mode = options
            .hw_mode
            .clone()
            .unwrap_or_else(|| self.hw_mode.to_string());
        let country = options
            .country
            .clone()
            .or_else(|| self.country.map(str::to_string));
        let bss = self
            .bsses
            .iter()
            .enumerate()
            .map(|(index, bss)| {
                let security = bss.security.ap_config(eap_user_file, eap);
                BssConfig {
                    ssid: bss.ssid.clone(),
                    interface: None,
                    bssid: bss.bssid.as_deref().and_then(parse_mac).or_else(
                        || (index == 0).then_some(primary_bssid).flatten(),
                    ),
                    dtim_period: options.dtim_period.unwrap_or(bss.dtim_period),
                    ignore_broadcast_ssid: hidden_ssid_mode(
                        bss.ignore_broadcast_ssid,
                    ),
                    hidden: bss.hidden,
                    wmm_enabled: options.wmm.unwrap_or(bss.wmm_enabled),
                    wmm_uapsd: options.wmm_uapsd.unwrap_or(bss.wmm_uapsd),
                    max_num_sta: options.max_num_sta.unwrap_or(bss.max_num_sta),
                    ap_max_inactivity: options
                        .ap_max_inactivity
                        .unwrap_or(bss.ap_max_inactivity),
                    max_listen_interval: bss.max_listen_interval,
                    bridge: None,
                    ap_isolate: bss.ap_isolate,
                    macaddr_acl: match bss.mac_acl {
                        Some("allow") => {
                            shuli_ap::MacAddrAcl::DenyUnlessAccepted
                        }
                        _ => shuli_ap::MacAddrAcl::AcceptUnlessDenied,
                    },
                    accept_mac_file: None,
                    deny_mac_file: None,
                    wpa_group_rekey: bss.wpa_group_rekey,
                    wpa_ptk_rekey: bss.wpa_ptk_rekey,
                    bss_transition: bss.bss_transition,
                    rrm_neighbor_report: bss.rrm_neighbor_report,
                    nas_identifier: bss.nas_identifier.clone(),
                    security,
                }
            })
            .collect();
        let channel_width = options.channel_width.unwrap_or(self.channel_width);
        let channel_width = ChannelWidth::try_from(channel_width)
            .expect("CLI validates channel width");
        ApConfig {
            control_socket: Some(control_socket.to_path_buf()),
            radios: vec![RadioConfig {
                phy: None,
                interface: Some(interface.to_string()),
                channel,
                hw_mode,
                band: options.band.unwrap_or(self.band),
                beacon_int: options.beacon_int.unwrap_or(self.beacon_int),
                supported_rates: options
                    .supported_rates
                    .clone()
                    .or_else(|| self.supported_rates.clone()),
                basic_rates: options
                    .basic_rates
                    .clone()
                    .or_else(|| self.basic_rates.clone()),
                ieee80211d: country.is_some()
                    && (options.country.is_some() || self.ieee80211d),
                country,
                ieee80211n: options.ieee80211n.unwrap_or(self.ieee80211n),
                require_ht: options.require_ht.unwrap_or(self.require_ht),
                channel_width,
                secondary_channel: options
                    .secondary_channel
                    .or(self.secondary_channel),
                center_channel: options.center_channel.or(self.center_channel),
                ieee80211ac: options.ieee80211ac.unwrap_or(self.ieee80211ac),
                require_vht: options.require_vht.unwrap_or(self.require_vht),
                ieee80211ax: options.ieee80211ax.unwrap_or(self.ieee80211ax),
                require_he: options.require_he.unwrap_or(self.require_he),
                ieee80211be: options.ieee80211be.unwrap_or(self.ieee80211be),
                require_eht: options.require_eht.unwrap_or(self.require_eht),
                acs: options.acs.unwrap_or(self.acs),
                ieee80211h: options.ieee80211h.unwrap_or(self.ieee80211h),
                bss,
            }],
        }
    }

    pub(crate) fn station_payload(
        &self,
        eap: &EapPaths,
        options: &ApOptions,
    ) -> Value {
        let station = &self.station;
        let mut payload = json!({
            "ssid": station.ssid,
            "hidden": station.hidden,
            "expected_bssids": self.bsses.iter().filter_map(|bss| bss.bssid.as_ref()).collect::<Vec<_>>(),
            "expected": self.expected_metadata(options),
        });
        let object = payload.as_object_mut().expect("station payload object");
        if let Some(password) = station.password {
            object.insert("password".to_string(), json!(password));
        }
        if let Some(value) = station.sae_pwe {
            object.insert("sae_pwe".to_string(), json!(value));
        }
        if let Some(value) = station.sae_password_id {
            object.insert("sae_password_id".to_string(), json!(value));
        }
        if station.ext_key_id {
            object.insert("ext_key_id".to_string(), Value::Bool(true));
        }
        if station.eap {
            object.insert(
                "eap".to_string(),
                json!({
                    "identity": EAP_ID,
                    "ca_cert": eap.ca_cert,
                    "client_cert": eap.client_cert,
                    "client_key": eap.client_key,
                }),
            );
        }
        if station.expect_rejection {
            object.insert("expect_rejection".to_string(), Value::Bool(true));
        }
        if self.expect_inactivity {
            object.insert("expect_inactivity".to_string(), Value::Bool(true));
        }
        payload
    }

    pub(crate) fn configure_psk_file(
        &self,
        config: &mut ApConfig,
        path: &Path,
    ) {
        for (index, bss) in self.bsses.iter().enumerate() {
            if bss.security.psk_file {
                config.radios[0].bss[index].security.wpa_psk_file =
                    Some(path.to_path_buf());
            }
        }
    }

    pub(crate) fn configure_bridge(&self, config: &mut ApConfig, bridge: &str) {
        for (index, bss) in self.bsses.iter().enumerate() {
            if bss.bridge {
                config.radios[0].bss[index].bridge = Some(bridge.to_string());
            }
        }
    }

    pub(crate) fn configure_mac_acl(&self, config: &mut ApConfig, path: &Path) {
        for (index, bss) in self.bsses.iter().enumerate() {
            match bss.mac_acl {
                Some("allow") => {
                    config.radios[0].bss[index].accept_mac_file =
                        Some(path.to_path_buf());
                }
                Some("deny") => {
                    config.radios[0].bss[index].deny_mac_file =
                        Some(path.to_path_buf());
                }
                _ => {}
            }
        }
    }

    fn expected_metadata(&self, options: &ApOptions) -> Value {
        let primary = self.bsses.first().expect("case has at least one BSS");
        let channel = options.channel.unwrap_or(self.channel);
        let hw_mode = options.hw_mode.as_deref().unwrap_or(self.hw_mode);
        let band = options.band.unwrap_or(self.band);
        let country = options
            .country
            .clone()
            .or_else(|| self.country.map(str::to_string))
            .map(|country| country.to_ascii_uppercase());
        let channel_width = options.channel_width.unwrap_or(self.channel_width);
        let ht = options.ieee80211n.unwrap_or(self.ieee80211n);
        let vht = options.ieee80211ac.unwrap_or(self.ieee80211ac);
        let he = options.ieee80211ax.unwrap_or(self.ieee80211ax);
        let eht = options.ieee80211be.unwrap_or(self.ieee80211be);
        let acs = options.acs.unwrap_or(self.acs);
        let supported = options
            .supported_rates
            .clone()
            .or_else(|| self.supported_rates.clone())
            .unwrap_or_else(|| default_supported_rates(hw_mode));
        let require_ht = options.require_ht.unwrap_or(self.require_ht);
        let require_vht = options.require_vht.unwrap_or(self.require_vht);
        let require_he = options.require_he.unwrap_or(self.require_he);
        let basic = options
            .basic_rates
            .clone()
            .or_else(|| self.basic_rates.clone())
            .unwrap_or_else(|| default_basic_rates(hw_mode));
        json!({
            "frequency_mhz": if acs {
                Value::Null
            } else {
                json!(channel_frequency(channel, hw_mode, band))
            },
            "channel_width_mhz": channel_width,
            "ht": ht,
            "require_ht": require_ht,
            "vht": vht,
            "require_vht": require_vht,
            "he": he,
            "require_he": require_he,
            "eht": eht,
            "require_eht": options.require_eht.unwrap_or(self.require_eht),
            "beacon_interval": options.beacon_int.unwrap_or(self.beacon_int),
            "dtim_period": options.dtim_period.unwrap_or(primary.dtim_period),
            "supported_rates_100kbps": supported,
            "basic_rates_100kbps": basic,
            "wmm": options.wmm.unwrap_or(primary.wmm_enabled),
            "wmm_uapsd": options.wmm_uapsd.unwrap_or(primary.wmm_uapsd),
            "country_code": country,
        })
    }
}

fn hidden_ssid_mode(mode: u8) -> shuli_ap::IgnoreBroadcastSsid {
    match mode {
        1 => shuli_ap::IgnoreBroadcastSsid::ZeroLength,
        2 => shuli_ap::IgnoreBroadcastSsid::ZeroContents,
        _ => shuli_ap::IgnoreBroadcastSsid::Visible,
    }
}

fn default_supported_rates(hw_mode: &str) -> Vec<u16> {
    match hw_mode {
        "a" => vec![60, 90, 120, 180, 240, 360, 480, 540],
        "b" => vec![10, 20, 55, 110],
        _ => vec![10, 20, 55, 110, 60, 90, 120, 180, 240, 360, 480, 540],
    }
}

fn default_basic_rates(hw_mode: &str) -> Vec<u16> {
    match hw_mode {
        "a" => vec![60, 120, 240],
        "b" => vec![10, 20],
        _ => vec![10, 20, 55, 110],
    }
}

fn channel_frequency(channel: u32, hw_mode: &str, band: RadioBand) -> u32 {
    match (band, hw_mode) {
        (RadioBand::Ghz6, _) => 5950 + 5 * channel,
        (RadioBand::Ghz5, _) | (RadioBand::Auto, "a") => 5000 + 5 * channel,
        _ => 2407 + 5 * channel,
    }
}

impl Security {
    fn ap_config(
        &self,
        eap_user_file: &Path,
        eap_paths: &EapPaths,
    ) -> SecurityConfig {
        SecurityConfig {
            mode: security_mode(self.mode),
            passphrase: self.passphrase.map(str::to_string),
            wpa_psk_file: None,
            sae_password: self.sae_password.map(str::to_string),
            sae_password_id: self.sae_password_id.map(str::to_string),
            sae_pwe: self.sae_pwe.map(sae_pwe).unwrap_or_default(),
            sae_groups: self.sae_groups.clone().unwrap_or_else(|| vec![19]),
            pmf: self.pmf.map(pmf).unwrap_or_default(),
            pairwise_cipher: self
                .pairwise_cipher
                .map(cipher)
                .unwrap_or_default(),
            group_cipher: self.group_cipher.map(cipher).unwrap_or_default(),
            group_mgmt_cipher: self
                .group_mgmt_cipher
                .map(cipher)
                .unwrap_or_default(),
            transition_disable: self.transition_disable,
            extended_key_id: self.extended_key_id,
            anti_clogging_threshold: self.anti_clogging_threshold,
            pmksa_cache_lifetime: self.pmksa_cache_lifetime.unwrap_or(43200),
            okc: self.okc,
            ft: self.ft.as_ref().map(ft_config),
            eap: self.eap.then(|| EapServerConfig {
                ca_cert: eap_paths.ca_cert.display().to_string(),
                server_cert: eap_paths.server_cert.display().to_string(),
                private_key: eap_paths.server_key.display().to_string(),
                users: Some(eap_user_file.display().to_string()),
            }),
        }
    }
}

fn all_cases() -> Vec<Case> {
    vec![
        named("open", "open authentication and data path", open()),
        named("ht20", "HT20 with required HT and data path", ht20()),
        named("ht40", "HT40 with required HT and data path", ht40()),
        named("vht80", "VHT80 with required VHT and data path", vht80()),
        named("he40", "HE40 with required HE and data path", he40()),
        named("he80", "HE80 with required HE and data path", he80()),
        named(
            "wpa2-psk",
            "WPA2-Personal CCMP, PMF disabled",
            psk("Wpa2Psk", "disabled", false),
        ),
        named("open-bridge", "open BSS attached to a bridge", bridge()),
        named("open-isolate", "open BSS with AP isolation", isolate()),
        named("acl-allow", "MAC allow-list admission", acl_allow()),
        named("acl-deny", "MAC deny-list rejection", acl_deny()),
        named(
            "max-num-sta",
            "maximum station count rejection",
            max_num_sta(),
        ),
        named(
            "max-listen-interval",
            "association listen-interval rejection",
            max_listen_interval(),
        ),
        named(
            "ap-inactivity",
            "AP inactivity timeout disconnection",
            ap_inactivity(),
        ),
        named(
            "wpa2-psk-pmf-optional",
            "WPA2-Personal with optional PMF",
            psk("Wpa2Psk", "optional", false),
        ),
        named(
            "wpa2-psk-pmf-required",
            "WPA2-Personal with required PMF",
            psk("Wpa2Psk", "required", false),
        ),
        named(
            "wpa2-psk-sha256",
            "WPA2-Personal PSK-SHA256 AKM",
            psk("Wpa2PskSha256", "disabled", false),
        ),
        named(
            "wpa2-psk-file",
            "WPA2-Personal with a per-station PSK file",
            psk_file(),
        ),
        named(
            "sae-h2e",
            "WPA3-SAE with hash-to-element",
            sae("h2e", None, false, None, None, false),
        ),
        named(
            "sae-hnp",
            "WPA3-SAE with hunting-and-pecking",
            sae("hnp", None, false, None, None, false),
        ),
        named(
            "sae-group-19",
            "WPA3-SAE restricted to P-256 group 19",
            sae_group_19(),
        ),
        named(
            "sae-password-id",
            "WPA3-SAE password identifier",
            sae("h2e", Some("corp-id"), false, None, None, false),
        ),
        named(
            "sae-anti-clogging",
            "WPA3-SAE mandatory anti-clogging token",
            sae("auto", None, false, Some(0), None, false),
        ),
        named(
            "sae-bip-gmac256",
            "WPA3-SAE with BIP-GMAC-256 group management",
            sae("h2e", None, true, None, None, false),
        ),
        named(
            "sae-transition-disable",
            "WPA3-SAE Transition Disable advertisement",
            sae("h2e", None, false, None, Some(0x08), false),
        ),
        named(
            "sae-ext-key-id",
            "WPA3-SAE Extended Key ID",
            sae("h2e", None, false, None, None, true),
        ),
        named("owe", "Enhanced Open / OWE", owe()),
        named(
            "wpa2-eap",
            "WPA2-Enterprise EAP-TLS",
            enterprise("Wpa2Eap", "optional"),
        ),
        named(
            "wpa3-eap",
            "WPA3-Enterprise EAP-TLS",
            enterprise("Wpa3Eap", "required"),
        ),
        named("hidden-wpa2", "hidden WPA2-Personal SSID", hidden_wpa2()),
        named(
            "hidden-zero-length",
            "WPA2-SSID hidden with mode 1",
            hidden_mode_wpa2(1),
        ),
        named(
            "hidden-zero-contents",
            "WPA2-SSID hidden with mode 2",
            hidden_mode_wpa2(2),
        ),
        named(
            "beacon-dtim",
            "custom beacon interval and DTIM period",
            beacon_dtim(),
        ),
        named(
            "custom-rates",
            "custom supported and basic rates",
            custom_rates(),
        ),
        named("wmm", "WMM parameter advertisement", wmm_case()),
        named("wmm-uapsd", "WMM U-APSD advertisement", wmm_uapsd()),
        named("group-rekey", "GTK and IGTK group-key rekey", group_rekey()),
        named("ptk-rekey", "per-station PTK rekey", ptk_rekey()),
        named(
            "pmksa-lifetime",
            "PMKSA cache expiry and fallback",
            pmksa_lifetime(),
        ),
        named("okc-roam", "WPA2-PSK OKC roam", okc_roam()),
        named(
            "open-5ghz",
            "open 5 GHz BSS with regulatory country",
            open_5ghz(),
        ),
        named("acs-5ghz", "automatic 5 GHz channel selection", acs_5ghz()),
        named(
            "ft-psk-roam",
            "FT-PSK two-BSS BTM roam",
            ft("FtPsk", "optional"),
        ),
        named(
            "ft-psk-file",
            "FT-PSK with a per-station PSK file",
            ft_psk_file(),
        ),
        named(
            "ft-sae-roam",
            "FT-SAE two-BSS BTM roam",
            ft("FtSae", "required"),
        ),
    ]
}

fn named(
    name: &'static str,
    description: &'static str,
    mut case: Case,
) -> Case {
    case.name = name;
    case.description = description;
    case
}

fn open() -> Case {
    single(
        "Shuli-TB-Open",
        Security::default(),
        StationSpec::open(),
        false,
    )
}

fn ht20() -> Case {
    let mut case = open();
    case.channel = 6;
    case.channel_width = 20;
    case.ieee80211n = true;
    case.require_ht = true;
    case.bsses[0].wmm_enabled = true;
    case
}

fn ht40() -> Case {
    let mut case = ht20();
    case.channel_width = 40;
    case.secondary_channel = Some(1);
    case
}

fn vht80() -> Case {
    let mut case = open();
    case.channel = 36;
    case.hw_mode = "a";
    case.country = Some("CN");
    case.ieee80211d = true;
    case.channel_width = 80;
    case.center_channel = Some(42);
    case.ieee80211n = true;
    case.require_ht = true;
    case.ieee80211ac = true;
    case.require_vht = true;
    case.bsses[0].wmm_enabled = true;
    case
}

fn he80() -> Case {
    let mut case = vht80();
    case.ieee80211ax = true;
    case.require_he = true;
    case.bsses[0].bss_transition = false;
    case.bsses[0].rrm_neighbor_report = false;
    case
}

fn he40() -> Case {
    let mut case = open();
    case.channel = 36;
    case.hw_mode = "a";
    case.country = Some("CN");
    case.ieee80211d = true;
    case.channel_width = 40;
    case.secondary_channel = Some(1);
    case.ieee80211n = true;
    case.require_ht = true;
    case.ieee80211ac = true;
    case.require_vht = true;
    case.ieee80211ax = true;
    case.require_he = true;
    case.bsses[0].wmm_enabled = true;
    case.bsses[0].bss_transition = false;
    case.bsses[0].rrm_neighbor_report = false;
    case
}

fn bridge() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-Bridge".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].bridge = true;
    case
}

fn isolate() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-Isolate".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].ap_isolate = true;
    case
}

fn acl_allow() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-ACL-Allow".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].mac_acl = Some("allow");
    case
}

fn acl_deny() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-ACL-Deny".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].mac_acl = Some("deny");
    case
}

fn max_num_sta() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-Max-Sta".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].max_num_sta = 0;
    case
}

fn max_listen_interval() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-Listen-Interval".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].max_listen_interval = 1;
    case.station.expect_rejection = true;
    case
}

fn ap_inactivity() -> Case {
    let mut case = open();
    case.bsses[0].ssid = "Shuli-TB-Inactivity".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].ap_max_inactivity = 2;
    case.expect_inactivity = true;
    case
}

fn psk(mode: &'static str, pmf: &'static str, ext_key_id: bool) -> Case {
    let ssid = if mode == "Wpa2PskSha256" {
        "Shuli-TB-PSK-SHA256"
    } else {
        "Shuli-TB-PSK"
    };
    let security = Security {
        mode,
        passphrase: Some(PASS),
        pmf: Some(pmf),
        extended_key_id: ext_key_id,
        ..Default::default()
    };
    single(
        ssid,
        security,
        StationSpec {
            password: Some(PASS),
            ext_key_id,
            ..StationSpec::psk()
        },
        false,
    )
}

fn psk_file() -> Case {
    let mut case = psk("Wpa2Psk", "optional", false);
    case.bsses[0].ssid = "Shuli-TB-PSK-File".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].security.passphrase = None;
    case.bsses[0].security.psk_file = true;
    case
}

fn sae(
    pwe: &'static str,
    password_id: Option<&'static str>,
    bip_gmac: bool,
    anti_clogging: Option<u32>,
    transition_disable: Option<u8>,
    ext_key_id: bool,
) -> Case {
    let security = Security {
        mode: "Sae",
        sae_password: Some(PASS),
        sae_password_id: password_id,
        sae_pwe: Some(pwe),
        pmf: Some("required"),
        group_mgmt_cipher: bip_gmac.then_some("bip-gmac-256"),
        anti_clogging_threshold: anti_clogging,
        transition_disable,
        extended_key_id: ext_key_id,
        ..Default::default()
    };
    single(
        "Shuli-TB-SAE",
        security,
        StationSpec {
            password: Some(PASS),
            sae_pwe: Some(pwe),
            sae_password_id: password_id,
            ext_key_id,
            ..StationSpec::psk()
        },
        false,
    )
}

fn sae_group_19() -> Case {
    let mut case = sae("h2e", None, false, None, None, false);
    case.bsses[0].security.sae_groups = Some(vec![19]);
    case
}

fn owe() -> Case {
    single(
        "Shuli-TB-OWE",
        Security {
            mode: "Owe",
            pmf: Some("required"),
            ..Default::default()
        },
        StationSpec::open(),
        false,
    )
}

fn enterprise(mode: &'static str, pmf: &'static str) -> Case {
    single(
        "Shuli-TB-EAP",
        Security {
            mode,
            pmf: Some(pmf),
            eap: true,
            ..Default::default()
        },
        StationSpec {
            eap: true,
            ..StationSpec::open()
        },
        false,
    )
}

fn hidden_wpa2() -> Case {
    hidden_mode_wpa2(1)
}

fn hidden_mode_wpa2(mode: u8) -> Case {
    let mut case = psk("Wpa2Psk", "optional", false);
    case.bsses[0].ssid = format!("Shuli-TB-Hidden-{mode}");
    case.bsses[0].hidden = true;
    case.bsses[0].ignore_broadcast_ssid = mode;
    case.station.ssid = case.bsses[0].ssid.clone();
    case.station.hidden = true;
    case
}

fn beacon_dtim() -> Case {
    let mut case = open();
    case.beacon_int = 200;
    case.bsses[0].dtim_period = 3;
    case
}

fn custom_rates() -> Case {
    let mut case = open();
    case.supported_rates = Some(vec![10, 20, 60, 120, 240, 540]);
    case.basic_rates = Some(vec![10, 20, 60]);
    case
}

fn wmm_case() -> Case {
    let mut case = open();
    case.bsses[0].wmm_enabled = true;
    case
}

fn wmm_uapsd() -> Case {
    let mut case = wmm_case();
    case.bsses[0].wmm_uapsd = true;
    case
}

fn group_rekey() -> Case {
    let mut case = psk("Wpa2Psk", "optional", false);
    case.bsses[0].ssid = "Shuli-TB-Group-Rekey".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].wpa_group_rekey = 2;
    case.expected_group_rekeys = 1;
    case
}

fn ptk_rekey() -> Case {
    let mut case = psk("Wpa2Psk", "optional", false);
    case.bsses[0].ssid = "Shuli-TB-PTK-Rekey".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].wpa_group_rekey = 0;
    case.bsses[0].wpa_ptk_rekey = 2;
    case.expected_ptk_rekeys = 1;
    case
}

fn pmksa_lifetime() -> Case {
    let mut case = sae("h2e", None, false, None, None, false);
    case.bsses[0].ssid = "Shuli-TB-PMKSA-Lifetime".to_string();
    case.station.ssid = case.bsses[0].ssid.clone();
    case.bsses[0].security.pmksa_cache_lifetime = Some(2);
    case.wait_pmksa_expiry = true;
    case
}

fn okc_roam() -> Case {
    let security = Security {
        mode: "Wpa2Psk",
        passphrase: Some(PASS),
        pmf: Some("disabled"),
        okc: true,
        ..Default::default()
    };
    Case {
        name: "",
        description: "",
        channel: 1,
        hw_mode: "g",
        band: Default::default(),
        channel_width: 20,
        secondary_channel: None,
        center_channel: None,
        ieee80211n: false,
        require_ht: false,
        ieee80211ac: false,
        require_vht: false,
        ieee80211ax: false,
        require_he: false,
        ieee80211be: false,
        require_eht: false,
        acs: false,
        ieee80211h: false,
        country: None,
        ieee80211d: false,
        beacon_int: 100,
        supported_rates: None,
        basic_rates: None,
        bsses: vec![
            bss(
                "Shuli-TB-OKC",
                None,
                false,
                true,
                true,
                Some("ap1"),
                security.clone(),
            ),
            bss(
                "Shuli-TB-OKC",
                Some("02:00:00:00:03:00"),
                false,
                true,
                true,
                Some("ap2"),
                security,
            ),
        ],
        station: Station {
            ssid: "Shuli-TB-OKC".to_string(),
            password: Some(PASS),
            hidden: false,
            sae_pwe: None,
            sae_password_id: None,
            ext_key_id: false,
            eap: false,
            expect_rejection: false,
        },
        expects_roam: true,
        expect_inactivity: false,
        expected_group_rekeys: 0,
        expected_ptk_rekeys: 0,
        expected_okc_hits: 1,
        wait_pmksa_expiry: false,
    }
}

fn open_5ghz() -> Case {
    let mut case = open();
    case.channel = 36;
    case.hw_mode = "a";
    case.country = Some("CN");
    case.ieee80211d = true;
    case
}

fn acs_5ghz() -> Case {
    let mut case = open_5ghz();
    case.channel = 149;
    case.band = RadioBand::Ghz5;
    case.acs = true;
    case
}

fn ft(mode: &'static str, pmf: &'static str) -> Case {
    let security = Security {
        mode,
        passphrase: (mode == "FtPsk").then_some(PASS),
        sae_password: (mode == "FtSae").then_some(PASS),
        sae_pwe: (mode == "FtSae").then_some("auto"),
        pmf: Some(pmf),
        ft: Some(Ft {
            mobility_domain: "a1b2",
            key_holders: vec![
                "02:00:00:00:01:00".to_string(),
                "02:00:00:00:03:00".to_string(),
            ],
        }),
        ..Default::default()
    };
    Case {
        name: "",
        description: "",
        channel: 1,
        hw_mode: "g",
        band: Default::default(),
        channel_width: 20,
        secondary_channel: None,
        center_channel: None,
        ieee80211n: false,
        require_ht: false,
        ieee80211ac: false,
        require_vht: false,
        ieee80211ax: false,
        require_he: false,
        ieee80211be: false,
        require_eht: false,
        acs: false,
        ieee80211h: false,
        country: None,
        ieee80211d: false,
        beacon_int: 100,
        supported_rates: None,
        basic_rates: None,
        bsses: vec![
            bss(
                "Shuli-TB-FT",
                Some("02:00:00:00:01:00"),
                false,
                true,
                true,
                Some("ap1"),
                security.clone(),
            ),
            bss(
                "Shuli-TB-FT",
                Some("02:00:00:00:03:00"),
                false,
                true,
                true,
                Some("ap2"),
                security,
            ),
        ],
        station: Station {
            ssid: "Shuli-TB-FT".to_string(),
            password: Some(PASS),
            hidden: false,
            sae_pwe: (mode == "FtSae").then_some("auto"),
            sae_password_id: None,
            ext_key_id: false,
            eap: false,
            expect_rejection: false,
        },
        expects_roam: true,
        expect_inactivity: false,
        expected_group_rekeys: 0,
        expected_ptk_rekeys: 0,
        expected_okc_hits: 0,
        wait_pmksa_expiry: false,
    }
}

fn ft_psk_file() -> Case {
    let mut case = ft("FtPsk", "optional");
    for bss in &mut case.bsses {
        bss.security.passphrase = None;
        bss.security.psk_file = true;
    }
    case
}

struct StationSpec {
    password: Option<&'static str>,
    hidden: bool,
    sae_pwe: Option<&'static str>,
    sae_password_id: Option<&'static str>,
    ext_key_id: bool,
    eap: bool,
    expect_rejection: bool,
}

impl StationSpec {
    fn open() -> Self {
        Self {
            password: None,
            hidden: false,
            sae_pwe: None,
            sae_password_id: None,
            ext_key_id: false,
            eap: false,
            expect_rejection: false,
        }
    }

    fn psk() -> Self {
        Self {
            password: Some(PASS),
            ..Self::open()
        }
    }
}

fn single(
    ssid: &str,
    security: Security,
    station: StationSpec,
    expects_roam: bool,
) -> Case {
    Case {
        name: "",
        description: "",
        channel: 1,
        hw_mode: "g",
        band: Default::default(),
        channel_width: 20,
        secondary_channel: None,
        center_channel: None,
        ieee80211n: false,
        require_ht: false,
        ieee80211ac: false,
        require_vht: false,
        ieee80211ax: false,
        require_he: false,
        ieee80211be: false,
        require_eht: false,
        acs: false,
        ieee80211h: false,
        country: None,
        ieee80211d: false,
        beacon_int: 100,
        supported_rates: None,
        basic_rates: None,
        bsses: vec![bss(
            ssid,
            None,
            station.hidden,
            true,
            true,
            Some("ap1"),
            security,
        )],
        station: Station {
            ssid: ssid.to_string(),
            password: station.password,
            hidden: station.hidden,
            sae_pwe: station.sae_pwe,
            sae_password_id: station.sae_password_id,
            ext_key_id: station.ext_key_id,
            eap: station.eap,
            expect_rejection: station.expect_rejection,
        },
        expects_roam,
        expect_inactivity: false,
        expected_group_rekeys: 0,
        expected_ptk_rekeys: 0,
        expected_okc_hits: 0,
        wait_pmksa_expiry: false,
    }
}

fn bss(
    ssid: &str,
    bssid: Option<&str>,
    hidden: bool,
    bss_transition: bool,
    rrm_neighbor_report: bool,
    nas_identifier: Option<&str>,
    security: Security,
) -> Bss {
    Bss {
        ssid: ssid.to_string(),
        bssid: bssid.map(str::to_string),
        hidden,
        ignore_broadcast_ssid: u8::from(hidden),
        dtim_period: 2,
        wmm_enabled: false,
        wmm_uapsd: false,
        max_num_sta: 2007,
        ap_max_inactivity: 300,
        max_listen_interval: u16::MAX,
        bridge: false,
        ap_isolate: false,
        mac_acl: None,
        wpa_group_rekey: 86400,
        wpa_ptk_rekey: 0,
        bss_transition,
        rrm_neighbor_report,
        nas_identifier: nas_identifier.map(str::to_string),
        security,
    }
}

fn security_mode(value: &str) -> SecurityMode {
    match value {
        "open" => SecurityMode::Open,
        "wpa2-psk" | "Wpa2Psk" => SecurityMode::Wpa2Psk,
        "wpa2-psk-sha256" | "Wpa2PskSha256" => SecurityMode::Wpa2PskSha256,
        "sae" | "Sae" => SecurityMode::Sae,
        "owe" | "Owe" => SecurityMode::Owe,
        "wpa2-eap" | "Wpa2Eap" => SecurityMode::Wpa2Eap,
        "wpa3-eap" | "Wpa3Eap" => SecurityMode::Wpa3Eap,
        "ft-psk" | "FtPsk" => SecurityMode::FtPsk,
        "ft-sae" | "FtSae" => SecurityMode::FtSae,
        other => panic!("unsupported AP security mode {other}"),
    }
}

fn pmf(value: &str) -> Pmf {
    match value {
        "disabled" => Pmf::Disabled,
        "optional" => Pmf::Optional,
        "required" => Pmf::Required,
        other => panic!("unsupported PMF mode {other}"),
    }
}

fn sae_pwe(value: &str) -> ApSaePwe {
    match value {
        "auto" => ApSaePwe::Auto,
        "h2e" => ApSaePwe::H2e,
        "hnp" => ApSaePwe::Hnp,
        other => panic!("unsupported SAE PWE mode {other}"),
    }
}

fn cipher(value: &str) -> Cipher {
    match value {
        "ccmp" => Cipher::Ccmp128,
        "tkip" => Cipher::Tkip,
        "bip-cmac-128" => Cipher::BipCmac128,
        "bip-gmac-256" => Cipher::BipGmac256,
        other => panic!("unsupported cipher {other}"),
    }
}

fn ft_config(ft: &Ft) -> FtConfig {
    FtConfig {
        mobility_domain: Some(ft.mobility_domain.to_string()),
        r0_key_lifetime: Some(10000),
        pmk_r1_push: true,
        r0kh: ft
            .key_holders
            .iter()
            .enumerate()
            .map(|(index, bssid)| R0khEntry {
                bssid: bssid.clone(),
                nas_id: format!("ap{}", index + 1),
                key: FT_KEY.to_string(),
            })
            .collect(),
        r1kh: ft
            .key_holders
            .iter()
            .map(|bssid| R1khEntry {
                bssid: bssid.clone(),
                key: FT_KEY.to_string(),
            })
            .collect(),
    }
}

pub(crate) fn parse_mac(value: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = value.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        mac[index] = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> ApOptions {
        ApOptions {
            listen: "127.0.0.1:12384".parse().unwrap(),
            iface: None,
            cases: Vec::new(),
            channel: None,
            hw_mode: None,
            band: Default::default(),
            channel_width: None,
            secondary_channel: None,
            center_channel: None,
            ieee80211n: None,
            require_ht: None,
            ieee80211ac: None,
            require_vht: None,
            ieee80211ax: None,
            require_he: None,
            ieee80211be: None,
            require_eht: None,
            acs: None,
            ieee80211h: None,
            country: None,
            beacon_int: None,
            dtim_period: None,
            supported_rates: None,
            basic_rates: None,
            wmm: None,
            wmm_uapsd: None,
            max_num_sta: None,
            ap_max_inactivity: None,
            timeout_secs: 45,
            keep_going: true,
            output_dir: "/tmp/shuli-test".into(),
        }
    }

    #[test]
    fn matrix_covers_expected_security_modes() {
        let all = all_cases();
        let names: Vec<&str> = all.iter().map(|case| case.name).collect();
        for expected in [
            "open",
            "ht20",
            "ht40",
            "vht80",
            "he40",
            "he80",
            "acs-5ghz",
            "wpa2-psk",
            "open-bridge",
            "open-isolate",
            "acl-allow",
            "acl-deny",
            "max-num-sta",
            "max-listen-interval",
            "ap-inactivity",
            "wpa2-psk-pmf-required",
            "wpa2-psk-sha256",
            "wpa2-psk-file",
            "sae-h2e",
            "sae-hnp",
            "sae-group-19",
            "owe",
            "wpa2-eap",
            "wpa3-eap",
            "ft-psk-roam",
            "ft-psk-file",
            "ft-sae-roam",
            "open-5ghz",
            "beacon-dtim",
            "custom-rates",
            "wmm",
            "wmm-uapsd",
            "group-rekey",
            "ptk-rekey",
            "pmksa-lifetime",
            "okc-roam",
            "hidden-zero-length",
            "hidden-zero-contents",
        ] {
            assert!(names.contains(&expected), "missing case {expected}");
        }
    }

    #[test]
    fn ft_case_builds_two_bsses_and_key_holders() {
        let case = selected(&["ft-sae-roam".to_string()])
            .expect("select FT case")
            .remove(0);
        let paths = eap_paths(Path::new("/repo"));
        let config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options(),
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &paths,
        );
        let radio = &config.radios[0];
        assert_eq!(radio.bss.len(), 2);
        assert_eq!(radio.bss[0].security.mode, SecurityMode::FtSae);
        let ft = radio.bss[0].security.ft.as_ref().expect("FT config");
        assert_eq!(ft.r0kh.len(), 2);
        assert_eq!(ft.r1kh.len(), 2);
    }

    #[test]
    fn base_cases_build_hostapd_compatibility_settings() {
        let paths = eap_paths(Path::new("/repo"));
        let options = options();
        for name in [
            "ht20",
            "ht40",
            "vht80",
            "he40",
            "he80",
            "acs-5ghz",
            "open-5ghz",
            "beacon-dtim",
            "custom-rates",
            "wmm",
            "wmm-uapsd",
            "group-rekey",
            "ptk-rekey",
            "pmksa-lifetime",
            "okc-roam",
            "acl-allow",
            "acl-deny",
        ] {
            let case = selected(&[name.to_string()])
                .expect("select case")
                .remove(0);
            let config = case.ap_config(
                "wlan0",
                Some([0x02, 0, 0, 0, 1, 0]),
                &options,
                Path::new("/tmp/ap.sock"),
                Path::new("/tmp/eap-users"),
                &paths,
            );
            let radio = &config.radios[0];
            match name {
                "ht20" | "ht40" => {
                    assert!(radio.ieee80211n);
                    assert!(radio.require_ht);
                    assert!(radio.bss[0].wmm_enabled);
                    let expected = if name == "ht40" {
                        ChannelWidth::Mhz40
                    } else {
                        ChannelWidth::Mhz20
                    };
                    assert_eq!(radio.channel_width, expected);
                    assert_eq!(
                        radio.secondary_channel,
                        (name == "ht40").then_some(1)
                    );
                }
                "vht80" => {
                    assert_eq!(radio.channel, 36);
                    assert_eq!(radio.channel_width, ChannelWidth::Mhz80);
                    assert_eq!(radio.center_channel, Some(42));
                    assert!(radio.ieee80211ac);
                    assert!(radio.require_vht);
                    assert!(radio.bss[0].wmm_enabled);
                }
                "he80" => {
                    assert!(radio.ieee80211ax);
                    assert!(radio.require_he);
                    assert_eq!(radio.channel_width, ChannelWidth::Mhz80);
                    assert!(radio.bss[0].wmm_enabled);
                }
                "he40" => {
                    assert!(radio.ieee80211ax);
                    assert!(radio.require_he);
                    assert_eq!(radio.channel_width, ChannelWidth::Mhz40);
                    assert_eq!(radio.secondary_channel, Some(1));
                    assert!(radio.bss[0].wmm_enabled);
                }
                "open-5ghz" => {
                    assert_eq!(radio.channel, 36);
                    assert_eq!(radio.hw_mode, "a");
                    assert_eq!(radio.country.as_deref(), Some("CN"));
                    assert!(radio.ieee80211d);
                }
                "acs-5ghz" => {
                    assert!(radio.acs);
                    assert_eq!(radio.band, RadioBand::Ghz5);
                }
                "beacon-dtim" => {
                    assert_eq!(radio.beacon_int, 200);
                    assert_eq!(radio.bss[0].dtim_period, 3);
                }
                "custom-rates" => {
                    assert_eq!(
                        radio.supported_rates,
                        Some(vec![10, 20, 60, 120, 240, 540])
                    );
                    assert_eq!(radio.basic_rates, Some(vec![10, 20, 60]));
                }
                "wmm" => assert!(radio.bss[0].wmm_enabled),
                "wmm-uapsd" => {
                    assert!(radio.bss[0].wmm_enabled);
                    assert!(radio.bss[0].wmm_uapsd);
                }
                "group-rekey" => {
                    assert_eq!(radio.bss[0].wpa_group_rekey, 2);
                    assert_eq!(radio.bss[0].wpa_ptk_rekey, 0);
                }
                "ptk-rekey" => {
                    assert_eq!(radio.bss[0].wpa_group_rekey, 0);
                    assert_eq!(radio.bss[0].wpa_ptk_rekey, 2);
                }
                "pmksa-lifetime" => {
                    assert_eq!(radio.bss[0].security.pmksa_cache_lifetime, 2);
                }
                "okc-roam" => {
                    assert_eq!(radio.bss.len(), 2);
                    assert!(radio.bss.iter().all(|bss| bss.security.okc));
                }
                "open-isolate" => assert!(radio.bss[0].ap_isolate),
                "acl-allow" => assert_eq!(
                    radio.bss[0].macaddr_acl,
                    shuli_ap::MacAddrAcl::DenyUnlessAccepted
                ),
                "acl-deny" => assert_eq!(
                    radio.bss[0].macaddr_acl,
                    shuli_ap::MacAddrAcl::AcceptUnlessDenied
                ),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn remaining_single_station_cases_have_negative_and_timeout_behavior() {
        let max_sta = selected(&["max-num-sta".to_string()])
            .expect("select max station case")
            .remove(0);
        assert_eq!(max_sta.bsses[0].max_num_sta, 0);
        assert!(
            !max_sta.station.expect_rejection,
            "MT7921U reports an MLME timeout instead of the AP status"
        );

        let listen_interval = selected(&["max-listen-interval".to_string()])
            .expect("select listen interval case")
            .remove(0);
        assert!(listen_interval.station.expect_rejection);

        let inactivity = selected(&["ap-inactivity".to_string()])
            .expect("select inactivity case")
            .remove(0);
        assert_eq!(inactivity.bsses[0].ap_max_inactivity, 2);
        assert!(inactivity.expect_inactivity);
        let payload = inactivity
            .station_payload(&eap_paths(Path::new("/repo")), &options());
        assert_eq!(payload.get("expect_inactivity"), Some(&Value::Bool(true)));
    }

    #[test]
    fn sae_group_case_builds_explicit_group_configuration() {
        let case = selected(&["sae-group-19".to_string()])
            .expect("select SAE group case")
            .remove(0);
        let config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options(),
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &eap_paths(Path::new("/repo")),
        );
        assert_eq!(config.radios[0].bss[0].security.sae_groups, vec![19]);
    }

    #[test]
    fn psk_file_case_has_no_global_password_and_sets_the_case_file() {
        let case = selected(&["wpa2-psk-file".to_string()])
            .expect("select PSK file case")
            .remove(0);
        let mut config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options(),
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &eap_paths(Path::new("/repo")),
        );
        assert!(config.radios[0].bss[0].security.passphrase.is_none());
        case.configure_psk_file(&mut config, Path::new("/tmp/psk-file"));
        assert_eq!(
            config.radios[0].bss[0].security.wpa_psk_file.as_deref(),
            Some(Path::new("/tmp/psk-file"))
        );
    }

    #[test]
    fn bridge_case_attaches_the_primary_bss() {
        let case = selected(&["open-bridge".to_string()])
            .expect("select bridge case")
            .remove(0);
        let mut config = case.ap_config(
            "wlan0",
            Some([0x02, 0, 0, 0, 1, 0]),
            &options(),
            Path::new("/tmp/ap.sock"),
            Path::new("/tmp/eap-users"),
            &eap_paths(Path::new("/repo")),
        );
        case.configure_bridge(&mut config, "br-test");
        assert_eq!(config.radios[0].bss[0].bridge.as_deref(), Some("br-test"));
    }

    #[test]
    fn acl_cases_select_the_matching_file_and_policy() {
        for (name, expected_policy, accept) in [
            ("acl-allow", shuli_ap::MacAddrAcl::DenyUnlessAccepted, true),
            ("acl-deny", shuli_ap::MacAddrAcl::AcceptUnlessDenied, false),
        ] {
            let case = selected(&[name.to_string()])
                .expect("select ACL case")
                .remove(0);
            let mut config = case.ap_config(
                "wlan0",
                Some([0x02, 0, 0, 0, 1, 0]),
                &options(),
                Path::new("/tmp/ap.sock"),
                Path::new("/tmp/eap-users"),
                &eap_paths(Path::new("/repo")),
            );
            assert_eq!(config.radios[0].bss[0].macaddr_acl, expected_policy);
            case.configure_mac_acl(&mut config, Path::new("/tmp/macs"));
            assert_eq!(
                config.radios[0].bss[0].accept_mac_file.is_some(),
                accept
            );
            assert_eq!(
                config.radios[0].bss[0].deny_mac_file.is_some(),
                !accept
            );
        }
    }

    #[test]
    fn parses_mac() {
        assert_eq!(parse_mac("02:00:00:00:01:03"), Some([0x02, 0, 0, 0, 1, 3]));
        assert_eq!(parse_mac("not-a-mac"), None);
    }
}
