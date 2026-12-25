// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use shuli_ap::{
    ApBssConfig, ApChannelWidth, ApCipher, ApConfig, ApEapServerConfig,
    ApFtConfig, ApPmf, ApR0khEntry, ApR1khEntry, ApRadioBand, ApRadioConfig,
    ApSaePwe, ApSecurityConfig, ApSecurityMode,
};

use crate::cli::ApOptions;

#[derive(Debug, Clone)]
pub(crate) struct Case {
    pub name: &'static str,
    pub description: &'static str,
    pub channel: u32,
    pub hw_mode: &'static str,
    pub band: ApRadioBand,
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
    pub ocv: bool,
    pub beacon_prot: bool,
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
            ocv: false,
            beacon_prot: false,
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
    pub sae_group: Option<u16>,
    pub ocv: bool,
    pub ext_key_id: bool,
    pub eap: bool,
    pub expect_rejection: bool,
}

pub(crate) const PASS: &str = "12345678";
pub(crate) const EAP_ID: &str = "shuli-test";
pub(crate) const EAP_SERVER_NAME: &str = "eap-tls.test";
pub(crate) const EAP_USER_FILE: &str = "eap-users";
pub(crate) const PSK_FILE: &str = "wpa-psk-file";
pub(crate) const MAC_FILE: &str = "mac-acl";
const CERT_DIR: &str = "tests/testdata/certs";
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
                let bssid =
                    bss.bssid.as_deref().and_then(parse_mac).or_else(|| {
                        (index == 0).then_some(primary_bssid).flatten()
                    });
                let mut config = ApBssConfig::new(&bss.ssid)
                    .with_bssid(bssid)
                    .with_dtim_period(
                        options.dtim_period.unwrap_or(bss.dtim_period),
                    )
                    .with_ignore_broadcast_ssid(hidden_ssid_mode(
                        bss.ignore_broadcast_ssid,
                    ))
                    .with_hidden(bss.hidden)
                    .with_wmm_enabled(options.wmm.unwrap_or(bss.wmm_enabled))
                    .with_wmm_uapsd(options.wmm_uapsd.unwrap_or(bss.wmm_uapsd))
                    .with_max_num_sta(
                        options.max_num_sta.unwrap_or(bss.max_num_sta),
                    )
                    .with_ap_max_inactivity(
                        options
                            .ap_max_inactivity
                            .unwrap_or(bss.ap_max_inactivity),
                    )
                    .with_max_listen_interval(bss.max_listen_interval)
                    .with_ap_isolate(bss.ap_isolate)
                    .with_macaddr_acl(match bss.mac_acl {
                        Some("allow") => {
                            shuli_ap::ApMacAddrAcl::DenyUnlessAccepted
                        }
                        _ => shuli_ap::ApMacAddrAcl::AcceptUnlessDenied,
                    })
                    .with_wpa_group_rekey(bss.wpa_group_rekey)
                    .with_wpa_ptk_rekey(bss.wpa_ptk_rekey)
                    .with_nas_identifier(bss.nas_identifier.clone())
                    .with_security(security);
                if bss.bss_transition {
                    config = config.with_bss_transition();
                }
                if bss.rrm_neighbor_report {
                    config = config.with_rrm_neighbor_report();
                }
                config
            })
            .collect();
        let channel_width = options.channel_width.unwrap_or(self.channel_width);
        let channel_width = ApChannelWidth::try_from(channel_width)
            .expect("CLI validates channel width");
        ApConfig::new(vec![
            ApRadioConfig::new(channel, hw_mode)
                .with_interface(Some(interface.to_string()))
                .with_band(options.band.unwrap_or(self.band))
                .with_beacon_int(options.beacon_int.unwrap_or(self.beacon_int))
                .with_supported_rates(
                    options
                        .supported_rates
                        .clone()
                        .or_else(|| self.supported_rates.clone()),
                )
                .with_basic_rates(
                    options
                        .basic_rates
                        .clone()
                        .or_else(|| self.basic_rates.clone()),
                )
                .with_ieee80211d(
                    country.is_some()
                        && (options.country.is_some() || self.ieee80211d),
                )
                .with_country(country)
                .with_ieee80211n(options.ieee80211n.unwrap_or(self.ieee80211n))
                .with_require_ht(options.require_ht.unwrap_or(self.require_ht))
                .with_channel_width(channel_width)
                .with_secondary_channel(
                    options.secondary_channel.or(self.secondary_channel),
                )
                .with_center_channel(
                    options.center_channel.or(self.center_channel),
                )
                .with_ieee80211ac(
                    options.ieee80211ac.unwrap_or(self.ieee80211ac),
                )
                .with_require_vht(
                    options.require_vht.unwrap_or(self.require_vht),
                )
                .with_ieee80211ax(
                    options.ieee80211ax.unwrap_or(self.ieee80211ax),
                )
                .with_require_he(options.require_he.unwrap_or(self.require_he))
                .with_ieee80211be(
                    options.ieee80211be.unwrap_or(self.ieee80211be),
                )
                .with_require_eht(
                    options.require_eht.unwrap_or(self.require_eht),
                )
                .with_acs(options.acs.unwrap_or(self.acs))
                .with_ieee80211h(options.ieee80211h.unwrap_or(self.ieee80211h))
                .with_bss(bss),
        ])
        .with_control_socket(control_socket.to_path_buf())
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
        if let Some(value) = station.sae_group {
            object.insert("sae_group".to_string(), json!(value));
        }
        if station.ocv {
            object.insert("ocv".to_string(), Value::Bool(true));
        }
        if station.ext_key_id {
            object.insert("ext_key_id".to_string(), Value::Bool(true));
        }
        if station.eap {
            object.insert(
                "eap".to_string(),
                json!({
                    "identity": EAP_ID,
                    "server_name": EAP_SERVER_NAME,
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

fn hidden_ssid_mode(mode: u8) -> shuli_ap::ApIgnoreBroadcastSsid {
    match mode {
        1 => shuli_ap::ApIgnoreBroadcastSsid::ZeroLength,
        2 => shuli_ap::ApIgnoreBroadcastSsid::ZeroContents,
        _ => shuli_ap::ApIgnoreBroadcastSsid::Visible,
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

fn channel_frequency(channel: u32, hw_mode: &str, band: ApRadioBand) -> u32 {
    match (band, hw_mode) {
        (ApRadioBand::Ghz6, _) => 5950 + 5 * channel,
        (ApRadioBand::Ghz5, _) | (ApRadioBand::Auto, "a") => 5000 + 5 * channel,
        _ => 2407 + 5 * channel,
    }
}

impl Security {
    fn ap_config(
        &self,
        eap_user_file: &Path,
        eap_paths: &EapPaths,
    ) -> ApSecurityConfig {
        let mut config = ApSecurityConfig::new(security_mode(self.mode))
            .with_passphrase(self.passphrase.map(str::to_string))
            .with_sae_password(self.sae_password.map(str::to_string))
            .with_sae_password_id(self.sae_password_id.map(str::to_string))
            .with_sae_pwe(self.sae_pwe.map(sae_pwe).unwrap_or_default())
            .with_sae_groups(
                self.sae_groups.clone().unwrap_or_else(|| vec![19]),
            )
            .with_pmf(self.pmf.map(pmf).unwrap_or_default())
            .with_ocv(self.ocv)
            .with_beacon_prot(self.beacon_prot)
            .with_pairwise_cipher(
                self.pairwise_cipher.map(cipher).unwrap_or_default(),
            )
            .with_group_cipher(
                self.group_cipher.map(cipher).unwrap_or_default(),
            )
            .with_group_mgmt_cipher(
                self.group_mgmt_cipher
                    .map(cipher)
                    .unwrap_or(ApCipher::BipCmac128),
            )
            .with_transition_disable(self.transition_disable)
            .with_extended_key_id(self.extended_key_id)
            .with_anti_clogging_threshold(self.anti_clogging_threshold)
            .with_pmksa_cache_lifetime(
                self.pmksa_cache_lifetime.unwrap_or(43200),
            )
            .with_okc(self.okc)
            .with_ft(self.ft.as_ref().map(ft_config));
        if self.eap {
            config = config.with_eap(
                ApEapServerConfig::new(shuli_ap::ApEapMethod::Tls)
                    .with_ca_cert(eap_paths.ca_cert.display().to_string())
                    .with_server_cert(
                        eap_paths.server_cert.display().to_string(),
                    )
                    .with_private_key(
                        eap_paths.server_key.display().to_string(),
                    )
                    .with_users(Some(eap_user_file.display().to_string())),
            );
        }
        config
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
        named("sae-group-20", "WPA3-SAE P-384 group 20", sae_group(20)),
        named("sae-group-21", "WPA3-SAE P-521 group 21", sae_group(21)),
        named(
            "sae-ocv",
            "WPA3-SAE with Operating Channel Validation",
            sae_ocv(),
        ),
        named(
            "sae-beacon-prot",
            "WPA3-SAE with beacon protection",
            sae_beacon_prot(),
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
    sae_group(19)
}

fn sae_group(group: u16) -> Case {
    let mut case = sae("h2e", None, false, None, None, false);
    case.bsses[0].security.sae_groups = Some(vec![group]);
    case.station.sae_group = Some(group);
    case
}

fn sae_ocv() -> Case {
    let mut case = sae("h2e", None, false, None, None, false);
    case.bsses[0].security.ocv = true;
    case.station.ocv = true;
    case
}

fn sae_beacon_prot() -> Case {
    let mut case = sae("h2e", None, false, None, None, false);
    case.bsses[0].security.beacon_prot = true;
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
            sae_group: None,
            ocv: false,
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
    case.band = ApRadioBand::Ghz5;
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
            sae_group: None,
            ocv: false,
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
    sae_group: Option<u16>,
    ocv: bool,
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
            sae_group: None,
            ocv: false,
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
            sae_group: station.sae_group,
            ocv: station.ocv,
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

fn security_mode(value: &str) -> ApSecurityMode {
    match value {
        "open" => ApSecurityMode::Open,
        "wpa2-psk" | "Wpa2Psk" => ApSecurityMode::Wpa2Psk,
        "wpa2-psk-sha256" | "Wpa2PskSha256" => ApSecurityMode::Wpa2PskSha256,
        "sae" | "Sae" => ApSecurityMode::Sae,
        "owe" | "Owe" => ApSecurityMode::Owe,
        "wpa2-eap" | "Wpa2Eap" => ApSecurityMode::Wpa2Eap,
        "wpa3-eap" | "Wpa3Eap" => ApSecurityMode::Wpa3Eap,
        "ft-psk" | "FtPsk" => ApSecurityMode::FtPsk,
        "ft-sae" | "FtSae" => ApSecurityMode::FtSae,
        other => panic!("unsupported AP security mode {other}"),
    }
}

fn pmf(value: &str) -> ApPmf {
    match value {
        "disabled" => ApPmf::Disabled,
        "optional" => ApPmf::Optional,
        "required" => ApPmf::Required,
        other => panic!("unsupported PMF mode {other}"),
    }
}

fn sae_pwe(value: &str) -> ApSaePwe {
    match value {
        "auto" => ApSaePwe::Auto,
        "h2e" => ApSaePwe::H2E,
        "hnp" => ApSaePwe::HnP,
        other => panic!("unsupported SAE PWE mode {other}"),
    }
}

fn cipher(value: &str) -> ApCipher {
    match value {
        "ccmp" => ApCipher::Ccmp128,
        "ccmp-256" => ApCipher::Ccmp256,
        "gcmp-128" => ApCipher::Gcmp128,
        "gcmp-256" => ApCipher::Gcmp256,
        "tkip" => ApCipher::Tkip,
        "bip-cmac-128" => ApCipher::BipCmac128,
        "bip-cmac-256" => ApCipher::BipCmac256,
        "bip-gmac-128" => ApCipher::BipGmac128,
        "bip-gmac-256" => ApCipher::BipGmac256,
        other => panic!("unsupported cipher {other}"),
    }
}

fn ft_config(ft: &Ft) -> ApFtConfig {
    ApFtConfig::new(ft.mobility_domain)
        .with_r0_key_lifetime(10000)
        .with_pmk_r1_push(true)
        .with_r0kh(
            ft.key_holders
                .iter()
                .enumerate()
                .map(|(index, bssid)| {
                    ApR0khEntry::new(
                        bssid.clone(),
                        format!("ap{}", index + 1),
                        FT_KEY,
                    )
                })
                .collect(),
        )
        .with_r1kh(
            ft.key_holders
                .iter()
                .map(|bssid| ApR1khEntry::new(bssid.clone(), FT_KEY))
                .collect(),
        )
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
#[path = "unit_tests/cases.rs"]
mod unit_tests;
