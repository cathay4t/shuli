// SPDX-License-Identifier: Apache-2.0

use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use shuli_ap::{
    ApConfig, BssConfig, Cipher, EapServerConfig, FtConfig, Pmf, R0khEntry,
    R1khEntry, RadioConfig, SaePwe as ApSaePwe, SecurityConfig, SecurityMode,
};

#[derive(Debug, Clone)]
pub(crate) struct Case {
    pub name: &'static str,
    pub description: &'static str,
    pub bsses: Vec<Bss>,
    pub station: Station,
    pub expects_roam: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct Bss {
    pub ssid: String,
    pub bssid: Option<String>,
    pub hidden: bool,
    pub bss_transition: bool,
    pub rrm_neighbor_report: bool,
    pub nas_identifier: Option<String>,
    pub security: Security,
}

#[derive(Debug, Clone)]
pub(crate) struct Security {
    pub mode: &'static str,
    pub passphrase: Option<&'static str>,
    pub sae_password: Option<&'static str>,
    pub sae_password_id: Option<&'static str>,
    pub sae_pwe: Option<&'static str>,
    pub pmf: Option<&'static str>,
    pub pairwise_cipher: Option<&'static str>,
    pub group_cipher: Option<&'static str>,
    pub group_mgmt_cipher: Option<&'static str>,
    pub transition_disable: Option<u8>,
    pub extended_key_id: bool,
    pub anti_clogging_threshold: Option<u32>,
    pub ft: Option<Ft>,
    pub eap: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            mode: "open",
            passphrase: None,
            sae_password: None,
            sae_password_id: None,
            sae_pwe: None,
            pmf: None,
            pairwise_cipher: None,
            group_cipher: None,
            group_mgmt_cipher: None,
            transition_disable: None,
            extended_key_id: false,
            anti_clogging_threshold: None,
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
}

const PASS: &str = "12345678";
pub(crate) const EAP_ID: &str = "shuli-test";
pub(crate) const EAP_USER_FILE: &str = "eap-users";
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
        channel: u32,
        control_socket: &Path,
        eap_user_file: &Path,
        eap: &EapPaths,
    ) -> ApConfig {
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
                    dtim_period: 2,
                    ignore_broadcast_ssid:
                        shuli_ap::IgnoreBroadcastSsid::Visible,
                    hidden: bss.hidden,
                    wmm_enabled: false,
                    wmm_uapsd: false,
                    max_num_sta: 2007,
                    ap_max_inactivity: 300,
                    bss_transition: bss.bss_transition,
                    rrm_neighbor_report: bss.rrm_neighbor_report,
                    nas_identifier: bss.nas_identifier.clone(),
                    security,
                }
            })
            .collect();
        ApConfig {
            control_socket: Some(control_socket.to_path_buf()),
            radios: vec![RadioConfig {
                phy: None,
                interface: Some(interface.to_string()),
                channel,
                hw_mode: "g".to_string(),
                beacon_int: 100,
                supported_rates: None,
                basic_rates: None,
                country: None,
                ieee80211d: false,
                bss,
            }],
        }
    }

    pub(crate) fn station_payload(&self, eap: &EapPaths) -> Value {
        let station = &self.station;
        let mut payload = json!({
            "ssid": station.ssid,
            "hidden": station.hidden,
            "expected_bssids": self.bsses.iter().filter_map(|bss| bss.bssid.as_ref()).collect::<Vec<_>>(),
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
        payload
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
            sae_password: self.sae_password.map(str::to_string),
            sae_password_id: self.sae_password_id.map(str::to_string),
            sae_pwe: self.sae_pwe.map(sae_pwe).unwrap_or_default(),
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
        named(
            "wpa2-psk",
            "WPA2-Personal CCMP, PMF disabled",
            psk("Wpa2Psk", "disabled", false),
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
            "ft-psk-roam",
            "FT-PSK two-BSS BTM roam",
            ft("FtPsk", "optional"),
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
    let mut case = psk("Wpa2Psk", "optional", false);
    case.bsses[0].ssid = "Shuli-TB-Hidden".to_string();
    case.bsses[0].hidden = true;
    case.station.ssid = "Shuli-TB-Hidden".to_string();
    case.station.hidden = true;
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
        },
        expects_roam: true,
    }
}

struct StationSpec {
    password: Option<&'static str>,
    hidden: bool,
    sae_pwe: Option<&'static str>,
    sae_password_id: Option<&'static str>,
    ext_key_id: bool,
    eap: bool,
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
        },
        expects_roam,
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

    #[test]
    fn matrix_covers_expected_security_modes() {
        let all = all_cases();
        let names: Vec<&str> = all.iter().map(|case| case.name).collect();
        for expected in [
            "open",
            "wpa2-psk",
            "wpa2-psk-pmf-required",
            "wpa2-psk-sha256",
            "sae-h2e",
            "sae-hnp",
            "owe",
            "wpa2-eap",
            "wpa3-eap",
            "ft-psk-roam",
            "ft-sae-roam",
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
            1,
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
    fn parses_mac() {
        assert_eq!(parse_mac("02:00:00:00:01:03"), Some([0x02, 0, 0, 0, 1, 3]));
        assert_eq!(parse_mac("not-a-mac"), None);
    }
}
