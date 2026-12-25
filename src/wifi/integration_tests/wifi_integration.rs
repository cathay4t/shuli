// SPDX-License-Identifier: Apache-2.0

//! Integration tests for [`WifiClient::run()`] against real
//! mac80211_hwsim radios and the native `shuli-apd` access point.
//!
//! These tests are fully self-contained. The first test creates three virtual
//! radios once, moves the AP radios into a dedicated network namespace, and
//! starts `shuli-apd` per test. [`Drop`] tears down the AP daemon and resets
//! the interfaces, while the shared radio fixture is removed when the test
//! process exits. No manual environment preparation is needed.
//!
//! They require root (they touch the kernel wifi stack) and fail with an
//! actionable message when the test binary is not running as root. The
//! `hwsim-tests` feature keeps them out of the ordinary unit-test job; run
//! them serially with:
//!
//! ```text
//! sudo env "PATH=$PATH" "HOME=$HOME" cargo test \
//!   -p shuli-wifi --lib --features hwsim-tests
//! ```
//!
//! The radios themselves are created exactly once per test process.
//! Tests that are not specifically exercising scan selection hint the
//! client with the AP's current channel, so each scenario still runs a
//! real scan but does not sweep every 2.4/5 GHz channel.
//!
//! A stray wifi daemon on the node (wpa_supplicant, NetworkManager, iwd)
//! will grab the fresh hwsim radios, run its own scans / connect them, and
//! make the client's first scan fail with "Device or resource busy" — stop
//! such daemons before running these tests.
//!
//! Set `RUST_LOG=info` (or `debug`) to get the client's `log` output while
//! debugging.

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, LazyLock, Once},
};

use genetlink::RawGenlMessage;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, Parseable};
use netlink_packet_generic::GenlMessage;
use rstest::rstest;
#[cfg(feature = "enterprise")]
use shuli_ap::EapServerConfig;
use shuli_ap::{
    ApConfig, BssConfig, ChannelWidth, Cipher, FtConfig, IgnoreBroadcastSsid,
    Pmf, R0khEntry, R1khEntry, RadioConfig, SaePwe, SecurityConfig,
    SecurityMode,
};
use shuli_core::wifi_wire::EapolKeyFrameExt;
use wl_nl80211::{
    Ieee80211EapolKeyFrame, Ieee80211ReasonCode, Ieee80211StatusCode,
    Nl80211Attr, Nl80211Command, Nl80211Message,
};

use crate::{
    ErrorKind, KnownBss, LinkStatus, SecurityType, WifiClient as WifiManager,
    WifiConfig, WifiInterface,
    client::{
        ASSOC_COMEBACK_FALLBACK_MS, ControlPortMode, CqmState, FastReconnect,
        MlmeMode, RETRY_BACKOFF_INIT_SEC, WifiDriver as WifiClient, WifiEvent,
        WifiIfaceState, WifiState,
    },
    config::TestModeOverride,
    crypto::handshake4::MicAlg,
    pmksa::PmksaEntry,
};

fn map_to_rawgenlmsg(
    msg: NetlinkMessage<GenlMessage<Nl80211Message>>,
) -> NetlinkMessage<RawGenlMessage> {
    let NetlinkMessage {
        header, payload, ..
    } = msg;
    let payload = match payload {
        NetlinkPayload::InnerMessage(mut genlmsg) => {
            genlmsg.set_resolved_family_id(0x32);
            NetlinkPayload::InnerMessage(
                RawGenlMessage::from_genlmsg(genlmsg)
                    .expect("serialize nl80211 message"),
            )
        }
        payload => {
            panic!("unexpected non-payload netlink message: {payload:?}")
        }
    };
    NetlinkMessage::new(header, payload)
}

/// Force the FullMAC CONNECT path on the mac80211 hwsim radio.
fn force_fullmac(config: &mut WifiConfig, control_port: ControlPortMode) {
    config.set_test_mode_override(TestModeOverride {
        mlme: Some(MlmeMode::FullMac),
        control_port: Some(control_port),
    });
}

/// Initialise `env_logger` once per test process.
///
/// Default to `info`; set `RUST_LOG=trace` explicitly when debugging a
/// failing test. Full nl80211 tracing drowns useful output otherwise.
pub fn init_logger() {
    let _ = env_logger::Builder::from_env(
        env_logger::Env::default()
            .default_filter_or("shuli_wifi=info,netlink_proto=error"),
    )
    .try_init();
}

const HWSIM0_PERM_MAC: &str = "02:00:00:00:00:00";
const HWSIM1_PERM_MAC: &str = "02:00:00:00:01:00";
const HWSIM2_PERM_MAC: &str = "02:00:00:00:02:00";
const TEST_NIC: &str = "test-wlan0";
/// Third hwsim radio, left in the default netns by
/// [`WifiTestEnv::setup_with_radios`] for the dynamic
/// [`WifiClient::add_iface`] test.
const TEST_NIC2: &str = "test-wlan1";
const AP_NIC: &str = "wifi_ap";
const AP_NIC2: &str = "wifi_ap2";
struct TestNs(LazyLock<String>);

impl std::fmt::Display for TestNs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.as_str().fmt(f)
    }
}

impl std::ops::Deref for TestNs {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.0.as_str()
    }
}

impl TestNs {
    fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

static TEST_NS: TestNs = TestNs(LazyLock::new(|| {
    format!("shuli-test-{}", std::process::id())
}));
static HWSIM_NS_DELETE: LazyLock<std::ffi::CString> = LazyLock::new(|| {
    std::ffi::CString::new(format!(
        "timeout -k 1s 5s ip netns del {TEST_NS} >/dev/null 2>&1"
    ))
    .expect("namespace cleanup command")
});

fn test_dir() -> PathBuf {
    static DIR: LazyLock<PathBuf> = LazyLock::new(|| {
        let dir = std::env::temp_dir()
            .join(format!("shuli-rs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict test directory permissions");
        dir
    });
    DIR.clone()
}

fn test_path(name: &str) -> PathBuf {
    test_dir().join(name)
}
const AP_IP: &str = "192.0.2.1";
const AP_IP2: &str = "192.0.2.2";
const OKC_PRIMARY_HOST_IP: &str = "192.0.2.100";
const OKC_SECONDARY_AP_IP: &str = "198.51.100.1";
const OKC_SECONDARY_HOST_IP: &str = "198.51.100.100";
const OKC_PRIMARY_BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
const OKC_SECONDARY_BSSID: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x03, 0x00];

#[derive(Clone, Copy)]
enum AuxMode {
    Down,
    Station,
    Ap,
}

/// The shared hwsim radios are created exactly once for the whole test
/// process. `RUST_TEST_THREADS=1` ensures this fixture is manipulated
/// serially.
struct HwsimFixture {
    original_country: Option<String>,
}

static HWSIM_FIXTURE: LazyLock<HwsimFixture> =
    LazyLock::new(HwsimFixture::create);

fn hwsim_fixture() -> &'static HwsimFixture {
    &HWSIM_FIXTURE
}

impl HwsimFixture {
    fn create() -> Self {
        assert_eq!(
            std::env::var("RUST_TEST_THREADS").as_deref(),
            Ok("1"),
            "hwsim tests must run through Cargo with the serial test runner"
        );
        register_hwsim_cleanup();
        let original_country = host_regulatory_country();
        reset_hwsim();
        sh_ok(&format!("ip netns add {TEST_NS}"));
        sh_ok("modprobe mac80211_hwsim radios=3");
        // cfg80211 may have been loaded before wireless-regdb was installed,
        // leaving the kernel without a regulatory database. Reload it now
        // that the hwsim module has brought cfg80211 up.
        sh_ok("iw reg reload");

        let nic0 = wait_for_nic_by_mac(HWSIM0_PERM_MAC).expect("hwsim NIC 0");
        let nic1 = wait_for_nic_by_mac(HWSIM1_PERM_MAC).expect("hwsim NIC 1");
        let nic2 = wait_for_nic_by_mac(HWSIM2_PERM_MAC).expect("hwsim NIC 2");

        rename_link(&nic0, TEST_NIC);
        rename_link(&nic1, AP_NIC);
        rename_link(&nic2, TEST_NIC2);
        for (name, mac) in [
            (TEST_NIC, HWSIM0_PERM_MAC),
            (AP_NIC, HWSIM1_PERM_MAC),
            (TEST_NIC2, HWSIM2_PERM_MAC),
        ] {
            pin_link_mac(None, name, mac);
        }
        let ap_phy = get_phy_id(AP_NIC);
        sh_ok(&format!("iw phy#{ap_phy} set netns name {TEST_NS}"));

        Self { original_country }
    }

    fn prepare(&self, aux_mode: AuxMode) {
        restore_host_regulatory_country(self.original_country.as_deref());
        sh_allow_fail(&format!("ip netns exec {TEST_NS} ip link del shulibr0"));

        let (sta_phy, sta_in_default) = wait_for_phy_by_mac(HWSIM0_PERM_MAC);
        if !sta_in_default {
            self.move_phy_to_default(&sta_phy);
        }
        let (ap_phy, ap_in_default) = wait_for_phy_by_mac(HWSIM1_PERM_MAC);
        if ap_in_default {
            self.move_phy_to_namespace(&ap_phy, TEST_NS.as_str());
        }
        self.reset_default_link(TEST_NIC, HWSIM0_PERM_MAC, &sta_phy);
        self.reset_namespaced_link(AP_NIC, HWSIM1_PERM_MAC, &ap_phy);
        sh_ok(&format!(
            "ip netns exec {TEST_NS} ip addr add {AP_IP}/24 dev {AP_NIC}"
        ));

        match aux_mode {
            AuxMode::Down => {
                self.prepare_aux_station(false);
            }
            AuxMode::Station => {
                self.prepare_aux_station(true);
            }
            AuxMode::Ap => {
                self.prepare_aux_ap();
            }
        }
    }

    fn cleanup(&self, aux_mode: AuxMode) {
        sh_allow_fail(&format!("ip netns exec {TEST_NS} ip link del shulibr0"));
        stop_link(None, TEST_NIC);
        stop_link(Some(TEST_NS.as_str()), AP_NIC);
        if !matches!(aux_mode, AuxMode::Ap) {
            stop_link(None, TEST_NIC2);
        }
    }

    fn reset_default_link(&self, name: &str, mac: &str, phy: &str) {
        reset_link(None, name, mac, phy, true);
    }

    fn reset_namespaced_link(&self, name: &str, mac: &str, phy: &str) {
        reset_link(Some(TEST_NS.as_str()), name, mac, phy, true);
    }

    fn prepare_aux_station(&self, up: bool) {
        let (aux_phy, in_default) = wait_for_phy_by_mac(HWSIM2_PERM_MAC);
        if !in_default {
            self.move_phy_to_default(&aux_phy);
        }
        reset_link(None, TEST_NIC2, HWSIM2_PERM_MAC, &aux_phy, up);
    }

    fn prepare_aux_ap(&self) {
        let (aux_phy, in_default) = wait_for_phy_by_mac(HWSIM2_PERM_MAC);
        if in_default {
            self.move_phy_to_namespace(&aux_phy, TEST_NS.as_str());
        }
        reset_link(
            Some(TEST_NS.as_str()),
            AP_NIC2,
            HWSIM2_PERM_MAC,
            &aux_phy,
            true,
        );
        sh_ok(&format!(
            "ip netns exec {TEST_NS} ip addr add {AP_IP2}/24 dev {AP_NIC2}"
        ));
    }

    fn move_phy_to_default(&self, phy: &str) {
        if wireless_interface_on_phy(None, phy).is_some() {
            return;
        }
        sh_ok(&format!(
            "ip netns exec {TEST_NS} iw phy phy{phy} set netns 1"
        ));
        wait_for_phy_interface(None, phy);
    }

    fn move_phy_to_namespace(&self, phy: &str, netns: &str) {
        if wireless_interface_on_phy(Some(netns), phy).is_some() {
            return;
        }
        sh_ok(&format!("iw phy phy{phy} set netns name {netns}"));
        wait_for_phy_interface(Some(netns), phy);
    }
}

struct WifiTestEnv {
    apd_child: Option<Child>,
    apd_socket: Option<PathBuf>,
    apd_config: Option<PathBuf>,
    ap_interfaces: Vec<String>,
    scan_frequencies_mhz: Vec<u32>,
    original_country: Option<String>,
}

impl WifiTestEnv {
    /// Reset the shared hwsim fixture, but do NOT start the AP,
    /// so the client's background scan can be observed while no AP is on
    /// air. Start the AP later with [`start_apd`](Self::start_apd).
    fn provision() -> Self {
        Self::provision_with_radios(2)
    }

    fn provision_with_radios(radios: u32) -> Self {
        assert!(
            (2..=3).contains(&radios),
            "WifiTestEnv supports 2 or 3 hwsim radios, got {radios}"
        );
        Self::provision_with_aux(if radios >= 3 {
            AuxMode::Station
        } else {
            AuxMode::Down
        })
    }

    fn provision_with_aux(aux_mode: AuxMode) -> Self {
        let fixture = hwsim_fixture();
        fixture.prepare(aux_mode);

        Self {
            apd_child: None,
            apd_socket: None,
            apd_config: None,
            ap_interfaces: Vec::new(),
            scan_frequencies_mhz: Vec::new(),
            original_country: fixture.original_country.clone(),
        }
    }

    /// Build a client config whose first scan is restricted to the AP's
    /// current channel. The normal full scan remains the fallback when
    /// the hint misses.
    fn client_config(&self, ssid: &str, password: Option<&str>) -> WifiConfig {
        self.client_config_for(TEST_NIC, ssid, password)
    }

    fn client_config_for(
        &self,
        interface: &str,
        ssid: &str,
        password: Option<&str>,
    ) -> WifiConfig {
        let mut config = WifiConfig::new(interface);
        self.add_network(&mut config, ssid, password);
        config
    }

    /// Add a network with the AP frequency hints used by
    /// [`Self::client_config`].
    fn add_network(
        &self,
        config: &mut WifiConfig,
        ssid: &str,
        password: Option<&str>,
    ) {
        config.add_network(ssid, password);
        self.hint_scan_frequencies(config);
    }

    /// Restrict scans for networks without explicit hints to the AP
    /// frequencies observed in this environment. This avoids sweeping
    /// every 2.4/5 GHz channel in each hwsim test while still exercising
    /// the real scan, result parsing, and BSS selection paths.
    fn hint_scan_frequencies(&self, config: &mut WifiConfig) {
        if self.scan_frequencies_mhz.is_empty() {
            return;
        }
        for network in &mut config.networks {
            if network.hints.frequencies_mhz.is_empty() {
                network.hints.frequencies_mhz =
                    self.scan_frequencies_mhz.clone();
            }
        }
    }

    /// Refresh the AP channel hints after the AP changed channel (for
    /// example after DFS recovery).
    fn refresh_ap_scan_frequencies(&mut self) {
        let mut frequencies = Vec::new();
        for interface in &self.ap_interfaces {
            if let Some(frequency) =
                link_frequency_mhz(Some(TEST_NS.as_str()), interface)
            {
                frequencies.push(frequency);
            }
        }
        frequencies.sort_unstable();
        frequencies.dedup();
        if !frequencies.is_empty() {
            self.scan_frequencies_mhz = frequencies;
        }
    }

    /// Wait until the AP reports a different channel after a channel switch
    /// such as DFS recovery, then cache the new frequency for scan hints.
    fn refresh_ap_scan_frequencies_after_change(&mut self) {
        let previous = self.scan_frequencies_mhz.clone();
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            self.refresh_ap_scan_frequencies();
            if self.scan_frequencies_mhz != previous {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "AP did not report a new channel after switching"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    fn wait_until_ap_visible(&self, timeout: std::time::Duration) {
        let ready = self.scan_frequencies_mhz.first().copied().zip(
            self.ap_interfaces.first().and_then(|interface| {
                link_mac(Some(TEST_NS.as_str()), interface)
                    .and_then(|mac| parse_mac(&mac))
            }),
        );
        if let Some((frequency_mhz, bssid)) = ready {
            wait_for_bssid_scan(TEST_NIC, frequency_mhz, bssid, timeout);
        } else {
            wait_for_bssid_scan_any(TEST_NIC, HWSIM1_PERM_MAC, timeout);
        }
    }

    /// Reset the shared radios/netns and start `shuli-apd` with `config`.
    fn setup_ap(config: ApConfig) -> Self {
        Self::setup_ap_with_radios(config, 2)
    }

    /// Like [`setup_ap`](Self::setup_ap) with a configurable radio count.
    fn setup_ap_with_radios(mut config: ApConfig, radios: u32) -> Self {
        let mut env = Self::provision_with_radios(radios);
        env.start_apd(&mut config);
        if radios >= 3 {
            sh_ok(&format!("ip link set {TEST_NIC2} up"));
        }
        env
    }

    fn setup_two_ap(mut config: ApConfig) -> Self {
        let mut env = Self::provision_with_aux(AuxMode::Ap);
        env.start_apd(&mut config);
        env
    }

    /// Start the native AP daemon with `config` in the test netns.
    fn start_apd(&mut self, config: &mut ApConfig) {
        self.start_apd_with_options(config, std::time::Duration::from_secs(10));
    }

    fn start_apd_with_options(
        &mut self,
        config: &mut ApConfig,
        startup_timeout: std::time::Duration,
    ) {
        let socket = test_path("apd.sock");
        let config_path = test_path("apd.yml");
        let _ = std::fs::remove_file(&socket);
        if let Some(bridge) = config
            .radios
            .iter()
            .flat_map(|radio| &radio.bss)
            .find_map(|bss| bss.bridge.as_deref())
        {
            sh_allow_fail(&format!(
                "ip netns exec {TEST_NS} ip addr del {AP_IP}/24 dev {AP_NIC}"
            ));
            sh_ok(&format!(
                "ip netns exec {TEST_NS} ip link add name {bridge} type bridge"
            ));
            sh_ok(&format!("ip netns exec {TEST_NS} ip link set {bridge} up"));
            sh_ok(&format!(
                "ip netns exec {TEST_NS} ip addr add {AP_IP}/24 dev {bridge}"
            ));
        }
        config.control_socket = Some(socket.clone());
        let yaml = config.to_yaml().expect("serialize AP config");
        std::fs::write(&config_path, yaml).expect("write AP config");

        let bin = apd_bin();
        let log =
            std::fs::File::create(test_path("apd.log")).expect("create AP log");
        let stderr = log.try_clone().expect("clone AP log");
        let mut command = Command::new("ip");
        command
            .args([
                "netns",
                "exec",
                TEST_NS.as_str(),
                bin.to_str().expect("AP daemon path"),
                config_path.to_str().expect("AP config path"),
            ])
            .env("RUST_LOG", apd_log_filter())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        let child = command.spawn().expect("spawn shuli-apd");
        self.apd_child = Some(child);
        self.apd_socket = Some(socket.clone());
        self.apd_config = Some(config_path.clone());
        self.ap_interfaces = config
            .radios
            .iter()
            .filter_map(|radio| radio.interface.clone())
            .collect();

        let deadline = std::time::Instant::now() + startup_timeout;
        while std::time::Instant::now() < deadline {
            if control_request(&socket, "status").is_ok() {
                wait_for_ap_log_timeout(&["started BSS"], startup_timeout);
                self.refresh_ap_scan_frequencies();
                // Populate the kernel scan cache before the client starts.
                // Scan only the AP's channel: a full scan here used to sweep
                // every channel once per test (and spent ~90 s on the 5 GHz
                // band) without adding coverage.
                self.wait_until_ap_visible(startup_timeout);
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let log =
            std::fs::read_to_string(test_path("apd.log")).unwrap_or_default();
        panic!("shuli-apd did not start:\n{log}");
    }
}

impl Drop for WifiTestEnv {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.apd_child {
            stop_child(child);
        }
        if let Some(ref path) = self.apd_socket {
            let _ = std::fs::remove_file(path);
        }
        if let Some(ref path) = self.apd_config {
            let _ = std::fs::remove_file(path);
        }
        hwsim_fixture().cleanup(AuxMode::Down);
        restore_host_regulatory_country(self.original_country.as_deref());
    }
}

/// Two different SSIDs on one radio: the preferred `Test-WIFI-PSK`
/// (primary BSS) with `Test-WIFI-OTHER` (secondary BSS) as the next
/// best configured SSID. Neither BSS advertises managed-roaming
/// support, so connecting does not arm a post-connect roam scan.
/// Two BSSes of the *same* SSID on one radio, same channel and
/// security, with different BSSIDs. The strongest-signal / BSSID
/// tie-break ordering would pick the secondary (`...:03:02`); the
/// primary (`...:01:00`, the radio's MAC) only wins when a BSSID pin
/// forces it.
/// WPA2-PSK with a TKIP group cipher - the WPA/WPA2 hybrid layout many
/// consumer routers (e.g. the Realtek RTL8671 `空蝉` AP) still ship.
/// shuli does not implement TKIP and must report `NoSupport` with the
/// protocol named instead of treating the SSID as absent.
/// WPA2-Personal with SHA-256 algorithms (AKM 6).
/// Copy the self-signed test certificates to /tmp and write the EAP
/// user file for the AP's internal EAP-TLS server.
#[cfg(feature = "enterprise")]
fn write_test_certs() {
    let cert_dir = test_path("certs");
    std::fs::create_dir_all(&cert_dir).expect("create cert dir");
    for name in [
        "ca.pem",
        "server.pem",
        "server.key",
        "client.pem",
        "client.key",
    ] {
        let src = format!(
            "{}/../../tests/testdata/certs/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::copy(&src, cert_dir.join(name)).expect("copy cert");
    }
    std::fs::write(test_path("eap_users"), "\"shuli-test\" TLS\n")
        .expect("write eap_user_file");
}

fn apd_log_filter() -> String {
    std::env::var("SHULI_APD_LOG")
        .unwrap_or_else(|_| "shuli_ap=debug,shuli_apd=debug".to_string())
}

/// Path to the `shuli-apd` binary. Builds it once per test process so an
/// integration test never silently runs an AP binary from an older revision.
fn apd_bin() -> PathBuf {
    static BIN: LazyLock<PathBuf> = LazyLock::new(|| {
        if let Ok(path) = std::env::var("SHULI_APD_BIN") {
            return PathBuf::from(path);
        }
        let root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        // Cargo reports the toolchain cargo path, but the sudo test runner
        // strips the PATH that would select the matching rustc. Pass the
        // sibling rustc and the invoking user's rustup home through so the
        // nested build uses the same toolchain without changing target-dir
        // ownership mid-test.
        let rustc = Path::new(&cargo).with_file_name("rustc");
        let mut command = Command::new(cargo);
        if rustc.is_file() {
            command.env("RUSTC", &rustc);
        }
        if let Some(home) = sudo_user_home() {
            command.env("HOME", &home);
            command.env("RUSTUP_HOME", home.join(".rustup"));
            command.env("CARGO_HOME", home.join(".cargo"));
        }
        command.args(["build", "-p", "shuli-apd"]);
        let output = command.output().expect("build shuli-apd");
        assert!(
            output.status.success(),
            "failed to build shuli-apd:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let binary = root.join("debug").join("shuli-apd");
        assert!(binary.exists(), "cargo did not produce shuli-apd");
        binary
    });
    BIN.clone()
}

/// Path to the `shuli-apctl` binary.
fn apctl_bin() -> PathBuf {
    static BIN: LazyLock<PathBuf> = LazyLock::new(|| {
        if let Ok(path) = std::env::var("SHULI_APCTL_BIN") {
            return PathBuf::from(path);
        }
        let root =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target");
        for profile in ["debug", "release"] {
            let candidate = root.join(profile).join("shuli-apctl");
            if candidate.exists() {
                return candidate;
            }
        }
        let _ = apd_bin();
        root.join("debug").join("shuli-apctl")
    });
    BIN.clone()
}

/// Run one control command against the test AP daemon.
fn ap_cli(args: &str) {
    let bin = apctl_bin();
    sh_ok(&format!(
        "{} -p {} {args}",
        bin.display(),
        test_path("apd.sock").display()
    ));
}

/// Synchronously send one control command to the AP daemon.
fn control_request(
    socket: &std::path::Path,
    command: &str,
) -> Result<String, std::io::Error> {
    use std::io::{BufRead, BufReader, Write};
    let mut stream = std::os::unix::net::UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(2)))?;
    stream.write_all(command.as_bytes())?;
    stream.write_all(b"\n")?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    if response.trim_start().starts_with("OK") {
        Ok(response)
    } else {
        Err(std::io::Error::other(response.trim().to_string()))
    }
}

/// Configuration for a plain open AP with `ssid` on `wifi_ap`.
fn open_ap_config(ssid: &str) -> ApConfig {
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![BssConfig::new(ssid)],
            ..Default::default()
        }],
    }
}

fn bridge_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-BRIDGE");
    config.radios[0].bss[0].bridge = Some("shulibr0".to_string());
    config
}

fn isolated_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-ISOLATE");
    config.radios[0].bss[0].ap_isolate = true;
    config
}

fn acl_ap_config(accept: bool, file: &Path) -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-ACL");
    let bss = &mut config.radios[0].bss[0];
    if accept {
        bss.macaddr_acl = shuli_ap::MacAddrAcl::DenyUnlessAccepted;
        bss.accept_mac_file = Some(file.to_path_buf());
    } else {
        bss.macaddr_acl = shuli_ap::MacAddrAcl::AcceptUnlessDenied;
        bss.deny_mac_file = Some(file.to_path_buf());
    }
    config
}

fn base_compat_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-Base-Compat");
    let radio = &mut config.radios[0];
    radio.beacon_int = 200;
    radio.supported_rates = Some(vec![10, 20, 60, 120, 240, 540]);
    radio.basic_rates = Some(vec![10, 20, 60]);
    radio.country = Some("CN".to_string());
    radio.ieee80211d = true;
    let bss = &mut radio.bss[0];
    bss.dtim_period = 3;
    bss.ignore_broadcast_ssid = IgnoreBroadcastSsid::ZeroContents;
    bss.wmm_enabled = true;
    config
}

fn uapsd_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-UAPSD");
    config.radios[0].bss[0].wmm_enabled = true;
    config.radios[0].bss[0].wmm_uapsd = true;
    config
}

fn open_5ghz_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-5GHz");
    let radio = &mut config.radios[0];
    radio.channel = 36;
    radio.hw_mode = "a".to_string();
    radio.country = Some("CN".to_string());
    radio.ieee80211d = true;
    config
}

fn dfs_recovery_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-DFS");
    let radio = &mut config.radios[0];
    radio.channel = 52;
    radio.hw_mode = "a".to_string();
    radio.band = shuli_ap::RadioBand::Ghz5;
    radio.country = Some("US".to_string());
    radio.ieee80211d = true;
    radio.ieee80211h = true;
    config
}

fn acs_5ghz_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-ACS");
    let radio = &mut config.radios[0];
    radio.channel = 149;
    radio.hw_mode = "a".to_string();
    radio.band = shuli_ap::RadioBand::Ghz5;
    radio.country = Some("CN".to_string());
    radio.ieee80211d = true;
    radio.acs = true;
    config
}

fn ht40_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-HT40");
    let radio = &mut config.radios[0];
    radio.channel = 6;
    radio.ieee80211n = true;
    radio.require_ht = true;
    radio.channel_width = ChannelWidth::Mhz40;
    radio.secondary_channel = Some(1);
    radio.bss[0].wmm_enabled = true;
    config
}

fn ht20_ap_config() -> ApConfig {
    let mut config = ht40_ap_config();
    config.radios[0].bss[0].ssid = "Test-WIFI-HT20".to_string();
    config.radios[0].channel_width = ChannelWidth::Mhz20;
    config.radios[0].secondary_channel = None;
    config
}

fn vht80_ap_config() -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-VHT80");
    let radio = &mut config.radios[0];
    radio.channel = 36;
    radio.hw_mode = "a".to_string();
    radio.country = Some("CN".to_string());
    radio.ieee80211d = true;
    radio.ieee80211n = true;
    radio.require_ht = true;
    radio.ieee80211ac = true;
    radio.require_vht = true;
    radio.channel_width = ChannelWidth::Mhz80;
    radio.center_channel = Some(42);
    radio.bss[0].wmm_enabled = true;
    config
}

fn he80_ap_config() -> ApConfig {
    let mut config = vht80_ap_config();
    config.radios[0].bss[0].ssid = "Test-WIFI-HE80".to_string();
    config.radios[0].ieee80211ax = true;
    config.radios[0].require_he = true;
    config
}

fn he40_ap_config() -> ApConfig {
    let mut config = he80_ap_config();
    config.radios[0].bss[0].ssid = "Test-WIFI-HE40".to_string();
    config.radios[0].channel_width = ChannelWidth::Mhz40;
    config.radios[0].secondary_channel = Some(1);
    config.radios[0].center_channel = None;
    config
}

fn eht80_ap_config() -> ApConfig {
    let mut config = he80_ap_config();
    config.radios[0].bss[0].ssid = "Test-WIFI-EHT80".to_string();
    config.radios[0].ieee80211be = true;
    config.radios[0].require_eht = true;
    config
}

fn limited_ap_config(max_num_sta: u16) -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-Limited");
    config.radios[0].bss[0].max_num_sta = max_num_sta;
    config
}

fn inactivity_ap_config(seconds: u16) -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-Inactivity");
    config.radios[0].bss[0].ap_max_inactivity = seconds;
    config
}

fn listen_interval_ap_config(max_listen_interval: u16) -> ApConfig {
    let mut config = open_ap_config("Test-WIFI-Listen");
    config.radios[0].bss[0].max_listen_interval = max_listen_interval;
    config
}

/// WPA2-PSK BSS configuration used by the PSK connect/roam tests.
fn psk_ap_config(
    ssid: &str,
    passphrase: &str,
    mode: SecurityMode,
    pmf: Pmf,
    bss_transition: bool,
    rrm: bool,
) -> ApConfig {
    let mut bss = BssConfig::new(ssid);
    bss.security = SecurityConfig {
        mode,
        passphrase: Some(passphrase.to_string()),
        pmf,
        ..Default::default()
    };
    if bss_transition {
        bss = bss.with_bss_transition();
    }
    if rrm {
        bss = bss.with_rrm_neighbor_report();
    }
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![bss],
            ..Default::default()
        }],
    }
}

fn base_psk_ap_config() -> ApConfig {
    psk_ap_config(
        "Test-WIFI-PSK",
        "12345678",
        SecurityMode::Wpa2Psk,
        Pmf::Disabled,
        true,
        true,
    )
}

fn rekey_ap_config(group_rekey: u32, ptk_rekey: u32) -> ApConfig {
    let mut config = psk_ap_config(
        "Test-WIFI-Rekey",
        "12345678",
        SecurityMode::Wpa2Psk,
        Pmf::Optional,
        false,
        false,
    );
    config.radios[0].bss[0].wpa_group_rekey = group_rekey;
    config.radios[0].bss[0].wpa_ptk_rekey = ptk_rekey;
    config
}

fn psk_file_ap_config() -> ApConfig {
    let path = test_path("wpa_psk_file");
    std::fs::write(&path, format!("{HWSIM0_PERM_MAC} 12345678\n"))
        .expect("write per-station PSK file");
    let mut bss = BssConfig::new("Test-WIFI-PSK-File");
    bss.security = SecurityConfig {
        mode: SecurityMode::Wpa2Psk,
        wpa_psk_file: Some(path),
        ..Default::default()
    };
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![bss],
            ..Default::default()
        }],
    }
}

fn pmf_psk_ap_config() -> ApConfig {
    psk_ap_config(
        "Test-WIFI-PSK",
        "12345678",
        SecurityMode::Wpa2Psk,
        Pmf::Optional,
        false,
        false,
    )
}

fn pmf_required_psk_ap_config() -> ApConfig {
    psk_ap_config(
        "Test-WIFI-PSK-PMF-REQUIRED",
        "12345678",
        SecurityMode::Wpa2Psk,
        Pmf::Required,
        false,
        false,
    )
}

fn hidden_psk_ap_config(mode: u8) -> ApConfig {
    let ssid = format!("Test-WIFI-Hidden-{mode}");
    let mut config = psk_ap_config(
        &ssid,
        "12345678",
        SecurityMode::Wpa2Psk,
        Pmf::Optional,
        false,
        false,
    );
    config.radios[0].bss[0].hidden = true;
    config.radios[0].bss[0].ignore_broadcast_ssid = match mode {
        1 => IgnoreBroadcastSsid::ZeroLength,
        2 => IgnoreBroadcastSsid::ZeroContents,
        _ => panic!("unsupported hidden SSID mode {mode}"),
    };
    config
}

fn sha256_psk_ap_config() -> ApConfig {
    psk_ap_config(
        "Test-WIFI-PSK-SHA256",
        "12345678",
        SecurityMode::Wpa2PskSha256,
        Pmf::Disabled,
        false,
        false,
    )
}

/// One-BSS AP config with the given security settings.
/// EAP server credentials shared by the Enterprise test APs.
#[cfg(feature = "enterprise")]
fn eap_server_config() -> EapServerConfig {
    let cert_dir = test_path("certs").display().to_string();
    EapServerConfig {
        method: shuli_ap::EapMethod::Tls,
        ca_cert: format!("{cert_dir}/ca.pem"),
        server_cert: format!("{cert_dir}/server.pem"),
        private_key: format!("{cert_dir}/server.key"),
        users: Some(test_path("eap_users").display().to_string()),
    }
}

#[cfg(feature = "enterprise")]
fn wpa2_eap_ap_config() -> ApConfig {
    security_ap_config(
        "Test-WIFI-EAP",
        SecurityConfig {
            mode: SecurityMode::Wpa2Eap,
            pmf: Pmf::Disabled,
            eap: Some(eap_server_config()),
            ..Default::default()
        },
    )
}

#[cfg(feature = "enterprise")]
fn wpa3_eap_ap_config() -> ApConfig {
    security_ap_config(
        "Test-WIFI-EAP3",
        SecurityConfig {
            mode: SecurityMode::Wpa3Eap,
            pmf: Pmf::Required,
            eap: Some(eap_server_config()),
            ..Default::default()
        },
    )
}

fn security_ap_config(ssid: &str, security: SecurityConfig) -> ApConfig {
    let mut bss = BssConfig::new(ssid);
    bss.security = security;
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![bss],
            ..Default::default()
        }],
    }
}

fn sae_security() -> SecurityConfig {
    SecurityConfig {
        mode: SecurityMode::Sae,
        sae_password: Some("12345678".to_string()),
        sae_pwe: SaePwe::Auto,
        pmf: Pmf::Required,
        ..Default::default()
    }
}

fn sae_ap_config() -> ApConfig {
    security_ap_config("Test-WIFI", sae_security())
}

fn sae_h2e_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.sae_pwe = SaePwe::H2e;
    security_ap_config("Test-WIFI-SAE-H2E", security)
}

fn pmksa_lifetime_ap_config(lifetime: u32) -> ApConfig {
    let mut security = sae_security();
    security.pmksa_cache_lifetime = lifetime;
    security_ap_config("Test-WIFI-PMKSA-LIFETIME", security)
}

fn sae_group_ap_config(group: u16) -> ApConfig {
    let mut security = sae_security();
    security.sae_groups = vec![group];
    security_ap_config(&format!("Test-WIFI-GROUP-{group}"), security)
}

fn owe_ap_config() -> ApConfig {
    security_ap_config(
        "Test-WIFI-OWE",
        SecurityConfig {
            mode: SecurityMode::Owe,
            pmf: Pmf::Required,
            ..Default::default()
        },
    )
}

fn sae_anti_clogging_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.anti_clogging_threshold = Some(0);
    security_ap_config("Test-WIFI", security)
}

fn sae_hnp_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.sae_pwe = SaePwe::Hnp;
    security_ap_config("Test-WIFI", security)
}

fn sae_hnp_anti_clogging_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.sae_pwe = SaePwe::Hnp;
    security.anti_clogging_threshold = Some(0);
    security_ap_config("Test-WIFI", security)
}

fn sae_password_id_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.sae_password_id = Some("corp-id".to_string());
    security_ap_config("Test-WIFI-PWID", security)
}

fn sae_ocv_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.ocv = true;
    security_ap_config("Test-WIFI-OCV", security)
}

fn sae_beacon_prot_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.beacon_prot = true;
    security_ap_config("Test-WIFI-BEACON-PROT", security)
}

fn sae_bip_gmac256_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.group_mgmt_cipher = Cipher::BipGmac256;
    security_ap_config("Test-WIFI-BIP", security)
}

fn sae_transition_disable_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.transition_disable = Some(0x08);
    security_ap_config("Test-WIFI-TD", security)
}

fn sae_ext_key_id_ap_config() -> ApConfig {
    let mut security = sae_security();
    security.extended_key_id = true;
    security_ap_config("Test-WIFI-EKID", security)
}

fn psk_bss(ssid: &str, bssid: Option<[u8; 6]>) -> BssConfig {
    let mut bss = BssConfig::new(ssid);
    bss.bssid = bssid;
    bss.security = SecurityConfig {
        mode: SecurityMode::Wpa2Psk,
        passphrase: Some("12345678".to_string()),
        ..Default::default()
    };
    bss
}

fn two_ssid_ap_config() -> ApConfig {
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![
                psk_bss("Test-WIFI-PSK", None),
                psk_bss("Test-WIFI-OTHER", Some([0x02, 0, 0, 0, 3, 0])),
            ],
            ..Default::default()
        }],
    }
}

fn same_ssid_two_bss_ap_config() -> ApConfig {
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![
                psk_bss("Test-WIFI-PSK", None),
                psk_bss("Test-WIFI-PSK", Some([0x02, 0, 0, 0, 3, 2])),
            ],
            ..Default::default()
        }],
    }
}

fn okc_ap_config() -> ApConfig {
    let mut primary = psk_bss("Test-WIFI-OKC", None)
        .with_bss_transition()
        .with_rrm_neighbor_report();
    primary.security.okc = true;
    let mut secondary = psk_bss("Test-WIFI-OKC", Some(OKC_SECONDARY_BSSID))
        .with_bss_transition()
        .with_rrm_neighbor_report();
    secondary.security.okc = true;
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![primary, secondary],
            ..Default::default()
        }],
    }
}

fn tkip_ap_config() -> ApConfig {
    let mut config = psk_ap_config(
        "Test-WIFI-TKIP",
        "12345678",
        SecurityMode::Wpa2Psk,
        Pmf::Disabled,
        false,
        false,
    );
    config.radios[0].bss[0].security.group_cipher = shuli_ap::Cipher::Tkip;
    config
}

/// Run [`WifiClient::run()`] in a loop until a connected state is
/// reached, `max_iters` is exhausted, or the 60-second test deadline
/// expires. Each call is bounded so a client stuck waiting for events
/// fails the test instead of hanging.
async fn run_until_connected(
    client: &mut WifiClient,
    max_iters: u32,
) -> Result<WifiState, crate::WifiError> {
    run_until_connected_recording_scan(client, max_iters)
        .await
        .map(|(state, _)| state)
}

async fn wait_manager_connected(
    iface: &WifiInterface,
    timeout: std::time::Duration,
) -> Arc<crate::InterfaceState> {
    let mut state = iface.state();
    tokio::time::timeout(timeout, async {
        loop {
            let current = state.borrow_and_update().clone();
            if current.link == LinkStatus::Connected {
                return current;
            }
            state.changed().await.expect("manager state channel closed");
        }
    })
    .await
    .expect("manager interface did not connect")
}

async fn shutdown_client(client: &mut WifiClient) {
    tokio::time::timeout(std::time::Duration::from_secs(5), client.shutdown())
        .await
        .expect("client shutdown timed out");
}

async fn shutdown_manager(manager: &WifiManager) {
    tokio::time::timeout(std::time::Duration::from_secs(5), manager.shutdown())
        .await
        .expect("manager shutdown timed out");
    assert!(
        manager.nl80211_connection_stopped(),
        "manager shutdown left the nl80211 event socket alive"
    );
}

async fn run_bounded(
    client: &mut WifiClient,
    timeout: std::time::Duration,
    context: &str,
) -> Result<WifiIfaceState, crate::WifiError> {
    tokio::time::timeout(timeout, client.run())
        .await
        .unwrap_or_else(|_| panic!("{context} timed out after {timeout:?}"))
}

/// Like [`run_until_connected`], but also reports whether a host scan
/// was observed on the way. The reconnect tests use this to prove the
/// recovery path scans for an alternative BSS or configured SSID
/// instead of re-authenticating to the BSS that just dropped the
/// client.
async fn run_until_connected_recording_scan(
    client: &mut WifiClient,
    max_iters: u32,
) -> Result<(WifiState, bool), crate::WifiError> {
    let mut saw_scan = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    for _ in 0..max_iters {
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(crate::WifiError::new(
                crate::ErrorKind::ConnectFailed,
                "did not reach connected state within 60 s",
            ));
        }
        let step = tokio::time::timeout(
            remaining.min(std::time::Duration::from_secs(20)),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(iface_state)) => match iface_state.state {
                WifiState::Scanning => saw_scan = true,
                WifiState::ConnectedWithoutOffloadRekey
                | WifiState::ConnectedWithOffloadRekey => {
                    return Ok((iface_state.state, saw_scan));
                }
                _ => {}
            },
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(crate::WifiError::new(
                    crate::ErrorKind::ConnectFailed,
                    "client.run() made no progress within 20 s",
                ));
            }
        }
    }
    Err(crate::WifiError::new(
        crate::ErrorKind::ConnectFailed,
        "did not reach connected state",
    ))
}

async fn run_until_ap_count(
    client: &mut WifiClient,
    counter: &str,
    minimum: u64,
) {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(12);
    loop {
        let status = control_request(test_path("apd.sock").as_path(), "status")
            .expect("AP status");
        let count = status_metric(&status, counter);
        if count >= minimum {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{counter} did not reach {minimum}: {status}"
        );
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.run(),
        )
        .await
        {
            Ok(Ok(WifiIfaceState {
                state:
                    WifiState::ConnectedWithoutOffloadRekey
                    | WifiState::ConnectedWithOffloadRekey,
                ..
            })) => {}
            Ok(Ok(state)) => {
                panic!("connection changed during rekey: {state:?}")
            }
            Ok(Err(e)) => panic!("client error during rekey: {e}"),
            Err(_) => {}
        }
    }
}

async fn run_until_pmksa_expiry(client: &mut WifiClient) {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(12);
    let mut seen_entry = false;
    loop {
        let status = control_request(test_path("apd.sock").as_path(), "status")
            .expect("AP status");
        let entries = status_metric(&status, "pmksa_entries");
        seen_entry |= entries > 0;
        if seen_entry && entries == 0 {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "PMKSA did not expire: {status}"
        );
        match tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.run(),
        )
        .await
        {
            Ok(Ok(WifiIfaceState {
                state:
                    WifiState::ConnectedWithoutOffloadRekey
                    | WifiState::ConnectedWithOffloadRekey,
                ..
            })) => {}
            Ok(Ok(state)) => {
                panic!("connection changed during PMKSA expiry: {state:?}")
            }
            Ok(Err(e)) => panic!("client error during PMKSA expiry: {e}"),
            Err(_) => {}
        }
    }
}

fn status_metric(status: &str, name: &str) -> u64 {
    status
        .split_whitespace()
        .filter_map(|field| field.strip_prefix(name))
        .filter_map(|value| value.strip_prefix('='))
        .filter_map(|value| value.parse::<u64>().ok())
        .sum()
}

fn wait_for_ap_metric(name: &str, minimum: u64) {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let status = control_request(test_path("apd.sock").as_path(), "status")
            .expect("AP status");
        let value = status_metric(&status, name);
        if value >= minimum {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{name} did not reach {minimum}: {status}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn wait_for_ap_log(needles: &[&str]) {
    wait_for_ap_log_timeout(needles, std::time::Duration::from_secs(5));
}

fn wait_for_ap_log_timeout(needles: &[&str], timeout: std::time::Duration) {
    wait_for_log_timeout(&test_path("apd.log"), needles, timeout);
}

fn wait_for_log_timeout(
    path: &Path,
    needles: &[&str],
    timeout: std::time::Duration,
) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let log = std::fs::read_to_string(path).unwrap_or_default();
        if needles.iter().all(|needle| log.contains(needle)) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "AP log {} did not contain {needles:?}:\n{log}",
            path.display()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn wait_for_bssid_scan_any(
    iface: &str,
    bssid: &str,
    timeout: std::time::Duration,
) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let output = Command::new("timeout")
            .args(["-k", "1s", "20s", "iw", "dev", iface, "scan"])
            .output()
            .expect("scan for BSSID");
        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() && stdout.contains(&format!("BSS {bssid}")) {
            return;
        }
        if output.status.code() == Some(124) {
            let _ = Command::new("iw")
                .args(["dev", iface, "scan", "abort"])
                .output();
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success()
                || output.status.code() == Some(124)
                || stderr.contains("busy")
                || stderr.contains("(-16)"),
            "scan readiness check failed on {iface}: {stderr}"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "BSSID {bssid} did not appear in a scan on {iface}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn wait_for_bssid_scan(
    iface: &str,
    frequency_mhz: u32,
    bssid: [u8; 6],
    timeout: std::time::Duration,
) {
    let deadline = std::time::Instant::now() + timeout;
    let bssid = bssid
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    loop {
        let frequency = frequency_mhz.to_string();
        let output = Command::new("timeout")
            .args([
                "-k",
                "1s",
                "5s",
                "iw",
                "dev",
                iface,
                "scan",
                "flush",
                "freq",
                frequency.as_str(),
            ])
            .output()
            .expect("scan idle check");
        let stdout = String::from_utf8_lossy(&output.stdout);
        if output.status.success() && stdout.contains(&format!("BSS {bssid}")) {
            return;
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            assert!(
                stderr.contains("busy") || stderr.contains("(-16)"),
                "scan readiness check failed on {iface}: {stderr}"
            );
        }
        assert!(
            std::time::Instant::now() < deadline,
            "BSSID {bssid} did not appear in a scan on {iface}"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Drive the client until the first host scan is reported as in flight.
///
/// A freshly provisioned hwsim radio can transiently reject the first scan
/// with `-EBUSY` (e.g. a scan still draining from the previous radio).
/// That environment-level failure is retried; failures after this point
/// (the scenario under test) are not retried.
async fn run_until_scan_started(
    client: &mut WifiClient,
    max_retries: u32,
) -> WifiState {
    for _ in 0..max_retries {
        match tokio::time::timeout(
            std::time::Duration::from_secs(20),
            client.run(),
        )
        .await
        {
            Ok(Ok(iface_state)) if iface_state.state == WifiState::Scanning => {
                return iface_state.state;
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                log::warn!("first scan failed, retrying: {e}");
            }
            Err(_) => panic!("client.run() made no progress within 20 s"),
        }
    }
    panic!("client did not enter Scanning state");
}

/// Push an ICMP echo through the encrypted data path. Used by the
/// FullMAC tests to prove the 4-way keys were installed and
/// `SET_STATION` authorized the port.
fn ping_ap_via(iface: &str) {
    ping_via(iface, OKC_PRIMARY_HOST_IP, AP_IP);
}

fn ping_via(iface: &str, host_ip: &str, target_ip: &str) {
    sh_ok(&format!("ip addr add {host_ip}/24 dev {iface}"));
    let mut ponged = false;
    let mut last_err = String::new();
    for _ in 0..5 {
        let out = Command::new("timeout")
            .args([
                "-k", "1s", "3s", "ping", "-I", iface, "-c", "1", "-W", "1",
                target_ip,
            ])
            .output()
            .expect("spawn ping");
        if out.status.success() {
            ponged = true;
            break;
        }
        last_err = format!(
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
    sh_allow_fail(&format!("ip addr del {host_ip}/24 dev {iface}"));
    assert!(
        ponged,
        "ICMP echo through the {iface} data path never succeeded:\n{last_err}"
    );
}

/// Pump events until the socket goes quiet: the kernel delivers a few
/// trailing events (TX status reports etc.) after a connection settles;
/// this drains them before a test injects new input.
async fn drain_pending_events(client: &mut WifiClient) {
    let mut idle = 0;
    while idle < 2 {
        let step = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(_)) => idle = 0,
            Ok(Err(e)) => panic!("client error while draining events: {e}"),
            Err(_) => idle += 1, // 250 ms without an event
        }
    }
}

#[rstest]
#[tokio::test]
async fn wifi_client_open_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    let config = _env.client_config("Test-WIFI-NOPASS", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ht20_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(ht20_ap_config());
    let ap_info = Command::new("ip")
        .args([
            "netns",
            "exec",
            TEST_NS.as_str(),
            "iw",
            "dev",
            AP_NIC,
            "info",
        ])
        .output()
        .expect("iw AP info");
    let ap_info = format!(
        "{}{}",
        String::from_utf8_lossy(&ap_info.stdout),
        String::from_utf8_lossy(&ap_info.stderr)
    );
    assert!(
        ap_info.contains("width: 20 MHz"),
        "the AP did not start on a 20 MHz channel:\n{ap_info}"
    );

    let config = _env.client_config("Test-WIFI-HT20", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    ping_ap_via(TEST_NIC);
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert!(info.ht, "the scan result did not advertise HT");
    assert_eq!(info.channel_width_mhz, 20);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ht40_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(ht40_ap_config());
    let ap_info = Command::new("ip")
        .args([
            "netns",
            "exec",
            TEST_NS.as_str(),
            "iw",
            "dev",
            AP_NIC,
            "info",
        ])
        .output()
        .expect("iw AP info");
    let ap_info = format!(
        "{}{}",
        String::from_utf8_lossy(&ap_info.stdout),
        String::from_utf8_lossy(&ap_info.stderr)
    );
    assert!(
        ap_info.contains("width: 40 MHz"),
        "the AP did not start on a 40 MHz channel:\n{ap_info}"
    );

    let config = _env.client_config("Test-WIFI-HT40", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    ping_ap_via(TEST_NIC);
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert!(info.ht, "the scan result did not advertise HT");
    assert_eq!(info.channel_width_mhz, 40);
    let output = Command::new("iw")
        .args(["dev", TEST_NIC, "info"])
        .output()
        .expect("iw dev link");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.contains("width: 40 MHz"),
        "the station did not negotiate HT40:\n{output}"
    );
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_acs_selects_a_usable_channel() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(acs_5ghz_ap_config());

    let config = _env.client_config("Test-WIFI-ACS", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert_eq!(info.freq_mhz, 5180);
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_vht80_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(vht80_ap_config());

    let config = _env.client_config("Test-WIFI-VHT80", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    ping_ap_via(TEST_NIC);
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert!(info.ht && info.vht);
    assert_eq!(info.channel_width_mhz, 80);
    let output = Command::new("iw")
        .args(["dev", TEST_NIC, "info"])
        .output()
        .expect("iw dev info");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.contains("width: 80 MHz"),
        "the station did not negotiate VHT80:\n{output}"
    );
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_he80_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(he80_ap_config());

    let config = _env.client_config("Test-WIFI-HE80", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    ping_ap_via(TEST_NIC);
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert!(info.ht && info.vht && info.he);
    assert_eq!(info.channel_width_mhz, 80);
    let output = Command::new("iw")
        .args(["dev", TEST_NIC, "info"])
        .output()
        .expect("iw dev info");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.contains("width: 80 MHz"),
        "the station did not negotiate HE80:\n{output}"
    );
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_he40_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(he40_ap_config());
    let ap_info = Command::new("ip")
        .args([
            "netns",
            "exec",
            TEST_NS.as_str(),
            "iw",
            "dev",
            AP_NIC,
            "info",
        ])
        .output()
        .expect("iw AP info");
    let ap_info = format!(
        "{}{}",
        String::from_utf8_lossy(&ap_info.stdout),
        String::from_utf8_lossy(&ap_info.stderr)
    );
    assert!(
        ap_info.contains("width: 40 MHz"),
        "the AP did not start on a 40 MHz HE channel:\n{ap_info}"
    );

    let config = _env.client_config("Test-WIFI-HE40", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    ping_ap_via(TEST_NIC);
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert!(info.ht && info.vht && info.he);
    assert_eq!(info.channel_width_mhz, 40);
    let output = Command::new("iw")
        .args(["dev", TEST_NIC, "info"])
        .output()
        .expect("iw dev info");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.contains("width: 40 MHz"),
        "the station did not negotiate HE40:\n{output}"
    );
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_eht80_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(eht80_ap_config());

    let config = _env.client_config("Test-WIFI-EHT80", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    ping_ap_via(TEST_NIC);
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("connected BSS metadata");
    assert!(info.ht && info.vht && info.he && info.eht);
    assert_eq!(info.channel_width_mhz, 80);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_bridge_attachment() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(bridge_ap_config());

    let config = _env.client_config("Test-WIFI-BRIDGE", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    let output = Command::new("ip")
        .args([
            "netns",
            "exec",
            TEST_NS.as_str(),
            "bridge",
            "link",
            "show",
            "dev",
            AP_NIC,
        ])
        .output()
        .expect("bridge link show");
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.contains("master shulibr0"),
        "AP interface is not attached to the bridge:\n{output}"
    );
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_isolation_blocks_station_to_station_traffic() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap_with_radios(isolated_ap_config(), 3);

    let config = _env.client_config("Test-WIFI-ISOLATE", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    sh_ok(&format!(
        "iw dev {TEST_NIC2} connect Test-WIFI-ISOLATE 2412"
    ));
    sh_ok(&format!("ip addr add 192.0.2.101/24 dev {TEST_NIC2}"));
    sh_ok(&format!("ping -I {TEST_NIC2} -c 1 -W 2 192.0.2.1"));
    sh_ok(&format!("ip addr add 192.0.2.100/24 dev {TEST_NIC}"));
    let station_to_station = Command::new("ping")
        .args(["-I", TEST_NIC, "-c", "3", "-W", "1", "192.0.2.101"])
        .output()
        .expect("station-to-station ping");
    sh_allow_fail(&format!("ip addr del 192.0.2.100/24 dev {TEST_NIC}"));
    sh_allow_fail(&format!("ip addr del 192.0.2.101/24 dev {TEST_NIC2}"));
    assert!(
        !station_to_station.status.success(),
        "AP isolation forwarded station-to-station traffic:\n{}{}",
        String::from_utf8_lossy(&station_to_station.stdout),
        String::from_utf8_lossy(&station_to_station.stderr)
    );
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_mac_allow_list() {
    init_logger();
    require_root();
    let path = test_path("accept_macs");
    std::fs::write(&path, format!("{HWSIM0_PERM_MAC}\n"))
        .expect("write accept list");
    let _env = WifiTestEnv::setup_ap_with_radios(acl_ap_config(true, &path), 3);
    let config = _env.client_config("Test-WIFI-ACL", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20)
        .await
        .expect("accepted station connects");

    sh_allow_fail(&format!("iw dev {TEST_NIC2} connect Test-WIFI-ACL 2412"));
    wait_for_ap_metric("acl_rejections", 1);
    let link = Command::new("iw")
        .args(["dev", TEST_NIC2, "link"])
        .output()
        .expect("unlisted station link");
    assert!(
        !String::from_utf8_lossy(&link.stdout).contains("Connected to"),
        "station outside the allow list connected"
    );
    shutdown_client(&mut client).await;
    let _ = std::fs::remove_file(path);
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_mac_deny_list() {
    init_logger();
    require_root();
    let path = test_path("deny_macs");
    std::fs::write(&path, format!("{HWSIM2_PERM_MAC}\n"))
        .expect("write deny list");
    let _env =
        WifiTestEnv::setup_ap_with_radios(acl_ap_config(false, &path), 3);
    let config = _env.client_config("Test-WIFI-ACL", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20)
        .await
        .expect("unlisted station connects");

    sh_allow_fail(&format!("iw dev {TEST_NIC2} connect Test-WIFI-ACL 2412"));
    wait_for_ap_metric("acl_rejections", 1);
    let link = Command::new("iw")
        .args(["dev", TEST_NIC2, "link"])
        .output()
        .expect("denied station link");
    assert!(
        !String::from_utf8_lossy(&link.stdout).contains("Connected to"),
        "station in the deny list connected"
    );
    shutdown_client(&mut client).await;
    let _ = std::fs::remove_file(path);
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_base_compatibility() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_compat_ap_config());

    let mut config = WifiConfig::new(TEST_NIC);
    let mut network = crate::NetworkConfig::new("Test-WIFI-Base-Compat");
    network.hidden = true;
    config.networks.push(network);
    _env.hint_scan_frequencies(&mut config);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("selected BSS metadata");
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(3);
    let params = loop {
        let params = client
            .station_bss_parameters(TEST_NIC)
            .await
            .expect("query BSS parameters");
        if params.is_some_and(|params| {
            params.beacon_interval == 200 && params.dtim_period == 3
        }) {
            break params.expect("checked BSS parameters");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "kernel did not report the negotiated beacon timing: {params:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(info.freq_mhz, 2412);
    assert_eq!(params.beacon_interval, 200);
    assert_eq!(params.dtim_period, 3);
    assert_eq!(
        info.supported_rates_100kbps,
        vec![10, 20, 60, 120, 240, 540]
    );
    assert_eq!(info.basic_rates_100kbps, vec![10, 20, 60]);
    assert!(info.wmm);
    assert!(!info.wmm_uapsd);
    assert_eq!(info.country_code, Some(*b"CN"));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

async fn hidden_mode_connect(mode: u8) {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(hidden_psk_ap_config(mode));

    let ssid = format!("Test-WIFI-Hidden-{mode}");
    let mut config = _env.client_config(&ssid, Some("12345678"));
    config.networks[0].hidden = true;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_hidden_ssid_mode1_connect() {
    hidden_mode_connect(1).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_hidden_ssid_mode2_connect() {
    hidden_mode_connect(2).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_wmm_uapsd_advertisement() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(uapsd_ap_config());

    let config = _env.client_config("Test-WIFI-UAPSD", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    let info = client
        .current_bss_info(TEST_NIC)
        .expect("selected BSS metadata");
    assert!(info.wmm, "the AP did not advertise WMM");
    assert!(
        info.wmm_uapsd,
        "the AP did not advertise WMM U-APSD support"
    );
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_open_5ghz_country() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_5ghz_ap_config());

    let config = _env.client_config("Test-WIFI-5GHz", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let info = client.current_bss_info(TEST_NIC).expect("BSS metadata");
    assert_eq!(info.freq_mhz, 5180);
    assert_eq!(info.country_code, Some(*b"CN"));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_recovers_from_radar_detection() {
    init_logger();
    require_root();
    let mut ap_config = dfs_recovery_ap_config();
    let mut env = WifiTestEnv::provision();
    env.start_apd_with_options(
        &mut ap_config,
        std::time::Duration::from_secs(90),
    );

    let phy = get_phy_id_in_netns(TEST_NS.as_str(), AP_NIC);
    let radar_path = format!(
        "/sys/kernel/debug/ieee80211/phy{phy}/hwsim/dfs_simulate_radar"
    );
    std::fs::write(&radar_path, b"1\n").unwrap_or_else(|error| {
        panic!("failed to inject radar through {radar_path}: {error}")
    });

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        let log =
            std::fs::read_to_string(test_path("apd.log")).unwrap_or_default();
        if log.contains("DFS recovery completed") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "AP did not recover after the simulated radar event:\n{log}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    env.refresh_ap_scan_frequencies_after_change();
    env.wait_until_ap_visible(std::time::Duration::from_secs(30));
    let config = env.client_config("Test-WIFI-DFS", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20)
        .await
        .expect("connect after DFS recovery");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let info = client.current_bss_info(TEST_NIC).expect("BSS metadata");
    assert_ne!(info.freq_mhz, 5260, "AP stayed on the radar channel");
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_rejects_station_over_limit() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap_with_radios(limited_ap_config(1), 3);

    let config = _env.client_config("Test-WIFI-Limited", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20)
        .await
        .expect("first station connects");

    Command::new("iw")
        .args(["dev", TEST_NIC2, "connect", "Test-WIFI-Limited", "2412"])
        .output()
        .expect("second station connect");
    wait_for_ap_metric("max_num_sta_rejections", 1);
    let link = Command::new("iw")
        .args(["dev", TEST_NIC2, "link"])
        .output()
        .expect("second station link status");
    let link = String::from_utf8_lossy(&link.stdout);
    assert!(
        !link.contains("Connected to"),
        "second station unexpectedly connected:\n{link}"
    );
    let log = std::fs::read_to_string(test_path("apd.log")).unwrap_or_default();
    assert!(
        log.contains("rejecting authentication") && log.contains("status=17"),
        "AP log does not show a status-17 rejection:\n{log}"
    );
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_rejects_too_large_listen_interval() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(listen_interval_ap_config(1));

    Command::new("iw")
        .args(["dev", TEST_NIC, "connect", "Test-WIFI-Listen", "2412"])
        .output()
        .expect("station connect");
    wait_for_ap_log(&["listen interval", "status=51"]);
    let link = Command::new("iw")
        .args(["dev", TEST_NIC, "link"])
        .output()
        .expect("station link status");
    let link = String::from_utf8_lossy(&link.stdout);
    assert!(
        !link.contains("Connected to"),
        "station unexpectedly connected:\n{link}"
    );
    let log = std::fs::read_to_string(test_path("apd.log")).unwrap_or_default();
    assert!(
        log.contains("listen interval") && log.contains("status=51"),
        "AP log does not show a status-51 rejection:\n{log}"
    );
}

#[rstest]
#[tokio::test]
async fn wifi_manager_reports_listen_interval_rejection() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(listen_interval_ap_config(1));

    let config = _env.client_config("Test-WIFI-Listen", None);
    let manager = WifiManager::start(vec![config]).await.expect("manager");
    let mut subscription = manager.subscribe();

    let published_error = |state: &crate::InterfaceState| {
        (state.name.as_ref() == TEST_NIC && state.link == LinkStatus::Retrying)
            .then(|| state.last_error.clone())
            .flatten()
    };
    let initial_error = subscription
        .initial()
        .iter()
        .find_map(|state| published_error(state));
    let error = match initial_error {
        Some(error) => error,
        None => {
            tokio::time::timeout(std::time::Duration::from_secs(20), async {
                loop {
                    match subscription.recv().await {
                        Some(Ok(event)) => {
                            if let crate::WifiSubscriptionEvent::StateChanged {
                                state,
                            } = event.as_ref()
                                && let Some(error) = published_error(state)
                            {
                                break error;
                            }
                        }
                        Some(Err(lag)) => {
                            panic!(
                                "subscription lagged by {} events while \
                                 waiting for rejection",
                                lag.skipped
                            );
                        }
                        None => panic!("subscription closed before rejection"),
                    }
                }
            })
            .await
            .expect("listen-interval rejection was not surfaced")
        }
    };

    assert_eq!(error.kind, ErrorKind::ConnectFailed);
    assert!(
        error.msg.contains("assoc_denied_listen_interval_too_large"),
        "{error}"
    );
    shutdown_manager(&manager).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_ap_inactivity_expires_station() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(inactivity_ap_config(2));

    let config = _env.client_config("Test-WIFI-Inactivity", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20)
        .await
        .expect("station connects");

    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(12);
    loop {
        let status = control_request(test_path("apd.sock").as_path(), "status")
            .expect("AP status");
        if status.contains("stations=0") {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "station did not expire: {status}"
        );
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_owe_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(owe_ap_config());

    let config = _env.client_config("Test-WIFI-OWE", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_reports_tkip_group_as_no_support() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(tkip_ap_config());

    let config = _env.client_config("Test-WIFI-TKIP", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");

    // The AP is on air with an unsupported security mode: the client
    // must report NoSupport (not a generic "SSID not found") so nipart
    // can fail `npt wifi connect` with the real reason.
    let err = run_until_connected(&mut client, 5)
        .await
        .expect_err("a TKIP-group AP must not connect");
    assert_eq!(err.kind, ErrorKind::NoSupport, "unexpected error: {err}");
    assert_eq!(
        err.msg,
        "TKIP WPA2 is deprecated and not supported by shuli"
    );
    assert_eq!(err.ssid.as_deref(), Some("Test-WIFI-TKIP"));
    shutdown_client(&mut client).await;
}

/// regression: calling `update_networks()` (e.g. a forced boot re-apply)
/// while a host scan is in flight used to reset the state machine to
/// `Init` immediately. The next `run()` then started a second scan while
/// the kernel was still busy with the first one, failed with
/// `Device or resource busy`, and lost the connection attempt to the
/// 10-second backoff. The update must drain the in-flight scan first.
#[rstest]
#[tokio::test]
async fn wifi_client_update_networks_during_scan_does_not_race_next_scan() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    let mut config = WifiConfig::new(TEST_NIC);
    config.add_network("Test-WIFI-NOPASS", None);
    let mut client =
        WifiClient::init(vec![config.clone()]).await.expect("init");

    let state = run_until_scan_started(&mut client, 3).await;
    assert_eq!(
        state,
        WifiState::Scanning,
        "client should be scanning when update_networks() is called"
    );

    // Mirror the forced re-apply used by nipart at boot: clear the list
    // and then restore it while the first scan is still in flight.
    client
        .update_networks(TEST_NIC, Vec::new())
        .await
        .expect("clear networks during scan");
    client
        .update_networks(TEST_NIC, config.networks.clone())
        .await
        .expect("restore networks during scan");

    let state = run_until_connected(&mut client, 20)
        .await
        .expect("connect after update");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// regression: a caller (e.g. the boot hand-off) can re-send the same
/// saved network list with its entries in a different order. Order is not
/// part of a network's identity, so the update must be a no-op and must
/// not reset the running scan.
#[rstest]
#[tokio::test]
async fn wifi_client_update_networks_reordered_during_scan_keeps_scan() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    let mut config = WifiConfig::new(TEST_NIC);
    config.add_network("Test-WIFI-NOPASS", None);
    config.add_network("Other-SSID", None);
    let mut client =
        WifiClient::init(vec![config.clone()]).await.expect("init");

    let state = run_until_scan_started(&mut client, 3).await;
    assert_eq!(
        state,
        WifiState::Scanning,
        "client should be scanning when update_networks() is called"
    );

    let mut reordered = config.networks.clone();
    reordered.reverse();
    client
        .update_networks(TEST_NIC, reordered)
        .await
        .expect("reordered update during scan");

    let state = run_until_connected(&mut client, 20)
        .await
        .expect("connect after reordered update");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// regression: a previous daemon that died without a clean shutdown can
/// leave the radio associated. A fresh `WifiClient` must clear that stale
/// kernel state at init; otherwise the first `AUTHENTICATE` fails with
/// -EALREADY and the client loops scan -> auth -> EALREADY forever.
#[rstest]
#[tokio::test]
async fn wifi_client_init_clears_stale_connection() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    // Simulate a previous daemon that was killed without a clean shutdown:
    // `iw connect` leaves an ordinary (non-socket-owned) open association.
    let mut connected = false;
    for _ in 0..5 {
        sh_allow_fail(&format!(
            "iw dev {TEST_NIC} connect Test-WIFI-NOPASS 2412"
        ));
        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                "for i in $(seq 1 25); do iw dev {TEST_NIC} link | grep -q \
                 '^Connected' && exit 0; sleep 0.2; done; exit 1"
            ))
            .status()
            .expect("check iw link");
        if out.success() {
            connected = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!(connected, "iw connect to the open AP never succeeded");

    let config = _env.client_config("Test-WIFI-NOPASS", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_scan_free_reconnect_using_exported_hints() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client =
        WifiClient::init(vec![config.clone()]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));

    let hints = client
        .export_hints(TEST_NIC)
        .expect("hints after first connect");
    shutdown_client(&mut client).await;
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    // Feed the exported hints back in: the new client must skip the
    // scan and start authenticating immediately.
    config.networks[0].set_hints(hints);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let first = run_bounded(
        &mut client,
        std::time::Duration::from_secs(20),
        "first scan-free run",
    )
    .await
    .expect("first scan-free run");
    assert_eq!(
        first.state,
        WifiState::Authenticating,
        "complete hints must enable the scan-free path"
    );
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// mac80211_hwsim has no WoWLAN support, so arming (with
/// `wowlan: true` configured) must degrade gracefully (report
/// unsupported, keep connecting) instead of failing. WoWLAN is opt-in
/// and defaults to off.
#[rstest]
#[tokio::test]
async fn wifi_client_wowlan_unsupported_graceful() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    let mut config = _env.client_config("Test-WIFI-NOPASS", None);
    config.networks[0].wowlan = true;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    assert!(
        !client.wowlan_supported(TEST_NIC),
        "mac80211_hwsim must not advertise WoWLAN triggers"
    );
    let armed = client
        .arm_wowlan(TEST_NIC)
        .await
        .expect("arm is best-effort");
    assert!(!armed, "WoWLAN must not be armed on hwsim");

    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_sae_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_sae_h2e_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_h2e_ap_config());

    let mut config = _env.client_config("Test-WIFI-SAE-H2E", Some("12345678"));
    config.networks[0].sae_pwe = crate::SaePwe::H2E;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_sae_group_configuration() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_group_ap_config(19));

    let mut config = _env.client_config("Test-WIFI-GROUP-19", Some("12345678"));
    config.networks[0].set_sae_group(19);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[case(20)]
#[case(21)]
#[tokio::test]
async fn wifi_client_sae_group_p384_p521(#[case] group: u16) {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_group_ap_config(group));

    let mut config = _env
        .client_config(&format!("Test-WIFI-GROUP-{group}"), Some("12345678"));
    config.networks[0].set_sae_group(group);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 30).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// A wrong SAE passphrase must surface as an explicit
/// `ErrorKind::WrongPassword` from `WifiClient::run()` instead of a
/// generic retry state, so callers can tell the user to check the
/// configured password.
#[rstest]
#[tokio::test]
async fn wifi_client_wrong_sae_password_raises_error() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("wrong-password"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let err = run_until_connected(&mut client, 20)
        .await
        .expect_err("wrong SAE password must raise an error");
    assert_eq!(err.kind, crate::ErrorKind::WrongPassword);
    assert!(
        err.to_string().contains("wrong password"),
        "unexpected error: {err}"
    );
    shutdown_client(&mut client).await;
}

/// anti-clogging token. `anti_clogging_threshold=0` makes shuli-apd
/// demand a token on every SAE commit (`use_anti_clogging()` returns 1
/// unconditionally), so a successful connection proves the client
/// re-sends its commit with the echoed token.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_anti_clogging() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_anti_clogging_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// Same anti-clogging token requirement, but with hunting-and-pecking
/// commits. The token is carried before the scalar in HnP (unlike the
/// extended element after the commit-element used by H2E), so this
/// covers the AP's HnP commit parsing.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_hnp_anti_clogging() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_hnp_anti_clogging_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// hunting-and-pecking fallback. `sae_pwe=0` makes shuli-apd both
/// omit SAE H2E support from its RSNXE and accept only HnP commits
/// (`sae_status_success()` rejects the H2E status 126 with
/// UNSPECIFIED_FAILURE). With the default `SaePwe::Auto` the client
/// reads that from the scan's RSNXE up front and connects directly
/// with HnP - no H2E commit is sent, so the reactive
/// rejection-triggered restart (`sae_hnp_attempted`) never fires for a
/// well-behaved AP; that restart remains a safety net for APs that
/// omit/misreport RSNXE yet still only accept HnP. An H2E-only network
/// must fail instead.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_hnp_fallback() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_hnp_ap_config());

    // Auto (default): the AP's RSNXE doesn't advertise H2E, so the
    // client picks hunting-and-pecking up front and connects without
    // ever needing the reactive restart.
    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        !client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .sae_hnp_attempted,
        "expected the RSNXE up-front check to pick hunting-and-pecking \
         directly, without needing an H2E-rejection restart"
    );
    shutdown_client(&mut client).await;

    // H2E-only: the same AP must defeat an H2E-only network.
    let mut config = _env.client_config("Test-WIFI", Some("12345678"));
    config.networks[0].sae_pwe = crate::SaePwe::H2E;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await;
    assert!(
        state.is_err(),
        "H2E-only network must not connect to an HnP-only AP"
    );
    shutdown_client(&mut client).await;
}

/// with `sae_password_id` configured, the client mixes the
/// identifier into the H2E PWE and the commit's Password Identifier
/// element, so the AP (which only knows `12345678|id=corp-id`)
/// accepts the connection.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_password_identifier() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_password_id_ap_config());

    let mut config = _env.client_config("Test-WIFI-PWID", Some("12345678"));
    config.networks[0].set_sae_password_id(Some("corp-id"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// BIP-GMAC-256 negotiation.  The client picks the AP's
/// group management cipher, installs the IGTK with it, and survives an
/// SA Query (protected action frames must reach the kernel).
#[rstest]
#[tokio::test]
async fn wifi_client_sae_bip_gmac256() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_bip_gmac256_ap_config());

    let config = _env.client_config("Test-WIFI-BIP", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .bss_info
            .group_mgmt_cipher,
        wl_nl80211::Ieee80211CipherSuite::BipGmac256,
        "BIP-GMAC-256 must be negotiated"
    );

    // SA Query survival proves the IGTK was installed with a working
    // BIP cipher (mac80211 protects/answers the action frame).
    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!("SA_QUERY {sta_mac}"));
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let step = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(iface_state)) => {
                assert!(
                    matches!(
                        iface_state.state,
                        WifiState::ConnectedWithoutOffloadRekey
                            | WifiState::ConnectedWithOffloadRekey
                    ),
                    "SA Query broke the connection: {:?}",
                    iface_state.state
                );
            }
            Ok(Err(e)) => panic!("client error during SA Query: {e}"),
            Err(_) => {} // 500 ms without an event: still connected
        }
    }
    assert!(matches!(
        client.ifaces.values_mut().next().unwrap().state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// an AP that sends the Transition Disable KDE must
/// still connect (the KDE is parsed and logged; the bits are a policy
/// hint for future profile changes).
#[rstest]
#[tokio::test]
async fn wifi_client_sae_transition_disable() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_transition_disable_ap_config());

    let config = _env.client_config("Test-WIFI-TD", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// Extended Key ID SAE connection - the AP selects a
/// pairwise key id and the client installs the PTK RX-then-TX.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_ext_key_id() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ext_key_id_ap_config());

    let mut config = _env.client_config("Test-WIFI-EKID", Some("12345678"));
    config.networks[0].ext_key_id = true;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_sae_ocv_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ocv_ap_config());

    let mut config = _env.client_config("Test-WIFI-OCV", Some("12345678"));
    config.networks[0].set_ocv(true);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_sae_beacon_protection_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_beacon_prot_ap_config());

    let config = _env.client_config("Test-WIFI-BEACON-PROT", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

#[rstest]
#[tokio::test]
async fn wifi_client_multi_network_connect() {
    init_logger();
    require_root();
    // Radios + netns up, but NO AP yet: the client must run its
    // background scan on its own while no AP is on air.
    let mut env = WifiTestEnv::provision();

    // Only `Test-WIFI` will exist on air; the decoy listed first must
    // not shadow it. One scan probes both SSIDs.
    let mut config = WifiConfig::new(TEST_NIC);
    config
        .add_network("Ghost-Delayed-Network", Some("wrong-password"))
        .add_network("Delayed-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");

    // First cycle: scan triggered. The empty result then hands the
    // periodic scanning to the firmware when PNO is available, or arms
    // the host-side retry backoff otherwise.
    assert_eq!(
        run_bounded(
            &mut client,
            std::time::Duration::from_secs(20),
            "initial empty scan",
        )
        .await
        .expect("scan triggered")
        .state,
        WifiState::Scanning
    );
    if client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .caps
        .sched_scan_supported
    {
        assert_eq!(
            run_bounded(
                &mut client,
                std::time::Duration::from_secs(20),
                "scheduled scan",
            )
            .await
            .expect("sched scan")
            .state,
            WifiState::SchedScanWait
        );
    } else {
        let err = run_bounded(
            &mut client,
            std::time::Duration::from_secs(20),
            "empty scan retry",
        )
        .await
        .expect_err("empty scan");
        assert_eq!(err.kind, ErrorKind::SsidNotFound);
        assert_eq!(
            client.ifaces.values_mut().next().unwrap().state,
            WifiState::Failed
        );
        assert_eq!(
            client
                .ifaces
                .values_mut()
                .next()
                .unwrap()
                .scan
                .scan_retry_interval,
            RETRY_BACKOFF_INIT_SEC
        );
    }

    // Bring the AP up late: the background scan picks it up on a later
    // cycle and connects with the right passphrase.
    let mut late_config = sae_ap_config();
    late_config.radios[0].bss[0].ssid = "Delayed-WIFI".to_string();
    env.start_apd(&mut late_config);
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(client.current_ssid(TEST_NIC), Some("Delayed-WIFI"));
    shutdown_client(&mut client).await;
}

/// end-to-end: with PMF (ieee80211w=2) the AP sends an SA Query
/// request - a protected action frame - to the STA. mac80211 only lets
/// it through when shuli installed the IGTK from 4-way Message 3 (the
/// kernel's SA Query responder answers it), and the AP disassociates a
/// STA that gives no answer. Surviving the SA Query therefore proves
/// the IGTK reached the kernel.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_pmf_sa_query() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));

    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!("SA_QUERY {sta_mac}"));

    // the AP disassociates a STA that does not answer the SA Query
    // within ~2s (response timeout + retries). Keep the client pumping
    // events for longer than that; the connection must survive.
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let step = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(iface_state)) => {
                assert!(
                    matches!(
                        iface_state.state,
                        WifiState::ConnectedWithoutOffloadRekey
                            | WifiState::ConnectedWithOffloadRekey
                    ),
                    "SA Query broke the connection: {:?}",
                    iface_state.state
                );
            }
            Ok(Err(e)) => panic!("client error during SA Query: {e}"),
            Err(_) => {} // 500 ms without an event: still connected
        }
    }
    assert!(matches!(
        client.ifaces.values_mut().next().unwrap().state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// WPA2-PSK with optional PMF (MFPC). The AP has ieee80211w=1, so
/// the MFPC-bit RSNE negotiates PMF and the 4-way Message 3 carries an
/// IGTK KDE; the connection must complete through PORT_AUTHORIZED.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_psk_pmf_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(pmf_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// WPA2-PSK with required PMF (MFPR). The connection must install the
/// IGTK and only complete through `PORT_AUTHORIZED`.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_psk_pmf_required_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(pmf_required_psk_ap_config());

    let config =
        _env.client_config("Test-WIFI-PSK-PMF-REQUIRED", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

async fn exercise_wpa2_rekey(group_rekey: u32, ptk_rekey: u32, counter: &str) {
    let _env = WifiTestEnv::setup_ap(rekey_ap_config(group_rekey, ptk_rekey));
    let config = _env.client_config("Test-WIFI-Rekey", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    run_until_ap_count(&mut client, counter, 1).await;
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// The AP rotates GTK/IGTK on its timer, sends Group Message 1, validates
/// Message 2, and keeps the encrypted data path alive.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_group_rekey() {
    init_logger();
    require_root();
    exercise_wpa2_rekey(2, 0, "group_rekeys").await;
}

/// The AP starts a fresh 4-way handshake on its PTK timer and keeps the
/// live link authorized after installing the replacement PTK.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_ptk_rekey() {
    init_logger();
    require_root();
    exercise_wpa2_rekey(0, 2, "ptk_rekeys").await;
}

/// A WPA2-PSK BSS without a global passphrase authenticates the station
/// with the PMK selected from `wpa_psk_file` by its MAC address.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_per_station_psk_file() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(psk_file_ap_config());

    let config = _env.client_config("Test-WIFI-PSK-File", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
    let _ = std::fs::remove_file(test_path("wpa_psk_file"));
}

/// WPA2-PSK (AKM 00-0F-AC:2) full 4-way handshake against shuli-apd
/// without PMF - the classic WPA2 setup. Mirrors the SAE connect test and
/// additionally pushes traffic over the encrypted data path: with the STA
/// and AP on the same 192.0.2.0/24, an ICMP echo must round-trip through
/// the installed PTK/GTK.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_psk_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));

    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// Adding a wifi-phy to a running client must not disturb the
/// already-connected interface, and the dynamically added interface
/// must be driven by the shared client (dynamic event routing).
#[rstest]
#[tokio::test]
async fn wifi_client_add_iface_keeps_existing_connection() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap_with_radios(base_psk_ap_config(), 3);

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    // A second wifi-phy is handed to the running client.
    sh_ok(&format!("ip link set {TEST_NIC2} up"));
    let config2 =
        _env.client_config_for(TEST_NIC2, "Test-WIFI-PSK", Some("12345678"));
    client.add_iface(config2).await.expect("add_iface");

    // The existing interface is still associated with the kernel: the
    // new interface must not have triggered a disconnect/reconnect.
    {
        let iface = client.ifaces.get_mut(TEST_NIC).expect("first iface");
        assert!(
            iface.core.nl.is_associated().await.expect("query"),
            "adding an interface must not disconnect the connected one"
        );
    }

    // The added interface is now driven by the client until connected.
    let mut connected2 = false;
    for _ in 0..30 {
        let step = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(iface_state)) => {
                if iface_state.iface_name == TEST_NIC2
                    && matches!(
                        iface_state.state,
                        WifiState::ConnectedWithoutOffloadRekey
                            | WifiState::ConnectedWithOffloadRekey
                    )
                {
                    connected2 = true;
                    break;
                }
            }
            Ok(Err(e)) => {
                panic!("client error while connecting the added iface: {e}")
            }
            Err(_) => panic!("client.run() made no progress within 20 s"),
        }
    }
    assert!(connected2, "the added interface never reached connected");
    {
        let iface = client.ifaces.get_mut(TEST_NIC).expect("first iface");
        assert!(
            iface.core.nl.is_associated().await.expect("query"),
            "the first interface must stay associated while the second \
             connects"
        );
    }

    // Removing the added interface disconnects only that one.
    client.remove_iface(TEST_NIC2).await.expect("remove_iface");
    let out = std::process::Command::new("iw")
        .args(["dev", TEST_NIC2, "link"])
        .output()
        .expect("iw dev link");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains("Connected to"),
        "remove_iface must disconnect the removed interface: {text}"
    );
    let iface = client.ifaces.get_mut(TEST_NIC).expect("first iface");
    assert!(
        iface.core.nl.is_associated().await.expect("query"),
        "removing one interface must not disconnect the others"
    );

    shutdown_client(&mut client).await;
}

/// The public manager owns persistent workers. Dropping a subscription
/// waiter must not stop either interface's state machine, and both
/// interfaces must make progress independently.
#[rstest]
#[tokio::test]
async fn wifi_manager_runs_two_interfaces_without_run_polling() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap_with_radios(base_psk_ap_config(), 3);

    let config1 = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let config2 =
        _env.client_config_for(TEST_NIC2, "Test-WIFI-PSK", Some("12345678"));

    sh_ok(&format!("ip link set {TEST_NIC2} up"));
    let manager = WifiManager::start(vec![config1, config2])
        .await
        .expect("manager start");
    let iface1 = manager.interface(TEST_NIC).expect("first interface");
    let iface2 = manager.interface(TEST_NIC2).expect("second interface");
    let mut subscription = manager.subscribe();
    assert_eq!(subscription.initial().len(), 2);

    // Repeatedly abandoning the event waiter models an application that
    // uses timeouts or races subscriptions against other work.
    for _ in 0..3 {
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(25),
            subscription.recv(),
        )
        .await;
    }

    let (state1, state2) = tokio::join!(
        wait_manager_connected(&iface1, std::time::Duration::from_secs(30)),
        wait_manager_connected(&iface2, std::time::Duration::from_secs(30)),
    );
    assert_eq!(state1.name.as_ref(), TEST_NIC);
    assert_eq!(state2.name.as_ref(), TEST_NIC2);
    assert_ne!(state1.id, state2.id);
    assert_eq!(
        state1.current_link.as_ref().map(|link| link.ssid.as_str()),
        Some("Test-WIFI-PSK")
    );
    assert_eq!(
        state2.current_link.as_ref().map(|link| link.ssid.as_str()),
        Some("Test-WIFI-PSK")
    );

    shutdown_manager(&manager).await;
    let mut saw_shutdown = false;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(event) = subscription.recv().await {
            if matches!(
                event.as_deref(),
                Ok(crate::WifiSubscriptionEvent::ClientShutdown)
            ) {
                saw_shutdown = true;
                break;
            }
        }
    })
    .await
    .expect("subscription did not report client shutdown");
    assert!(saw_shutdown, "subscription did not report client shutdown");
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            subscription.recv()
        )
        .await
        .expect("shutdown subscription remained open")
        .is_none()
    );
}

/// Shutdown tears down the link before the worker exits. The worker must not
/// publish the pre-shutdown `Connected` snapshot after that teardown: event
/// subscribers should observe only the interface removal and client shutdown.
#[rstest]
#[tokio::test]
async fn wifi_manager_shutdown_does_not_publish_stale_connected_state() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let manager = WifiManager::start(vec![config]).await.expect("manager");
    let iface = manager.interface(TEST_NIC).expect("interface");
    let iface_id = iface.id();
    let mut events = manager.subscribe();
    wait_manager_connected(&iface, std::time::Duration::from_secs(30)).await;

    // Drain connection-time notifications. Only events emitted after this
    // point can be attributed to shutdown.
    let _ =
        tokio::time::timeout(std::time::Duration::from_millis(100), async {
            while events.recv().await.is_some() {}
        })
        .await;

    shutdown_manager(&manager).await;

    let stale_connected =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stale_connected = false;
            while let Some(event) = events.recv().await {
                match event.expect("subscription lag").as_ref() {
                    crate::WifiSubscriptionEvent::StateChanged { state }
                        if state.id == iface_id
                            && state.link == LinkStatus::Connected =>
                    {
                        stale_connected = true;
                    }
                    crate::WifiSubscriptionEvent::ClientShutdown => break,
                    _ => {}
                }
            }
            stale_connected
        })
        .await
        .expect("shutdown events timed out");

    assert!(
        !stale_connected,
        "shutdown published a stale Connected state after the link was torn \
         down"
    );
    assert_eq!(iface.current_state().link, LinkStatus::Unavailable);
}

#[rstest]
#[tokio::test]
async fn wifi_manager_remove_and_readd_interface_uses_new_identity() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap_with_radios(base_psk_ap_config(), 3);

    let config1 = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let config2 =
        _env.client_config_for(TEST_NIC2, "Test-WIFI-PSK", Some("12345678"));

    let manager = WifiManager::start(vec![config1]).await.expect("manager");
    let first = manager.interface(TEST_NIC).expect("first interface");
    wait_manager_connected(&first, std::time::Duration::from_secs(30)).await;

    let second = manager
        .add_interface(config2.clone())
        .await
        .expect("add second interface");
    let second_id = second.id();
    wait_manager_connected(&second, std::time::Duration::from_secs(30)).await;

    manager
        .remove_interface(second_id)
        .await
        .expect("remove second interface");
    assert!(manager.interface(TEST_NIC2).is_none());
    assert_eq!(second.current_state().link, LinkStatus::Unavailable);
    assert_eq!(first.current_state().link, LinkStatus::Connected);

    let replacement = manager
        .add_interface(config2)
        .await
        .expect("re-add second interface");
    assert_ne!(replacement.id(), second_id);
    wait_manager_connected(&replacement, std::time::Duration::from_secs(30))
        .await;
    assert_eq!(first.current_state().link, LinkStatus::Connected);

    shutdown_manager(&manager).await;
}

/// Control commands travel through the same safe event path as kernel
/// frames. Updating the desired networks while the worker is connected
/// must not race or cancel the state machine.
#[rstest]
#[tokio::test]
async fn wifi_manager_set_networks_restarts_without_cancelling_worker() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let networks = config.networks.clone();
    let manager = WifiManager::start(vec![config])
        .await
        .expect("manager start");
    let iface = manager.interface(TEST_NIC).expect("interface");
    wait_manager_connected(&iface, std::time::Duration::from_secs(30)).await;

    let revision = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        iface.set_networks(Vec::new()),
    )
    .await
    .expect("clearing networks timed out")
    .expect("clear networks");
    assert_eq!(revision, 1);
    let mut state = iface.state();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let current = state.borrow_and_update().clone();
            if current.config_revision == 1
                && current.link == LinkStatus::Disconnected
            {
                break;
            }
            state.changed().await.expect("state channel closed");
        }
    })
    .await
    .expect("interface did not disconnect after clearing networks");

    let revision = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        iface.set_networks(networks),
    )
    .await
    .expect("restoring networks timed out")
    .expect("restore networks");
    assert_eq!(revision, 2);
    wait_manager_connected(&iface, std::time::Duration::from_secs(30)).await;

    shutdown_manager(&manager).await;
}

/// A wrong WPA2-PSK passphrase must surface as an explicit
/// `ErrorKind::WrongPassword` (either from the Message 3 MIC check or
/// from the AP disconnecting the initial 4-way handshake).
#[rstest]
#[tokio::test]
async fn wifi_client_wrong_wpa2_password_raises_error() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("wrong-password"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let err = run_until_connected(&mut client, 20)
        .await
        .expect_err("wrong WPA2-PSK password must raise an error");
    assert_eq!(err.kind, crate::ErrorKind::WrongPassword);
    assert!(
        err.to_string().contains("wrong password"),
        "unexpected error: {err}"
    );
    shutdown_client(&mut client).await;
}

/// WPA2-PSK-SHA256 (AKM 00-0F-AC:6) full 4-way handshake
/// against shuli-apd, with the encrypted data path exercised end-to-end
/// (KDV 3 + AES-CMAC MIC + KDF-Hash-Length PTK must be correct for
/// traffic to flow).
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_psk_sha256_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sha256_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK-SHA256", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .bss_info
            .security,
        crate::SecurityType::Wpa2PskSha256,
        "scan must classify the AP as WPA2-PSK-SHA256"
    );

    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// WPA2-Enterprise (802.1X / EAP-TLS, AKM 1) full flow:
/// open-system auth, association, EAP identity + TLS over the control
/// port, MSK -> PMK, 4-way handshake, and the encrypted data path.
#[cfg(feature = "enterprise")]
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_eap_connect() {
    init_logger();
    require_root();

    // write_test_certs places the CA/server/client PEMs and the EAP
    // user file the AP's internal EAP-TLS server reads.
    write_test_certs();
    let cert_dir = test_path("certs").display().to_string();

    let _env = WifiTestEnv::setup_ap(wpa2_eap_ap_config());

    let mut config = _env.client_config("Test-WIFI-EAP", None);
    let mut eap = crate::EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(format!("{cert_dir}/ca.pem").into());
    eap.client_cert = Some(format!("{cert_dir}/client.pem").into());
    eap.client_key = Some(format!("{cert_dir}/client.key").into());
    eap.server_name = Some("eap-tls.test".to_string());
    config.networks[0].eap = Some(eap);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .bss_info
            .security,
        crate::SecurityType::Wpa2Ent,
        "scan must classify the AP as WPA2-Enterprise"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .eap_pmk
            .is_some(),
        "EAP-Success must have produced the PMK from the MSK"
    );

    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// WPA3-Enterprise baseline (802.1X-SHA256, AKM 5) with
/// mandatory PMF.  EAP-TLS + 4-way must complete, the IGTK must be
/// installed (an SA Query is answered by the kernel and the
/// connection survives), and traffic must flow.
#[cfg(feature = "enterprise")]
#[rstest]
#[tokio::test]
async fn wifi_client_wpa3_eap_connect() {
    init_logger();
    require_root();

    write_test_certs();
    let _env = WifiTestEnv::setup_ap(wpa3_eap_ap_config());

    let mut config = _env.client_config("Test-WIFI-EAP3", None);
    let mut eap = crate::EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(test_path("certs/ca.pem"));
    eap.client_cert = Some(test_path("certs/client.pem"));
    eap.client_key = Some(test_path("certs/client.key"));
    eap.server_name = Some("eap-tls.test".to_string());
    config.networks[0].eap = Some(eap);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .bss_info
            .security,
        crate::SecurityType::Wpa2EntSha256,
        "scan must classify the AP as 802.1X-SHA256 / WPA3-Enterprise"
    );

    // Mandatory PMF: the kernel must have the IGTK installed to
    // answer the AP's protected SA Query (same check as the SAE PMF
    // test); the AP disassociates a STA that does not respond.
    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!("SA_QUERY {sta_mac}"));
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(4);
    while tokio::time::Instant::now() < deadline {
        let step = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(iface_state)) => {
                assert!(
                    matches!(
                        iface_state.state,
                        WifiState::ConnectedWithoutOffloadRekey
                            | WifiState::ConnectedWithOffloadRekey
                    ),
                    "SA Query broke the connection: {:?}",
                    iface_state.state
                );
            }
            Ok(Err(e)) => panic!("client error during SA Query: {e}"),
            Err(_) => {} // 500 ms without an event: still connected
        }
    }
    assert!(matches!(
        client.ifaces.values_mut().next().unwrap().state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// An expired AP-side PMKSA must reject the stale client PMKID so the
/// client falls back to a full SAE exchange.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_pmksa_expiry_forces_full_sae() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(pmksa_lifetime_ap_config(2));

    let config =
        _env.client_config("Test-WIFI-PMKSA-LIFETIME", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    run_until_ap_count(&mut client, "pmksa_entries", 1).await;
    run_until_pmksa_expiry(&mut client).await;
    drain_pending_events(&mut client).await;

    let sta_mac = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!("DISASSOCIATE {sta_mac} reason=4"));
    run_until_connected(&mut client, 40)
        .await
        .expect("reconnect after PMKSA expiry");
    assert!(
        client.ifaces.values().next().unwrap().auth.method.is_some(),
        "the expired PMKID must trigger a full SAE exchange"
    );
    run_until_ap_count(&mut client, "pmksa_misses", 1).await;
    shutdown_client(&mut client).await;
}

/// WPA2-PSK OKC: after learning the PMK on one BSS, a BTM-driven full
/// reconnection to another BSS of the same ESS carries the derived
/// target PMKID and skips the global passphrase path.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_okc_roam() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(okc_ap_config());
    sh_ok(&format!(
        "ip netns exec {TEST_NS} ip addr add {OKC_SECONDARY_AP_IP}/24 dev \
         {AP_NIC}_2"
    ));

    let mut config = _env.client_config("Test-WIFI-OKC", Some("12345678"));
    config.networks[0].hints.known_bss =
        vec![KnownBss::new(OKC_PRIMARY_BSSID, 2412)];
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_connected(&mut client, 20).await.expect("connect");
    let start_bssid =
        client.ifaces.values().next().unwrap().link.bss_info.bssid;
    drain_pending_events(&mut client).await;
    let target = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .roam
        .last_scan_candidates
        .iter()
        .map(|(bss, _)| bss)
        .find(|bss| bss.bssid != start_bssid)
        .expect("two BSSes in scan results")
        .bssid;
    let target_text = target
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    let sta_mac = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!(
        "BSS_TM_REQ {sta_mac} pref=1 neighbor={target_text},0,81,1,7"
    ));
    run_until_connected(&mut client, 40)
        .await
        .expect("OKC roam");
    assert_eq!(
        client.ifaces.values().next().unwrap().link.bss_info.bssid,
        target
    );
    run_until_ap_count(&mut client, "okc_hits", 1).await;
    let (host_ip, target_ip) = if target == OKC_SECONDARY_BSSID {
        (OKC_SECONDARY_HOST_IP, OKC_SECONDARY_AP_IP)
    } else {
        assert_eq!(target, OKC_PRIMARY_BSSID);
        (OKC_PRIMARY_HOST_IP, AP_IP)
    };
    ping_via(TEST_NIC, host_ip, target_ip);
    shutdown_client(&mut client).await;
}

/// After the first SAE connection the PMKSA is cached. When the AP
/// disconnects the STA, the client must reconnect without a new SAE
/// exchange: the association carries the cached PMKID and the AP runs
/// the 4-way handshake directly with the cached PMK.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_pmksa_reconnect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    // First connection: full SAE exchange, PMKSA cached afterwards.
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_some(),
        "first connect must run full SAE"
    );
    let cached_bssid =
        client.ifaces.values().next().unwrap().link.bss_info.bssid;
    let security = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .link
        .bss_info
        .security;
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .pmksa_cache
            .lookup("Test-WIFI", cached_bssid, security)
            .is_some(),
        "PMKSA must be cached after the first connection"
    );

    // Drain the trailing events of the first connection (e.g. the
    // control-port TX status) so the disconnect below is seen cleanly.
    drain_pending_events(&mut client).await;

    // Force an AP-initiated disconnect; the retry loop must reconnect
    // through the cached PMKID.
    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    // A recoverable AP-reported reason (4, disassoc due to inactivity)
    // must take wpa_supplicant's same-BSS fast path: re-authenticate
    // directly with the cached PMKID, without scanning.
    ap_cli(&format!("DISASSOCIATE {sta_mac} reason=4"));

    // Disconnect event -> Failed -> direct re-authentication to the
    // same BSS -> PMKSA-cached association. A scan would mean the
    // same-BSS fast path did not run.
    let started = std::time::Instant::now();
    let (state, saw_scan) = run_until_connected_recording_scan(&mut client, 40)
        .await
        .expect("reconnect");
    assert!(
        !saw_scan,
        "a recoverable AP disconnect must retry the same BSS, not scan"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "fast reconnect took {:?}",
        started.elapsed()
    );
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    // No SAE auth state means no commit/confirm exchange happened on
    // the reconnect - the AP accepted the PMKID.
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_none(),
        "reconnect must skip SAE when the PMKSA cache hits"
    );
    shutdown_client(&mut client).await;
}

/// FT-SAE caches its PMKSA under the FT-SAE AKM. A same-BSS reconnect
/// must hit that cache instead of falling back to a full SAE exchange.
#[rstest]
#[tokio::test]
async fn wifi_client_ft_sae_pmksa_reconnect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(ft_sae_ap_config(SaePwe::H2e));

    let mut config = _env.client_config("Test-WIFI-FT", Some("12345678"));
    config.networks[0].bssid = Some([0x02, 0, 0, 0, 1, 0]);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_some(),
        "first connect must run full SAE"
    );
    drain_pending_events(&mut client).await;

    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!("DISASSOCIATE {sta_mac} reason=4"));
    run_until_connected(&mut client, 40)
        .await
        .expect("reconnect");
    run_until_ap_count(&mut client, "pmksa_hits", 1).await;
    shutdown_client(&mut client).await;
}

/// Repro for the early-Message-1 race: the AP sends 4-way Message 1
/// immediately after its (re)association response, but the nl80211
/// control port still rejects EAPOL with -ENOTCONN until cfg80211 has
/// processed that response. Answering the Message 1 eagerly failed the
/// attempt and, on a PMKID reconnect, dropped a valid PMKSA. It must be
/// buffered until the association-success event.
#[rstest]
#[tokio::test]
async fn wifi_client_early_msg1_is_buffered_until_association() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    // Start a fresh attempt without an association: the kernel is not
    // connected, so a Message 2 sent now returns -ENOTCONN.
    {
        let iface = client.ifaces.values_mut().next().unwrap();
        iface.core.nl.disconnect().await.expect("disconnect");
        iface.send_out_auth_request().await.expect("start auth");
        iface.state = WifiState::Authenticating;
        assert!(!iface.link.assoc_done);
    }

    // The AP's Message 1 races ahead of the association-success event.
    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0088, // ACK | Pairwise, KDV 0 (AKM-defined for SAE)
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .handle_event(
            wl_nl80211::Nl80211Event::ControlPortFrame(
                wl_nl80211::Ieee80211EapolFrame::parse(&msg1)
                    .expect("parse EAPOL-Key frame"),
            ),
            Default::default(),
        )
        .await;

    let iface = client.ifaces.values_mut().next().unwrap();
    assert_eq!(
        iface.state,
        WifiState::Authenticating,
        "an early Message 1 must not fail the attempt"
    );
    assert!(
        iface.link.pending_msg1.is_some(),
        "the early Message 1 must be buffered"
    );
    assert!(
        iface.link.fourway.is_none(),
        "no 4-way state may be built before the association result"
    );
    shutdown_client(&mut client).await;
}

/// A PMKID the AP no longer knows must not blacklist the BSS or repeat
/// the same cached-PMKID attempt: the client drops the stale entry and
/// reconnects with full SAE right away. the AP answers the PMKID
/// association with `WLAN_STATUS_INVALID_PMKID` (a failure (Re)Association
/// Response); APs that deauthenticate the station with reason 9
/// (`STA_REQ_ASSOC_WITHOUT_AUTH`) take the same fallback.
#[rstest]
#[tokio::test]
async fn wifi_client_sae_pmksa_rejected_falls_back_to_sae() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let bssid = client.ifaces.values().next().unwrap().link.bss_info.bssid;
    let security = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .link
        .bss_info
        .security;
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .pmksa_cache
            .lookup("Test-WIFI", bssid, security)
            .is_some(),
        "PMKSA must be cached after the first connection"
    );

    // Drain the trailing events of the first connection (e.g. the
    // control-port TX status) so the disconnect below is seen cleanly.
    drain_pending_events(&mut client).await;

    // The AP forgets the PMKSA; the next PMKID-based association is
    // rejected with WLAN_STATUS_INVALID_PMKID.
    ap_cli("PMKSA_FLUSH");

    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!("DISASSOCIATE {sta_mac} reason=4"));

    // Rejection -> drop the stale PMKSA -> full SAE -> connected. The
    // old behaviour waited out the 15 s attempt timeout, retried the
    // same PMKID and blacklisted the healthy BSS on the way.
    let started = std::time::Instant::now();
    let state = run_until_connected(&mut client, 40)
        .await
        .expect("reconnect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_some(),
        "the rejected PMKID must fall back to a full SAE exchange"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "PMKSA rejection recovery took {:?}",
        started.elapsed()
    );
    assert!(
        !client
            .ifaces
            .values()
            .next()
            .unwrap()
            .bssid_ignore
            .is_ignored(&bssid),
        "a stale PMKSA rejection must not blacklist the healthy BSS"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .pmksa_cache
            .lookup("Test-WIFI", bssid, security)
            .is_some(),
        "the full SAE fallback must cache a fresh PMKSA"
    );
    shutdown_client(&mut client).await;
}

/// An MLME authentication timeout makes mac80211 remove the BSS from
/// cfg80211's scan cache. Retrying full authentication immediately would
/// fail with `-ENOENT`, so the client must first drop the stale PMKSA and
/// rescan to re-discover the BSS.
#[rstest]
#[tokio::test]
async fn wifi_client_pmksa_auth_timeout_rescans_before_full_auth() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let bssid = client.ifaces.values().next().unwrap().link.bss_info.bssid;
    let security = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .link
        .bss_info
        .security;
    drain_pending_events(&mut client).await;

    {
        let iface = client.ifaces.values_mut().next().unwrap();
        iface.core.nl.disconnect().await.expect("disconnect");
        iface.state = WifiState::Authenticating;
        let entry = iface
            .pmksa_cache
            .lookup("Test-WIFI", bssid, security)
            .expect("cached PMKSA");
        iface.link.pmksa_in_use = Some(entry);

        assert!(
            !iface.retry_with_next_bss().await.expect("retry"),
            "a PMKSA timeout must rescan instead of authenticating immediately"
        );
        assert_eq!(iface.state, WifiState::Failed);
        assert_eq!(iface.fast_reconnect, Some(FastReconnect::ScanNow));
        assert!(iface.link.pmksa_in_use.is_none());
        assert!(
            iface
                .pmksa_cache
                .lookup("Test-WIFI", bssid, security)
                .is_none(),
            "the timed-out PMKSA must be invalidated"
        );
        assert!(
            !iface.bssid_ignore.is_ignored(&bssid),
            "an MLME timeout alone must not blacklist the BSS"
        );
    }

    let started = std::time::Instant::now();
    let state = run_until_connected(&mut client, 20)
        .await
        .expect("reconnect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(8),
        "PMKSA timeout recovery took {:?}",
        started.elapsed()
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .pmksa_cache
            .lookup("Test-WIFI", bssid, security)
            .is_some(),
        "full SAE after the rescan must cache a fresh PMKSA"
    );
    shutdown_client(&mut client).await;
}

/// exit criterion 3: after the first WPA2-PSK connection the PMKSA
/// is cached. When the AP disconnects the STA, the client must
/// reconnect through the cached PMK: `psk_pmk` stays `None` on the
/// cache-hit path (PBKDF2 is skipped), unlike the first connection
/// which derives it from the passphrase.
#[rstest]
#[tokio::test]
async fn wifi_client_wpa2_psk_pmksa_reconnect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    // First connection: PMK derived via PBKDF2, then cached.
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .psk_pmk
            .is_some(),
        "first connect must derive the PSK PMK"
    );
    let cached_bssid =
        client.ifaces.values().next().unwrap().link.bss_info.bssid;
    let security = client
        .ifaces
        .values()
        .next()
        .unwrap()
        .link
        .bss_info
        .security;
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .pmksa_cache
            .lookup("Test-WIFI-PSK", cached_bssid, security)
            .is_some(),
        "PMKSA must be cached after the first connection"
    );

    // Drain the trailing events of the first connection so the
    // disconnect below is seen cleanly.
    drain_pending_events(&mut client).await;

    // Force an AP-initiated disconnect; the retry loop must reconnect
    // through the cached PMKID.
    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    // A non-recoverable AP-reported reason (1, unspecified) must take
    // the scan path: look for an alternative BSS or configured SSID.
    ap_cli(&format!("DISASSOCIATE {sta_mac} reason=1"));

    // Disconnect event -> immediate scan (for an alternative BSS/SSID)
    // -> PMKSA-cached association. The old 10 s scan-retry backoff would
    // push this past the 8 s bound below.
    let started = std::time::Instant::now();
    let (state, saw_scan) = run_until_connected_recording_scan(&mut client, 40)
        .await
        .expect("reconnect");
    assert!(
        saw_scan,
        "reconnect after a disconnect must scan for a replacement BSS or SSID"
    );
    assert!(
        // A full wildcard scan can take ~12 s on mac80211_hwsim before
        // the PMKSA-cached association starts. Keep the bound below a
        // scan plus the 10 s retry backoff.
        started.elapsed() < std::time::Duration::from_secs(20),
        "fast reconnect took {:?}",
        started.elapsed()
    );
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    // Cache hit: PBKDF2 was skipped, so the PSK PMK was never derived
    // for the reconnect (the 4-way runs with the cached PMK).
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .psk_pmk
            .is_none(),
        "reconnect must use the cached PMKSA instead of re-deriving the PMK"
    );
    shutdown_client(&mut client).await;
}

/// An AP disconnect that arrives after a successful association but
/// before the 4-way handshake starts must abort the attempt and retry.
/// Previously it was classified as a stale event (the state machine is
/// still `Authenticating` for the whole SAE + association + handshake
/// flow), so the client waited for a handshake that could never arrive.
#[rstest]
#[tokio::test]
async fn wifi_client_ap_disconnect_after_association_retries() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::provision();

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let iface = client.ifaces.values_mut().next().unwrap();
    iface.state = WifiState::Authenticating;
    iface.link.assoc_done = true;
    iface
        .handle_ap_disconnect(
            Some(Ieee80211ReasonCode::PrevAuthNotValid),
            Some(true),
        )
        .await;
    assert_eq!(iface.state, WifiState::Failed);
    assert_eq!(iface.fast_reconnect, Some(FastReconnect::ScanNow));
    shutdown_client(&mut client).await;
}

/// A stalled 4-way handshake must still time out when a PNO session
/// armed before the link was lost keeps delivering scan results. Those
/// events are not authentication progress and must not re-arm the
/// authentication timeout, otherwise the attempt hangs forever (the
/// original report needed `systemctl restart nipart`).
#[rstest]
#[tokio::test]
async fn wifi_client_stalled_handshake_times_out_despite_pno_results() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::provision();

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");

    // Reproduce the vulnerable window: the association succeeded, and
    // the client is waiting for a 4-way handshake the AP will never
    // start.
    let event_tx = {
        let iface = client.ifaces.values_mut().next().unwrap();
        iface.state = WifiState::Authenticating;
        iface.link.assoc_done = true;
        iface.event_tx.clone()
    };

    // Deliver a PNO result every 2 s, like the scheduled scan that was
    // armed before the link was lost. Without the fix these keep
    // re-arming the 15 s authentication timeout, so the attempt never
    // fails within the test window.
    let injector = tokio::spawn(async move {
        for _ in 0..10 {
            let msg = map_to_rawgenlmsg(NetlinkMessage::from(
                GenlMessage::from_payload(Nl80211Message::new(
                    Nl80211Command::SchedScanResults,
                    Vec::new(),
                )),
            ));
            if !event_tx.kernel(msg) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        }
    });

    let started = std::time::Instant::now();
    let state =
        tokio::time::timeout(std::time::Duration::from_secs(25), client.run())
            .await
            .expect("a stalled handshake must time out instead of hanging")
            .expect("run");
    injector.abort();
    assert!(
        matches!(
            state.state,
            WifiState::Failed | WifiState::FailedAuthentication
        ),
        "stalled attempt must fail, got {:?}",
        state.state
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(20),
        "stalled attempt took {:?}",
        started.elapsed()
    );
    shutdown_client(&mut client).await;
}

/// A temporary association rejection (status 30) must retry the same
/// BSS after the AP's SA Query comeback interval instead of blacklisting
/// the healthy AP and waiting out a full scan. This is the rejection
/// mac80211 reports to userspace when it cannot use the AP's comeback
/// element itself (the report's second AssocResp had no usable one).
#[rstest]
#[tokio::test]
async fn wifi_client_transient_assoc_reject_retries_same_bss() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    let (event_tx, bssid) = {
        let iface = client.ifaces.values_mut().next().unwrap();
        iface.state = WifiState::Authenticating;
        iface.link.assoc_done = false;
        iface.roam.cqm = CqmState::Unavailable;
        (iface.event_tx.clone(), iface.link.bss_info.bssid)
    };

    // A Timeout Interval element of a non-comeback type: present, but
    // unusable as an association comeback interval (this is how the
    // rejection reaches userspace).
    let mut ies = vec![56, 5, 1];
    ies.extend_from_slice(&1000u32.to_le_bytes());

    // The kernel reports the same association response twice: the
    // ASSOCIATE event and the trailing CONNECT result.
    let associate = map_to_rawgenlmsg(NetlinkMessage::from(
        GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::Associate,
            vec![
                Nl80211Attr::StatusCode(
                    Ieee80211StatusCode::AssocRejectedTemporarily,
                ),
                Nl80211Attr::Ie(ies.clone()),
            ],
        )),
    ));
    assert!(event_tx.kernel(associate), "inject ASSOCIATE");
    let connect = map_to_rawgenlmsg(NetlinkMessage::from(
        GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::Connect,
            vec![
                Nl80211Attr::StatusCode(
                    Ieee80211StatusCode::AssocRejectedTemporarily,
                ),
                Nl80211Attr::RespIe(ies),
            ],
        )),
    ));
    assert!(event_tx.kernel(connect), "inject CONNECT");

    // The ASSOCIATE result arms a same-BSS retry; it must not blacklist
    // the BSS or start a scan.
    let failed = run_bounded(
        &mut client,
        std::time::Duration::from_secs(5),
        "associate rejection",
    )
    .await
    .expect("associate rejection");
    assert_eq!(failed.state, WifiState::Failed);
    {
        let iface = client.ifaces.values_mut().next().unwrap();
        assert_eq!(iface.fast_reconnect, Some(FastReconnect::SameBss));
        assert_eq!(
            iface.assoc_comeback_delay,
            Some(std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS))
        );
        assert_eq!(iface.assoc_comeback_retries, 1);
        assert!(
            !iface.bssid_ignore.is_ignored(&bssid),
            "a temporary rejection must not blacklist the BSS"
        );
        assert!(!iface.scan.retry_scan);
        assert_eq!(iface.roam.cqm, CqmState::Untried);
    }

    // The duplicate CONNECT failure is consumed by the comeback wait
    // without scheduling a second retry; then the client moves on to
    // the same-BSS fast reconnect.
    let started = std::time::Instant::now();
    let next = run_bounded(
        &mut client,
        std::time::Duration::from_secs(4),
        "comeback wait",
    )
    .await
    .expect("comeback wait");
    assert_eq!(next.state, WifiState::Init);
    assert!(
        started.elapsed()
            >= std::time::Duration::from_millis(
                ASSOC_COMEBACK_FALLBACK_MS - 200
            ),
        "comeback wait ended too early: {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(4),
        "comeback wait took {:?}",
        started.elapsed()
    );
    let iface = client.ifaces.values_mut().next().unwrap();
    assert_eq!(
        iface.assoc_comeback_retries, 1,
        "the duplicate CONNECT failure must not schedule another retry"
    );
    assert_eq!(iface.link.pending_connect_failures, 0);
    assert!(!iface.bssid_ignore.is_ignored(&bssid));
    // Model a stale armed state from the lost association. Starting the
    // direct same-BSS authentication must reset it for the new link.
    iface.roam.cqm = CqmState::Armed;

    // The wait leads straight into the same-BSS retry, not a scan.
    let retry = run_bounded(
        &mut client,
        std::time::Duration::from_secs(5),
        "same-BSS retry",
    )
    .await
    .expect("same-BSS retry");
    assert_eq!(retry.state, WifiState::Authenticating);
    let iface = client.ifaces.values_mut().next().unwrap();
    assert_eq!(iface.link.bss_info.bssid, bssid);
    assert_eq!(iface.roam.cqm, CqmState::Untried);
    shutdown_client(&mut client).await;
}

/// A temporary association rejection (status 30) while a cached PMKID is
/// in use is the AP's MFP SA Query, not a stale PMKSA. Dropping the PMKID
/// and running a full SAE exchange raced the still-live SA Query and ended
/// in a kernel-association timeout, which blacklisted the healthy AP.
#[rstest]
#[tokio::test]
async fn wifi_client_transient_assoc_reject_keeps_the_pmksa() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let config = _env.client_config("Test-WIFI", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    // The kernel reports the same association response twice: the
    // ASSOCIATE event and the trailing CONNECT result.
    let associate = map_to_rawgenlmsg(NetlinkMessage::from(
        GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::Associate,
            vec![Nl80211Attr::StatusCode(
                Ieee80211StatusCode::AssocRejectedTemporarily,
            )],
        )),
    ));
    let connect = map_to_rawgenlmsg(NetlinkMessage::from(
        GenlMessage::from_payload(Nl80211Message::new(
            Nl80211Command::Connect,
            vec![Nl80211Attr::StatusCode(
                Ieee80211StatusCode::AssocRejectedTemporarily,
            )],
        )),
    ));

    let iface = client.ifaces.values_mut().next().unwrap();
    assert_eq!(iface.link.bss_info.security, SecurityType::Sae);
    iface.state = WifiState::Authenticating;
    iface.link.assoc_done = false;
    iface.link.pmksa_in_use = Some(PmksaEntry::new(
        iface.link.network.ssid.clone(),
        iface.link.bss_info.bssid,
        iface.link.bss_info.security,
        [0x11; 16],
        [0x22; 32],
        MicAlg::AesCmac,
    ));
    let bssid = iface.link.bss_info.bssid;

    let generation = iface.attempt_generation.current();
    iface
        .handle_wifi_event(WifiEvent::Kernel {
            message: associate,
            generation,
        })
        .await;
    iface
        .handle_wifi_event(WifiEvent::Kernel {
            message: connect,
            generation,
        })
        .await;

    assert_eq!(iface.state, WifiState::Failed);
    assert!(
        iface.link.pmksa_in_use.is_some(),
        "status 30 must not be treated as a stale PMKSA"
    );
    assert_eq!(iface.fast_reconnect, Some(FastReconnect::SameBss));
    assert_eq!(
        iface.assoc_comeback_delay,
        Some(std::time::Duration::from_millis(ASSOC_COMEBACK_FALLBACK_MS))
    );
    assert_eq!(iface.assoc_comeback_retries, 1);
    assert!(!iface.bssid_ignore.is_ignored(&bssid));
    assert_eq!(iface.link.pending_connect_failures, 0);
    shutdown_client(&mut client).await;
}

/// wpa_supplicant falls back to a full scan when the direct
/// reconnection to the same BSS fails. Force that: the AP disassociates
/// the STA with a recoverable reason (4) and is then disabled, so the
/// same-BSS re-authentication cannot complete and the retry loop must
/// start a scan instead of waiting out the scan-retry backoff.
#[rstest]
#[tokio::test]
async fn wifi_client_same_bss_retry_falls_back_to_scan() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    // Recoverable AP-initiated disconnect, then take the AP off the air
    // before the client processes the event: the direct same-BSS
    // re-authentication has to fail.
    ap_cli(&format!("DISASSOCIATE {sta_mac} reason=4"));
    ap_cli("DISABLE");

    let mut saw_auth = false;
    let mut saw_scan = false;
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while tokio::time::Instant::now() < deadline && !saw_scan {
        let step = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(iface_state)) => match iface_state.state {
                WifiState::Authenticating => saw_auth = true,
                WifiState::Scanning => saw_scan = true,
                _ => {}
            },
            Ok(Err(e)) => panic!("client error during fallback: {e}"),
            Err(_) => panic!("client made no progress during fallback"),
        }
    }
    assert!(
        saw_auth,
        "the same-BSS fast path must have been attempted before the scan"
    );
    assert!(
        saw_scan,
        "a failed same-BSS retry must fall back to an immediate scan"
    );
    shutdown_client(&mut client).await;
}

/// When a connection attempt fails and the target ESS has no untried
/// BSS left, the client must not wait out the scan-retry backoff: it
/// scans every channel immediately and connects to the next best
/// configured SSID.
#[rstest]
#[tokio::test]
async fn wifi_client_exhausted_ssid_scans_for_next_ssid_immediately() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(two_ssid_ap_config());

    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    _env.add_network(&mut config, "Test-WIFI-OTHER", Some("12345678"));
    config.networks[0].set_preferred(true);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client.current_ssid(TEST_NIC),
        Some("Test-WIFI-PSK"),
        "the preferred SSID must win the initial selection"
    );
    drain_pending_events(&mut client).await;

    // Simulate the state right after the only BSS of the preferred SSID
    // rejected the connection attempt: the kernel association is gone,
    // the state machine is in Authenticating, and no untried BSS of the
    // SSID is left.
    {
        let iface = client.ifaces.values_mut().next().unwrap();
        // The failed attempt already cleaned up the kernel association
        // (`retry_with_next_bss()` disconnects before authenticating);
        // a scan while still associated is much slower than the one the
        // failover runs.
        iface.core.nl.disconnect().await.expect("disconnect");
        iface.state = WifiState::Authenticating;
        let started = std::time::Instant::now();
        assert!(
            !iface.retry_with_next_bss().await.expect("retry"),
            "another BSS of the ESS does not exist; the fallback scan must \
             start"
        );
        assert_eq!(
            iface.state,
            WifiState::Scanning,
            "an exhausted ESS must trigger an immediate scan, not a backoff"
        );
        assert!(iface.scan.retry_scan);
        assert!(!iface.scan.hint_scan, "the fallback must be a full scan");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "the fallback scan must start immediately"
        );
    }

    // Drive the scan to completion: the ignored preferred BSS must be
    // skipped and the other configured SSID selected without waiting
    // out the 10 s scan-retry backoff.
    let started = std::time::Instant::now();
    let state = run_until_connected(&mut client, 20)
        .await
        .expect("failover");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        // The scan itself can take ~12 s on mac80211_hwsim; the bound
        // still catches an additional 10 s retry backoff.
        started.elapsed() < std::time::Duration::from_secs(20),
        "the failover took {:?}; it must not wait the 10 s retry backoff",
        started.elapsed()
    );
    assert_eq!(
        client.current_ssid(TEST_NIC),
        Some("Test-WIFI-OTHER"),
        "the next best configured SSID must be selected"
    );
    shutdown_client(&mut client).await;
}

/// `NetworkConfig::set_bssid` pins the network to one AP: with two
/// BSSes of the same SSID on air, the client must connect to the pinned
/// one even though the strongest-signal / BSSID ordering would pick the
/// other.
#[rstest]
#[tokio::test]
async fn wifi_client_bssid_pin_connects_to_the_pinned_bss() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(same_ssid_two_bss_ap_config());

    let pinned_bssid = [0x02, 0x00, 0x00, 0x00, 0x01, 0x00];
    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    config.networks[0].set_bssid(Some(pinned_bssid));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client.current_bssid(TEST_NIC),
        Some(pinned_bssid),
        "the client must connect to the pinned BSS, not the other BSS of the \
         same SSID"
    );
    shutdown_client(&mut client).await;
}

/// A BSSID pin is a hard constraint: when the pinned BSS is not on air,
/// the client must not fall back to another BSS of the same SSID, even
/// though both are visible and joinable.
#[rstest]
#[tokio::test]
async fn wifi_client_bssid_pin_does_not_fail_over_to_another_bss() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(same_ssid_two_bss_ap_config());

    let absent_bssid = [0x02, 0x00, 0x00, 0x00, 0x03, 0x99];
    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    config.networks[0].set_bssid(Some(absent_bssid));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    run_until_scan_started(&mut client, 3).await;

    // Run the scan-result selection directly: both BSSes of the SSID
    // are visible, but neither matches the pin, so no candidate may be
    // selected - the connection attempt fails instead of failing over.
    let iface = client.ifaces.get_mut(TEST_NIC).expect("iface");
    iface.wait_scan_finish().await;
    let err = iface
        .process_scan_results()
        .await
        .expect_err("no BSS matches the pinned BSSID");
    assert_eq!(err.kind, ErrorKind::SsidNotFound, "unexpected error: {err}");
    assert_eq!(
        iface.link.bss_info.bssid, [0x00; 6],
        "no BSS may have been selected for a pinned network"
    );
    shutdown_client(&mut client).await;
}

/// When the immediate fallback scan finds no joinable BSS either (the
/// only configured SSID is the one that just failed, and it is off the
/// air), the client must resume the normal retry-backoff cadence: end
/// in `Failed`, not surface a scan error and not hand over to the
/// firmware scheduled scan.
#[rstest]
#[tokio::test]
async fn wifi_client_exhausted_ssid_fallback_scan_keeps_retry_backoff() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    // Every AP goes off the air.
    ap_cli("DISABLE");

    // Simulate the state right after the only BSS of the configured
    // SSID rejected the connection attempt: the kernel association is
    // gone, the state machine is in Authenticating, and no untried BSS
    // of the SSID is left.
    {
        let iface = client.ifaces.values_mut().next().unwrap();
        iface.core.nl.disconnect().await.expect("disconnect");
        iface.state = WifiState::Authenticating;
        assert!(!iface.retry_with_next_bss().await.expect("retry"));
        assert_eq!(iface.state, WifiState::Scanning);
        assert!(iface.scan.retry_scan);
    }

    // The fallback scan finds nothing joinable: the client must settle
    // into `Failed` (backoff) instead of surfacing an error.
    let step =
        tokio::time::timeout(std::time::Duration::from_secs(30), client.run())
            .await
            .expect("fallback scan must finish")
            .expect("fallback scan must not error");
    assert_eq!(
        step.state,
        WifiState::Failed,
        "a fruitless fallback scan must resume the retry backoff"
    );
    let iface = client.ifaces.values().next().unwrap();
    assert!(
        !iface.scan.retry_scan,
        "the retry-scan flag must not leak into the next attempt"
    );
    shutdown_client(&mut client).await;
}

/// A system-resume notification must cancel a pending retry backoff and
/// re-check the link even when no disconnect event reached the client.
#[rstest]
#[tokio::test]
async fn wifi_client_resume_cancels_retry_backoff() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    let config = _env.client_config("Test-WIFI-NOPASS", None);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    {
        let iface = client.ifaces.values_mut().next().unwrap();
        assert!(
            iface.core.nl.is_associated().await.expect("query"),
            "connected interface must report associated"
        );
        // Simulate a resume where the disconnect event never reached
        // the client: it is left in Failed with the long scan-retry
        // backoff.
        iface.fast_reconnect = None;
        iface.scan.scan_retry_interval = 300;
        iface.state = WifiState::Failed;
    }

    let started = std::time::Instant::now();
    client.notify_resume();
    let step =
        tokio::time::timeout(std::time::Duration::from_secs(2), client.run())
            .await
            .expect("resume must cancel the 300 s retry backoff")
            .expect("resume run");
    assert!(
        matches!(
            step.state,
            WifiState::Init | WifiState::Scanning | WifiState::Authenticating
        ),
        "resume must leave the Failed state immediately, got {:?}",
        step.state
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    shutdown_client(&mut client).await;
}

/// FT key holder configuration shared by both BSSes of the test ESS.
fn ft_config() -> FtConfig {
    FtConfig {
        mobility_domain: Some("a1b2".to_string()),
        r0_key_lifetime: Some(10000),
        pmk_r1_push: true,
        r0kh: vec![
            R0khEntry {
                bssid: "02:00:00:00:01:00".to_string(),
                nas_id: "ap1".to_string(),
                key: "000102030405060708090a0b0c0d0e0f\
                      000102030405060708090a0b0c0d0e0f"
                    .to_string(),
            },
            R0khEntry {
                bssid: "02:00:00:00:03:00".to_string(),
                nas_id: "ap2".to_string(),
                key: "000102030405060708090a0b0c0d0e0f\
                      000102030405060708090a0b0c0d0e0f"
                    .to_string(),
            },
        ],
        r1kh: vec![
            R1khEntry {
                bssid: "02:00:00:00:01:00".to_string(),
                key: "000102030405060708090a0b0c0d0e0f\
                      000102030405060708090a0b0c0d0e0f"
                    .to_string(),
            },
            R1khEntry {
                bssid: "02:00:00:00:03:00".to_string(),
                key: "000102030405060708090a0b0c0d0e0f\
                      000102030405060708090a0b0c0d0e0f"
                    .to_string(),
            },
        ],
    }
}

/// Two-BSS FT-SAE topology on a single radio: both BSSes share the
/// SSID and mobility domain.  `sae_pwe` selects the AP-side PWE mode:
/// H2E for the H2E tests, HnP-only for the HnP FT roam test.
fn ft_sae_ap_config(sae_pwe: SaePwe) -> ApConfig {
    let mut security = sae_security();
    security.mode = SecurityMode::FtSae;
    security.sae_pwe = sae_pwe;
    security.ft = Some(ft_config());
    let mut primary = BssConfig::new("Test-WIFI-FT");
    primary.nas_identifier = Some("ap1".to_string());
    primary.security = security.clone();
    let mut secondary = BssConfig::new("Test-WIFI-FT");
    secondary.bssid = Some([0x02, 0x00, 0x00, 0x00, 0x03, 0x00]);
    secondary.nas_identifier = Some("ap2".to_string());
    secondary.security = security;
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![primary, secondary],
            ..Default::default()
        }],
    }
}

/// Same topology with FT-PSK (WPA2, optional PMF, BTM/11k enabled).
fn ft_psk_ap_config() -> ApConfig {
    let mut security = SecurityConfig {
        mode: SecurityMode::FtPsk,
        passphrase: Some("12345678".to_string()),
        pmf: Pmf::Optional,
        ..Default::default()
    };
    security.ft = Some(ft_config());
    let mut primary = BssConfig::new("Test-WIFI-FT")
        .with_bss_transition()
        .with_rrm_neighbor_report();
    primary.nas_identifier = Some("ap1".to_string());
    primary.security = security.clone();
    let mut secondary = BssConfig::new("Test-WIFI-FT")
        .with_bss_transition()
        .with_rrm_neighbor_report();
    secondary.bssid = Some([0x02, 0x00, 0x00, 0x00, 0x03, 0x00]);
    secondary.nas_identifier = Some("ap2".to_string());
    secondary.security = security;
    ApConfig {
        control_socket: None,
        radios: vec![RadioConfig {
            interface: Some(AP_NIC.to_string()),
            channel: 1,
            hw_mode: "g".to_string(),
            band: Default::default(),
            bss: vec![primary, secondary],
            ..Default::default()
        }],
    }
}

fn ft_psk_signal_ap_config() -> ApConfig {
    let mut config = ft_psk_ap_config();
    let secondary = config.radios[0].bss.pop().expect("FT-PSK secondary BSS");
    let primary = config.radios[0].clone();
    let channel = primary.channel;
    let hw_mode = primary.hw_mode.clone();
    let band = primary.band;
    config.radios = vec![
        primary,
        RadioConfig {
            interface: Some(AP_NIC2.to_string()),
            channel,
            hw_mode,
            band,
            bss: vec![secondary],
            ..Default::default()
        },
    ];
    config
}

fn ft_psk_file_ap_config() -> ApConfig {
    let path = test_path("ft_psk_file");
    std::fs::write(&path, format!("{HWSIM0_PERM_MAC} 12345678\n"))
        .expect("write FT-PSK file");
    let mut config = ft_psk_ap_config();
    for bss in &mut config.radios[0].bss {
        bss.security.passphrase = None;
        bss.security.wpa_psk_file = Some(path.clone());
    }
    config
}

/// FT-PSK must select the PMK-R0 input from the per-station PSK file.
#[rstest]
#[tokio::test]
async fn wifi_client_ft_psk_per_station_psk_file() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(ft_psk_file_ap_config());

    let mut config = _env.client_config("Test-WIFI-FT", Some("12345678"));
    config.networks[0].bssid = Some([0x02, 0, 0, 0, 1, 0]);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        client.ifaces.values().next().unwrap().link.ft.is_some(),
        "FT context expected with a file-backed PSK"
    );
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
    let _ = std::fs::remove_file(test_path("ft_psk_file"));
}

/// connect to a two-BSS FT-SAE ESS, then let a BSS Transition
/// Management Request steer the client to the other BSS - an
/// over-the-air Fast BSS Transition, no new SAE exchange.
#[rstest]
#[tokio::test]
async fn wifi_client_ft_sae_btm_roam() {
    ft_sae_btm_roam_with(2, "wifi_client_ft_sae_btm_roam").await;
}

/// Same BTM roam on an FT-SAE ESS configured with hunting-and-pecking
/// only (`sae_pwe=0`, no SAE-H2E RSNXE in beacons). Mirrors the
/// SweatHome5G topology from the roam failure: the FT Reassociation
/// Request must not carry the H2E RSNXE when the SAE exchange used HnP.
#[rstest]
#[tokio::test]
async fn wifi_client_ft_sae_hnp_btm_roam() {
    ft_sae_btm_roam_with(0, "wifi_client_ft_sae_hnp_btm_roam").await;
}

async fn ft_sae_btm_roam_with(sae_pwe: u8, _test_name: &str) {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(ft_sae_ap_config(if sae_pwe == 0 {
        SaePwe::Hnp
    } else {
        SaePwe::H2e
    }));

    let config = _env.client_config("Test-WIFI-FT", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    // Initial connection: full SAE (FT-SAE), FT context established.
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_some(),
        "first connect must run full SAE"
    );
    assert!(
        client.ifaces.values_mut().next().unwrap().link.ft.is_some(),
        "FT context expected after connecting"
    );
    let start_bssid = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .link
        .bss_info
        .bssid;

    drain_pending_events(&mut client).await;

    // The roam target is the other BSS of the ESS.
    let target = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .roam
        .last_scan_candidates
        .iter()
        .map(|(bss, _)| bss)
        .find(|bss| bss.bssid != start_bssid)
        .expect("two BSSes in scan results")
        .clone();
    let target_bssid_str = target
        .bssid
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");

    // BTM Request with a preferred candidate list pointing at the
    // target BSS (Neighbor Report entry), issued on the BSS the STA is
    // currently associated with.
    let sta_mac = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .mac
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":");
    ap_cli(&format!(
        "BSS_TM_REQ {sta_mac} pref=1 neighbor={target_bssid_str},0,81,1,10"
    ));

    // BTM accept + FT authentication + reassociation + key install.
    let state = run_until_connected(&mut client, 20).await.expect("roam");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .bss_info
            .bssid,
        target.bssid,
        "the roam must land on the BTM candidate BSS"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_none(),
        "an FT roam must not run a new SAE exchange"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .roam
            .ft_roam
            .is_none(),
        "the FT roam must be complete"
    );

    // Stability: no BTM is outstanding, so the client must stay on the
    // target BSS (the roam cooldown suppresses immediate re-roaming).
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        let step = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.run(),
        )
        .await;
        if let Ok(Err(e)) = step {
            panic!("client error after the BTM roam: {e}");
        }
        assert_eq!(
            client
                .ifaces
                .values_mut()
                .next()
                .unwrap()
                .link
                .bss_info
                .bssid,
            target.bssid,
            "the client must stay on the BTM candidate BSS"
        );
    }
    shutdown_client(&mut client).await;
}

/// Regression test for the SweatHome5G failure: an FT-SAE reconnect must
/// not reuse the previous connection's FT context. The AP sent 4-way
/// Message 1 before the association response event, shuli answered with a
/// Message 2 built from the stale PMK-R1, the AP retransmitted Message 1
/// (replay 2..4) and never sent Message 3 - ending in "authentication
/// timed out". An early Message 1 must be buffered until the new
/// association response establishes the fresh FT context.
#[rstest]
#[tokio::test]
async fn wifi_client_ft_sae_reconnect_buffers_early_msg1() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(ft_sae_ap_config(SaePwe::H2e));

    let config = _env.client_config("Test-WIFI-FT", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        client.ifaces.values_mut().next().unwrap().link.ft.is_some(),
        "FT context expected after connecting"
    );
    drain_pending_events(&mut client).await;

    // Begin a reconnect attempt like the retry loop does: tear down the
    // kernel association, then start a fresh authentication. This resets
    // the per-attempt 4-way state, but the previous FT context (PMK-R1
    // derived from the old SAE PMK) must not survive into the new attempt.
    client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .core
        .nl
        .disconnect()
        .await
        .expect("disconnect before reconnect");
    client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .send_out_auth_request()
        .await
        .expect("start reconnect authentication");
    assert!(
        client.ifaces.values_mut().next().unwrap().link.ft.is_none(),
        "stale FT context must be cleared when a new attempt starts"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .fourway
            .is_none(),
        "4-way state must be reset"
    );

    // The AP's first EAPOL-Key (Message 1, ANonce) arrives before the
    // association response event, as seen against SweatHome5G. With no FT
    // context yet, it must be buffered - never answered with a Message 2
    // carrying the old PMKR1Name.
    let msg1 = Ieee80211EapolKeyFrame::build(
        0x0088, // ACK | Pairwise, KDV 0 (AKM-defined for FT-SAE)
        16,
        1,
        &[0x55u8; 32],
        &[0u8; 16],
        &[0u8; 8],
        &[0u8; 8],
        &[0u8; 16],
        b"",
    );
    client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .handle_event(
            wl_nl80211::Nl80211Event::ControlPortFrame(
                wl_nl80211::Ieee80211EapolFrame::parse(&msg1)
                    .expect("parse EAPOL-Key frame"),
            ),
            Default::default(),
        )
        .await;

    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .pending_msg1
            .is_some(),
        "early Message 1 must be buffered until the new FT context exists"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .fourway
            .is_none(),
        "no 4-way state may be built from a stale FT context"
    );
    shutdown_client(&mut client).await;
}

/// with a roam threshold configured, a weak signal triggers a scan
/// and the client FT-roams to the stronger/other BSS of the ESS on its
/// own (no BTM Request involved). The threshold is set high so hwsim's
/// fixed signal always qualifies.
#[rstest]
#[tokio::test]
async fn wifi_client_ft_psk_signal_roam() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_two_ap(ft_psk_signal_ap_config());

    let mut config = _env.client_config("Test-WIFI-FT", Some("12345678"));
    // hwsim reports a fixed (weak) signal; any threshold above it starts
    // the roam engine.
    config.networks[0].roaming_threshold = -10;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let start_bssid = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .link
        .bss_info
        .bssid;

    let target = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .roam
        .last_scan_candidates
        .iter()
        .map(|(bss, _)| bss)
        .find(|bss| bss.bssid != start_bssid)
        .expect("two BSSes in scan results")
        .clone();

    wait_for_bssid_scan(
        TEST_NIC,
        target.freq_mhz,
        target.bssid,
        std::time::Duration::from_secs(5),
    );
    drain_pending_events(&mut client).await;

    // Signal check interval is 5 s; give the roam engine a few rounds.
    // `run()` may remain parked on the connected watch after a successful
    // roam, so use bounded slices and inspect the resulting state.
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let step = tokio::time::timeout(
            remaining.min(std::time::Duration::from_secs(10)),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("client error during signal roam: {e}"),
            Err(_) => {
                let iface = client.ifaces.values_mut().next().unwrap();
                if iface.link.bss_info.bssid == target.bssid {
                    break;
                }
                panic!(
                    "signal roam made no progress within 10 s: target \
                     {:02x?}, current {:02x?}, state {:?}, scan_count={}, \
                     neighbor_reports={}",
                    target.bssid,
                    iface.link.bss_info.bssid,
                    iface.state,
                    iface.roam.roam_scan_count,
                    iface.roam.neighbor_report_responses,
                )
            }
        }
        if client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .link
            .bss_info
            .bssid
            == target.bssid
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "signal-triggered FT roam did not happen in time (still on \
             {:02x?})",
            client.ifaces.values().next().unwrap().link.bss_info.bssid
        );
    }
    assert!(matches!(
        client.ifaces.values_mut().next().unwrap().state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .auth
            .method
            .is_none(),
        "an FT roam must not run a new PSK/4-way full authentication"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .roam
            .neighbor_report_responses
            > 0,
        "the signal roam must actively request and receive an 802.11k \
         neighbor report before the quick scan"
    );

    // Stability: the signal is still "weak", but the roam cooldown must
    // keep the client on the target BSS instead of roaming right back.
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(6);
    while tokio::time::Instant::now() < deadline {
        let step = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            client.run(),
        )
        .await;
        if let Ok(Err(e)) = step {
            panic!("client error after the signal roam: {e}");
        }
        assert_eq!(
            client
                .ifaces
                .values_mut()
                .next()
                .unwrap()
                .link
                .bss_info
                .bssid,
            target.bssid,
            "the roam cooldown must keep the client on the target BSS"
        );
    }
    shutdown_client(&mut client).await;
}

/// regression: a signal-triggered roam scan that finds no better BSS
/// must keep the client connected on the current BSS. Previously the
/// "staying" path left the state machine in `Scanning`, so the next
/// `run()` iteration fell through into a fresh authentication to the AP
/// the client was already connected to - which the kernel rejects with
/// -EALREADY ("Operation already in progress"), and the client spun in a
/// scan -> select -> SAE -> EALREADY retry loop forever. `run()` must not
/// surface the transient `Scanning` state (nor a repeated `Connected`) for
/// these scans at all.
#[rstest]
#[tokio::test]
async fn wifi_client_roam_scan_stays_connected() {
    init_logger();
    require_root();
    // Single-BSS AP: a roam scan can never find a better candidate, so it
    // must decide to stay.
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    // hwsim reports a fixed (weak) signal; any threshold above it starts
    // the roam engine.
    config.networks[0].roaming_threshold = -10;
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    let start_bssid = client
        .ifaces
        .values_mut()
        .next()
        .unwrap()
        .link
        .bss_info
        .bssid;
    let start_ssid = client
        .current_ssid(TEST_NIC)
        .expect("connected")
        .to_string();

    drain_pending_events(&mut client).await;

    // Let the roam engine run several signal-check rounds. With no better
    // BSS on air the roam scan must "stay" and the client must return to
    // connected on the same BSS - never fall through into a fresh
    // authentication to the AP it is already on.
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(18);
    loop {
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let step = tokio::time::timeout(
            remaining.min(std::time::Duration::from_secs(15)),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(WifiIfaceState {
                state: WifiState::Scanning,
                ..
            })) => {
                panic!("roam scans must not surface Scanning to run() callers")
            }
            Ok(Ok(iface_state))
                if matches!(
                    iface_state.state,
                    WifiState::ConnectedWithoutOffloadRekey
                        | WifiState::ConnectedWithOffloadRekey
                ) =>
            {
                panic!(
                    "a roam scan that stays must not re-emit Connected (got \
                     {:?})",
                    iface_state.state
                );
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                panic!("client error while roam scan stays connected: {e}")
            }
            Err(_) => {} // 15 s without a state change
        }
        assert!(
            client.ifaces.values_mut().next().unwrap().state
                == WifiState::Scanning
                || matches!(
                    client.ifaces.values_mut().next().unwrap().state,
                    WifiState::ConnectedWithoutOffloadRekey
                        | WifiState::ConnectedWithOffloadRekey
                ),
            "client must stay connected after a roam scan that finds no \
             better BSS, got state {:?}",
            client.ifaces.values_mut().next().unwrap().state
        );
        assert_eq!(
            client
                .ifaces
                .values_mut()
                .next()
                .unwrap()
                .link
                .bss_info
                .bssid,
            start_bssid,
            "the client must stay on its current BSS"
        );
        assert_eq!(
            client.current_ssid(TEST_NIC),
            Some(start_ssid.as_str()),
            "the client must stay on its current network"
        );
        assert!(
            client
                .ifaces
                .values_mut()
                .next()
                .unwrap()
                .auth
                .method
                .is_none(),
            "no new authentication may start while the roam scan stays"
        );
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        // Give the roam engine time to run its 5 s signal check and the
        // resulting scan, then keep polling.
        tokio::time::sleep(remaining.min(std::time::Duration::from_secs(6)))
            .await;
    }
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .roam
            .roam_scan_count
            > 0,
        "the weak-signal roam engine must have run at least one scan"
    );
    assert!(
        client
            .ifaces
            .values_mut()
            .next()
            .unwrap()
            .roam
            .neighbor_report_responses
            > 0,
        "the roam engine must actively request and receive an 802.11k \
         neighbor report before the quick scan"
    );
    shutdown_client(&mut client).await;
}

/// An AP-initiated disconnect that lands while a roam scan is in flight
/// must not be dropped as stale. The link the scan was meant to preserve
/// is gone, so the client abandons the roam and recovers through the
/// normal immediate scan for a replacement BSS/SSID.
#[rstest]
#[tokio::test]
async fn wifi_client_disconnect_during_roam_scan_reconnects() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    drain_pending_events(&mut client).await;

    // Put the interface into the state the roam engine holds while its
    // scan is in flight (the scan itself is covered by the roam tests),
    // then feed the AP-initiated disconnect the kernel would report.
    {
        let iface = client.ifaces.values_mut().next().unwrap();
        iface.roam.roam_scan = true;
        iface.roam.pre_roam_state =
            Some(WifiState::ConnectedWithoutOffloadRekey);
        iface.state = WifiState::Scanning;
        iface.handle_ap_disconnect(None, None).await;
        assert_eq!(
            iface.state,
            WifiState::Failed,
            "a disconnect during a roam scan must start recovery"
        );
        assert_eq!(
            iface.fast_reconnect,
            Some(FastReconnect::ScanNow),
            "recovery must scan for a replacement BSS or SSID"
        );
        assert!(
            !iface.roam.roam_scan && iface.roam.pre_roam_state.is_none(),
            "the roam scan and its stale pre-roam state must be abandoned"
        );
    }

    // The recovery path must run a scan and reconnect on the same BSS.
    let (state, saw_scan) = run_until_connected_recording_scan(&mut client, 40)
        .await
        .expect("reconnect");
    assert!(
        saw_scan,
        "reconnect after a disconnect must scan for a replacement BSS or SSID"
    );
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// Custom 3-radio environment for the cross-SSID roam test: one STA radio
/// plus two AP radios on separate phys (so each AP can report a different
/// signal via the hwsim `rx_rssi` debugfs knob), served by one
/// `shuli-apd` in the test netns. [`Drop`] tears everything down.
struct TwoApEnv {
    child: Option<Child>,
    socket: PathBuf,
    config: PathBuf,
    scan_frequencies_mhz: Vec<u32>,
    original_country: Option<String>,
}

impl TwoApEnv {
    /// Reset the shared 3-radio fixture, move the two AP phys into the netns,
    /// start one AP daemon with a BSS on each radio.
    fn provision() -> (Self, String, String) {
        Self::provision_inner(false)
    }

    /// Same topology with the second AP open (no WPA2).
    fn provision_with_open_ap2() -> (Self, String, String) {
        Self::provision_inner(true)
    }

    fn provision_inner(open_ap2: bool) -> (Self, String, String) {
        let fixture = hwsim_fixture();
        fixture.prepare(AuxMode::Ap);
        let (phy1, _) = wait_for_phy_by_mac(HWSIM1_PERM_MAC);
        let (phy2, _) = wait_for_phy_by_mac(HWSIM2_PERM_MAC);

        // Make AP2 weaker before the daemon starts so the client's very
        // first scan deterministically prefers AP1.
        sh_ok(&format!(
            "ip netns exec {TEST_NS} iw phy phy{phy2} set txpower fixed 0"
        ));

        let ap1 = psk_bss("Test-WIFI-A", None).with_bss_transition();
        let ap2 = if open_ap2 {
            BssConfig::new("Test-WIFI-B").with_bss_transition()
        } else {
            psk_bss("Test-WIFI-B", None).with_bss_transition()
        };
        let socket = test_path("apd2.sock");
        let config_path = test_path("apd2.yml");
        let _ = std::fs::remove_file(&socket);
        let config = ApConfig {
            control_socket: Some(socket.clone()),
            radios: vec![
                RadioConfig {
                    interface: Some(AP_NIC.to_string()),
                    channel: 1,
                    hw_mode: "g".to_string(),
                    band: Default::default(),
                    bss: vec![ap1],
                    ..Default::default()
                },
                RadioConfig {
                    interface: Some(AP_NIC2.to_string()),
                    channel: 1,
                    hw_mode: "g".to_string(),
                    band: Default::default(),
                    bss: vec![ap2],
                    ..Default::default()
                },
            ],
        };
        std::fs::write(&config_path, config.to_yaml().unwrap())
            .expect("write two-AP config");
        let bin = apd_bin();
        let log = std::fs::File::create(test_path("apd2.log")).unwrap();
        let stderr = log.try_clone().unwrap();
        let mut command = Command::new("ip");
        command
            .args([
                "netns",
                "exec",
                TEST_NS.as_str(),
                bin.to_str().unwrap(),
                config_path.to_str().unwrap(),
            ])
            .env("RUST_LOG", apd_log_filter())
            .stdout(Stdio::from(log))
            .stderr(Stdio::from(stderr));
        let child = command.spawn().expect("spawn two-AP shuli-apd");
        let mut env = TwoApEnv {
            child: Some(child),
            socket,
            config: config_path,
            scan_frequencies_mhz: Vec::new(),
            original_country: fixture.original_country.clone(),
        };
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut ready = false;
        while std::time::Instant::now() < deadline {
            if control_request(&env.socket, "status").is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(ready, "two-AP shuli-apd did not start");
        wait_for_log_timeout(
            &test_path("apd2.log"),
            &["SSID Test-WIFI-A", "SSID Test-WIFI-B"],
            std::time::Duration::from_secs(10),
        );
        for interface in [AP_NIC, AP_NIC2] {
            let frequency =
                link_frequency_mhz(Some(TEST_NS.as_str()), interface)
                    .unwrap_or_else(|| panic!("{interface} has no frequency"));
            let bssid = link_mac(Some(TEST_NS.as_str()), interface)
                .and_then(|mac| parse_mac(&mac))
                .unwrap_or_else(|| panic!("{interface} has no BSSID"));
            env.scan_frequencies_mhz.push(frequency);
            wait_for_bssid_scan(
                TEST_NIC,
                frequency,
                bssid,
                std::time::Duration::from_secs(10),
            );
        }
        env.scan_frequencies_mhz.sort_unstable();
        env.scan_frequencies_mhz.dedup();
        (env, phy1, phy2)
    }

    fn client_config(&self, ssid: &str, password: Option<&str>) -> WifiConfig {
        let mut config = WifiConfig::new(TEST_NIC);
        config.add_network(ssid, password);
        self.hint_scan_frequencies(&mut config);
        config
    }

    fn add_network(
        &self,
        config: &mut WifiConfig,
        ssid: &str,
        password: Option<&str>,
    ) {
        config.add_network(ssid, password);
        self.hint_scan_frequencies(config);
    }

    fn hint_scan_frequencies(&self, config: &mut WifiConfig) {
        if self.scan_frequencies_mhz.is_empty() {
            return;
        }
        for network in &mut config.networks {
            if network.hints.frequencies_mhz.is_empty() {
                network.hints.frequencies_mhz =
                    self.scan_frequencies_mhz.clone();
            }
        }
    }

    /// Set the transmit power (mBm) of a given AP radio. The hwsim
    /// measured signal is the fixed `rx_rssi` (-50 dBm) plus this tx
    /// power, so it slides between -50 dBm (0 mBm) and -30 dBm (20 dBm).
    fn set_ap_txpower(phy: &str, mbm: i32) {
        sh_ok(&format!(
            "ip netns exec {TEST_NS} iw phy phy{phy} set txpower fixed {mbm}"
        ));
        std::thread::sleep(std::time::Duration::from_millis(500));
    }
}

impl Drop for TwoApEnv {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.child {
            stop_child(child);
        }
        let _ = std::fs::remove_file(&self.socket);
        let _ = std::fs::remove_file(&self.config);
        hwsim_fixture().cleanup(AuxMode::Ap);
        restore_host_regulatory_country(self.original_country.as_deref());
    }
}

/// Two WPA2-PSK APs with different SSIDs, both advertising BSS
/// Transition (802.11v) so signal-triggered roaming applies. AP1
/// ("Test-WIFI-A") starts with the default signal; AP2 ("Test-WIFI-B")
/// is set weaker so the client connects to AP1 first.
/// a roam scan that finds the connected BSS below the critical
/// threshold must switch to a well-signalled BSS of a *different*
/// configured SSID, even though that terminates the current session.
/// The client starts on AP1 (Test-WIFI-A); AP1's signal is then dropped
/// below the critical threshold and AP2 (Test-WIFI-B) is strengthened, so
/// the next roam engine run must move the client across SSIDs.
#[rstest]
#[tokio::test]
async fn wifi_client_cross_ssid_critical_switch() {
    init_logger();
    require_root();
    let (_env, ap1_phy, ap2_phy) = TwoApEnv::provision();
    // AP2 weaker than AP1 (default -30 dBm) so the initial connection
    // lands on AP1.
    TwoApEnv::set_ap_txpower(&ap2_phy, 0);

    let mut config = _env.client_config("Test-WIFI-A", Some("12345678"));
    _env.add_network(&mut config, "Test-WIFI-B", Some("12345678"));
    for network in &mut config.networks {
        // hwsim signals slide between -50 dBm (0 mBm) and -30 dBm
        // (20 dBm) as the tx power changes: tune the roam thresholds so
        // AP1 (initially -30) is healthy, AP2 (-50) is not yet good, and
        // a critical AP1 (-50) triggers the SSID switch to a good AP2
        // (-30).
        network.roaming_threshold = -40;
        network.switch_ssid_lower_than_dbm = -45;
    }
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client.current_ssid(TEST_NIC),
        Some("Test-WIFI-A"),
        "the client must connect to the stronger AP1 first"
    );

    drain_pending_events(&mut client).await;

    // Drop AP1 below the critical threshold and strengthen AP2; the
    // roam engine (CQM event) must then switch SSIDs to AP2.
    TwoApEnv::set_ap_txpower(&ap1_phy, 0);
    TwoApEnv::set_ap_txpower(&ap2_phy, 20000);

    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        let step = tokio::time::timeout(
            remaining.min(std::time::Duration::from_secs(30)),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => panic!("client error during cross-SSID roam: {e}"),
            Err(_) => panic!("cross-SSID roam made no progress within 30 s"),
        }
        if client.current_ssid(TEST_NIC) == Some("Test-WIFI-B")
            && matches!(
                client.ifaces.values_mut().next().unwrap().state,
                WifiState::ConnectedWithoutOffloadRekey
                    | WifiState::ConnectedWithOffloadRekey
            )
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "cross-SSID switch did not happen in time (still on {} at bssid \
             {:02x?})",
            client.current_ssid(TEST_NIC).unwrap_or("(none)"),
            client.ifaces.values().next().unwrap().link.bss_info.bssid
        );
    }
    assert!(matches!(
        client.ifaces.values_mut().next().unwrap().state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client.current_ssid(TEST_NIC),
        Some("Test-WIFI-B"),
        "the client must land on the other configured SSID"
    );
    shutdown_client(&mut client).await;
}

/// Regression for the cross-SSID critical roam downgrade: a saved SSID
/// with credentials must not switch to an open BSS just because it has
/// the right SSID and stronger signal.
#[rstest]
#[tokio::test]
async fn wifi_client_cross_ssid_critical_switch_rejects_open_downgrade() {
    init_logger();
    require_root();
    let (_env, ap1_phy, ap2_phy) = TwoApEnv::provision_with_open_ap2();
    TwoApEnv::set_ap_txpower(&ap2_phy, 0);

    let mut config = _env.client_config("Test-WIFI-A", Some("12345678"));
    _env.add_network(&mut config, "Test-WIFI-B", Some("12345678"));
    for network in &mut config.networks {
        network.roaming_threshold = -40;
        network.switch_ssid_lower_than_dbm = -45;
    }
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    assert_eq!(
        client.current_ssid(TEST_NIC),
        Some("Test-WIFI-A"),
        "the client must connect to AP1 first"
    );

    drain_pending_events(&mut client).await;
    TwoApEnv::set_ap_txpower(&ap1_phy, 0);
    TwoApEnv::set_ap_txpower(&ap2_phy, 20000);

    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        let step = tokio::time::timeout(
            remaining.min(std::time::Duration::from_secs(30)),
            client.run(),
        )
        .await;
        match step {
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                panic!("client error during open-downgrade regression: {e}")
            }
            Err(_) => {}
        }
        assert_ne!(
            client.current_ssid(TEST_NIC),
            Some("Test-WIFI-B"),
            "the client must not roam to an open impostor SSID"
        );
    }
    assert_eq!(
        client.current_ssid(TEST_NIC),
        Some("Test-WIFI-A"),
        "the client must stay on the protected SSID"
    );
    assert!(matches!(
        client.ifaces.values_mut().next().unwrap().state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

// --- helpers ---

/// Whether the test process runs with root privileges (needed to touch the
/// kernel wifi stack: modprobe, netns, nl80211 connection commands).
fn is_root() -> bool {
    std::process::Command::new("id")
        .args(["-u"])
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim() == "0")
        .unwrap_or(false)
}

fn require_root() {
    assert!(
        is_root(),
        concat!(
            "hwsim integration tests require root; rerun with ",
            "`sudo env \"PATH=$PATH\" \"HOME=$HOME\" cargo test ",
            "-p shuli-wifi --lib ",
            "--features hwsim-tests`"
        )
    );
}

/// Run a command that must succeed; panic with the failure otherwise so a
/// broken environment never silently masquerades as a passing test.
fn sh_ok(cmd: &str) {
    let out = std::process::Command::new("timeout")
        .args(["-k", "2s", "10s", "bash", "-c", cmd])
        .output()
        .expect("spawn shell");
    assert!(
        out.status.success(),
        "command failed ({cmd}) status={:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Run a best-effort command (pre-cleanup / teardown); failures are ignored
/// because the target may legitimately not exist (e.g. `modprobe -r` when the
/// module is already unloaded).
fn sh_allow_fail(cmd: &str) {
    let _ = std::process::Command::new("timeout")
        .args(["-k", "2s", "5s", "bash", "-c", cmd])
        .output();
}

fn register_hwsim_cleanup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = HWSIM_NS_DELETE.as_ptr();
        unsafe {
            libc::atexit(cleanup_hwsim_at_exit);
        }
    });
}

extern "C" fn cleanup_hwsim_at_exit() {
    unsafe {
        libc::system(HWSIM_NS_DELETE.as_ptr());
        libc::system(
            c"timeout -k 1s 5s modprobe -r mac80211_hwsim >/dev/null 2>&1"
                .as_ptr(),
        );
    }
}

fn stop_child(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGTERM);
    }
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn rename_link(current: &str, expected: &str) {
    if current == expected {
        return;
    }
    sh_ok(&format!("ip link set {current} down"));
    sh_ok(&format!("ip link set {current} name {expected}"));
}

fn reset_link(netns: Option<&str>, name: &str, mac: &str, phy: &str, up: bool) {
    let ns = netns
        .map(|netns| format!("ip netns exec {netns} "))
        .unwrap_or_default();
    let interfaces = wireless_interfaces_on_phy(netns, phy);
    let current = if interfaces.iter().any(|iface| iface == name) {
        Some(name.to_string())
    } else {
        interfaces.first().cloned()
    };
    if let Some(current) = current {
        for interface in &interfaces {
            if interface != name && interface != &current {
                sh_ok(&format!("{ns}ip link set {interface} down"));
                sh_ok(&format!("{ns}iw dev {interface} del"));
            }
        }
        sh_ok(&format!("{ns}ip link set {current} down"));
        if current != name {
            sh_ok(&format!("{ns}ip link set {current} name {name}"));
        }
    } else {
        sh_ok(&format!(
            "{ns}iw phy phy{phy} interface add {name} type managed addr {mac}"
        ));
    }
    // Some kernels randomize the interface MAC even when `interface add`
    // carries `addr`. Pin it again while the link is down so AP BSSIDs
    // and client MACs stay deterministic.
    pin_link_mac(netns, name, mac);
    sh_ok(&format!("{ns}ip link set {name} down"));
    sh_ok(&format!("{ns}iw dev {name} set type managed"));
    sh_ok(&format!("{ns}ip addr flush dev {name}"));
    sh_ok(&format!("{ns}iw dev {name} set txpower auto"));
    if up {
        sh_ok(&format!("{ns}ip link set {name} up"));
        assert_eq!(
            link_mac(netns, name).as_deref(),
            Some(mac),
            "{name} lost its pinned MAC when brought up"
        );
    }
}

fn link_mac(netns: Option<&str>, name: &str) -> Option<String> {
    let mut command = if let Some(netns) = netns {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", netns, "ip"]);
        command
    } else {
        Command::new("ip")
    };
    let output = command
        .args(["-j", "link", "show", "dev", name])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let links: Vec<serde_json::Value> =
        serde_json::from_slice(&output.stdout).ok()?;
    links
        .first()?
        .get("address")
        .and_then(|value| value.as_str())
        .map(str::to_string)
}

fn parse_mac(value: &str) -> Option<[u8; 6]> {
    let octets: Vec<_> = value
        .trim()
        .split(':')
        .map(|octet| u8::from_str_radix(octet, 16))
        .collect::<Result<_, _>>()
        .ok()?;
    octets.try_into().ok()
}

/// Current operating frequency of a wireless interface.
fn link_frequency_mhz(netns: Option<&str>, name: &str) -> Option<u32> {
    let output = if let Some(netns) = netns {
        Command::new("ip")
            .args(["netns", "exec", netns, "iw", "dev", name, "info"])
            .output()
            .ok()?
    } else {
        Command::new("iw")
            .args(["dev", name, "info"])
            .output()
            .ok()?
    };
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines().find_map(|line| {
        let line = line.trim();
        let line = line.strip_prefix("channel ")?;
        let open = line.find('(')?;
        let close = line[open..].find(" MHz")? + open;
        line[open + 1..close].parse().ok()
    })
}

fn pin_link_mac(netns: Option<&str>, name: &str, mac: &str) {
    if link_mac(netns, name).as_deref() == Some(mac) {
        return;
    }
    let ns = netns
        .map(|netns| format!("ip netns exec {netns} "))
        .unwrap_or_default();
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        sh_allow_fail("udevadm settle --timeout=5");
        sh_ok(&format!("{ns}ip link set {name} down"));
        sh_ok(&format!("{ns}ip link set {name} address {mac}"));
        sh_allow_fail("udevadm settle --timeout=5");
        if link_mac(netns, name).as_deref() == Some(mac) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{name} did not retain MAC {mac}; current {:?}",
            link_mac(netns, name)
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn stop_link(netns: Option<&str>, name: &str) {
    let ns = netns
        .map(|netns| format!("ip netns exec {netns} "))
        .unwrap_or_default();
    sh_allow_fail(&format!("{ns}iw dev {name} scan abort"));
    sh_allow_fail(&format!("{ns}ip link set {name} down"));
    sh_allow_fail(&format!("{ns}ip addr flush dev {name}"));
    sh_allow_fail(&format!("{ns}iw dev {name} set type managed"));
}

fn wireless_interfaces_on_phy(netns: Option<&str>, phy: &str) -> Vec<String> {
    let mut command = if let Some(netns) = netns {
        let mut command = Command::new("ip");
        command.args(["netns", "exec", netns, "iw", "dev"]);
        command
    } else {
        let mut command = Command::new("iw");
        command.arg("dev");
        command
    };
    let out = command.output().expect("list wireless interfaces");
    assert!(
        out.status.success(),
        "failed to list wireless interfaces: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_phy = None;
    let mut interfaces = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("phy#") {
            current_phy = Some(value);
        } else if let Some(name) = line.strip_prefix("Interface ")
            && current_phy == Some(phy)
        {
            interfaces.push(name.to_string());
        }
    }
    interfaces
}

fn wireless_interface_on_phy(netns: Option<&str>, phy: &str) -> Option<String> {
    wireless_interfaces_on_phy(netns, phy).into_iter().next()
}

fn wait_for_phy_interface(netns: Option<&str>, phy: &str) {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    while wireless_interface_on_phy(netns, phy).is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "wiphy phy{phy} has no interface in the requested namespace"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Remove every resource that can keep `mac80211_hwsim` loaded.
fn remove_hwsim_environment() {
    sh_allow_fail(
        "for ns in $(ip netns list | awk '$1 ~ /^shuli-test-/ {print $1}'); \
         do ip netns del \"$ns\"; done",
    );
    for name in [TEST_NIC, TEST_NIC2, AP_NIC, AP_NIC2] {
        sh_allow_fail(&format!("ip link del {name}"));
    }
    for mac in [HWSIM0_PERM_MAC, HWSIM1_PERM_MAC, HWSIM2_PERM_MAC] {
        if let Some(name) = find_nic_by_mac(mac) {
            sh_allow_fail(&format!("ip link del {name}"));
        }
    }
}

/// Current global regulatory country, if the kernel reports one.
fn host_regulatory_country() -> Option<String> {
    let output = Command::new("iw").args(["reg", "get"]).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("country ")?;
        let code = rest.get(..2)?;
        code.chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            .then(|| code.to_string())
    })
}

fn restore_host_regulatory_country(country: Option<&str>) {
    let Some(country) = country else {
        return;
    };
    sh_allow_fail(&format!("iw reg set {country}"));
}

/// Deterministic pre-test reset. A failed unload is a hard environment error:
/// continuing would silently reuse stale radios and interface state.
fn reset_hwsim() {
    remove_hwsim_environment();
    sh_ok("modprobe -r mac80211_hwsim");
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::path::Path::new("/sys/module/mac80211_hwsim").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "mac80211_hwsim remained loaded after teardown"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn sudo_user_home() -> Option<PathBuf> {
    let user = std::env::var("SUDO_USER").ok()?;
    let output = Command::new("getent")
        .args(["passwd", &user])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let entry = String::from_utf8_lossy(&output.stdout);
    entry.trim().split(':').nth(5).map(PathBuf::from)
}

fn find_nic_by_mac(mac: &str) -> Option<String> {
    let entries = std::fs::read_dir("/sys/class/net").ok()?;
    for entry in entries.flatten() {
        let address = entry.path().join("phy80211").join("macaddress");
        let Ok(address) = std::fs::read_to_string(address) else {
            continue;
        };
        if address.trim().eq_ignore_ascii_case(mac) {
            return Some(entry.file_name().to_string_lossy().into_owned());
        }
    }
    None
}

fn wait_for_nic_by_mac(mac: &str) -> Option<String> {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(name) = find_nic_by_mac(mac) {
            return Some(name);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn find_phy_by_mac_in_default(mac: &str) -> Option<String> {
    let entries = std::fs::read_dir("/sys/class/ieee80211").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Some(phy) = name.strip_prefix("phy") else {
            continue;
        };
        let Ok(address) =
            std::fs::read_to_string(entry.path().join("macaddress"))
        else {
            continue;
        };
        if address.trim().eq_ignore_ascii_case(mac) {
            return Some(phy.to_string());
        }
    }
    None
}

fn find_phy_by_mac_in_netns(netns: &str, mac: &str) -> Option<String> {
    const SCRIPT: &str = "for path in /sys/class/ieee80211/phy*; do [ -r \
                          \"$path/macaddress\" ] || continue; printf '%s \
                          %s\\n' \"${path##*/}\" \"$(cat \
                          \"$path/macaddress\")\"; done";
    let output = Command::new("ip")
        .args(["netns", "exec", netns, "sh", "-c", SCRIPT])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else {
            continue;
        };
        let Some(address) = fields.next() else {
            continue;
        };
        if address.eq_ignore_ascii_case(mac) {
            return Some(name.trim_start_matches("phy").to_string());
        }
    }
    None
}

fn phy_snapshot() -> String {
    let mut lines = Vec::new();
    for (scope, netns) in [("default", None), ("netns", Some(TEST_NS.as_str()))]
    {
        let output = if let Some(netns) = netns {
            Command::new("ip")
                .args([
                    "netns",
                    "exec",
                    netns,
                    "sh",
                    "-c",
                    "for path in /sys/class/ieee80211/phy*; do [ -r \
                     \"$path/macaddress\" ] || continue; printf '%s %s\\n' \
                     \"${path##*/}\" \"$(cat \"$path/macaddress\")\"; done",
                ])
                .output()
        } else {
            Command::new("sh")
                .args([
                    "-c",
                    "for path in /sys/class/ieee80211/phy*; do [ -r \
                     \"$path/macaddress\" ] || continue; printf '%s %s\\n' \
                     \"${path##*/}\" \"$(cat \"$path/macaddress\")\"; done",
                ])
                .output()
        };
        let Ok(output) = output else {
            continue;
        };
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            lines.push(format!("{scope}:{line}"));
        }
    }
    lines.sort();
    if lines.is_empty() {
        "no visible wiphys".to_string()
    } else {
        lines.join(", ")
    }
}

fn wait_for_phy_by_mac(mac: &str) -> (String, bool) {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if let Some(phy) = find_phy_by_mac_in_default(mac) {
            return (phy, true);
        }
        if let Some(phy) = find_phy_by_mac_in_netns(TEST_NS.as_str(), mac) {
            return (phy, false);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no wiphy with permanent MAC {mac}; available: {}",
            phy_snapshot()
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

fn get_phy_id(nic: &str) -> String {
    let out = std::process::Command::new("iw")
        .args(["dev", nic, "info"])
        .output()
        .expect("iw dev info");
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(pos) = line.find("wiphy ") {
            return line[pos + 6..].trim().to_string();
        }
    }
    panic!("no wiphy found for {nic}");
}

fn get_phy_id_in_netns(netns: &str, nic: &str) -> String {
    let out = std::process::Command::new("ip")
        .args(["netns", "exec", netns, "iw", "dev", nic, "info"])
        .output()
        .expect("iw dev info in netns");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    for line in text.lines() {
        if let Some(pos) = line.find("wiphy ") {
            return line[pos + 6..].trim().to_string();
        }
    }
    panic!("no wiphy found for {nic} in {netns}:\n{text}");
}

/// Forced FullMAC `NL80211_CMD_CONNECT` path with the nl80211 control
/// port (cfg80211 SME on hwsim).
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_open_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(open_ap_config("Test-WIFI-NOPASS"));

    let mut config = _env.client_config("Test-WIFI-NOPASS", None);
    force_fullmac(&mut config, ControlPortMode::Nl80211);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}

/// Forced FullMAC CONNECT + WPA2-PSK userspace 4-way over the nl80211
/// control port. The data path proves SET_STATION authorization ran.
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_wpa2_psk_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    force_fullmac(&mut config, ControlPortMode::Nl80211);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// Forced FullMAC CONNECT + WPA2-PSK userspace 4-way over a raw AF_PACKET
/// EAPOL socket. This is the transport real FullMAC drivers require.
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_wpa2_psk_raw_eapol_connect() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(base_psk_ap_config());

    let mut config = _env.client_config("Test-WIFI-PSK", Some("12345678"));
    force_fullmac(&mut config, ControlPortMode::RawEapol);
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// Forced FullMAC CONNECT + WPA2-Enterprise: EAP-TLS and the 4-way
/// handshake both run in userspace over the raw PAE socket.
#[cfg(feature = "enterprise")]
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_wpa2_eap_raw_eapol_connect() {
    init_logger();
    require_root();
    write_test_certs();
    let cert_dir = test_path("certs").display().to_string();

    let _env = WifiTestEnv::setup_ap(wpa2_eap_ap_config());

    let mut config = _env.client_config("Test-WIFI-EAP", None);
    let mut eap = crate::EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(format!("{cert_dir}/ca.pem").into());
    eap.client_cert = Some(format!("{cert_dir}/client.pem").into());
    eap.client_key = Some(format!("{cert_dir}/client.key").into());
    eap.server_name = Some("eap-tls.test".to_string());
    config.networks[0].eap = Some(eap);
    force_fullmac(&mut config, ControlPortMode::RawEapol);

    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// Forced FullMAC + WPA3-Enterprise baseline (AKM 5, mandatory PMF).
#[cfg(feature = "enterprise")]
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_wpa3_eap_connect() {
    init_logger();
    require_root();
    write_test_certs();
    let cert_dir = test_path("certs").display().to_string();

    let _env = WifiTestEnv::setup_ap(wpa3_eap_ap_config());

    let mut config = _env.client_config("Test-WIFI-EAP3", None);
    let mut eap = crate::EapConfig::default();
    eap.identity = "shuli-test".to_string();
    eap.ca_cert = Some(format!("{cert_dir}/ca.pem").into());
    eap.client_cert = Some(format!("{cert_dir}/client.pem").into());
    eap.client_key = Some(format!("{cert_dir}/client.key").into());
    eap.server_name = Some("eap-tls.test".to_string());
    config.networks[0].eap = Some(eap);
    force_fullmac(&mut config, ControlPortMode::RawEapol);

    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    ping_ap_via(TEST_NIC);
    shutdown_client(&mut client).await;
}

/// SAE must be rejected on a FullMAC wiphy with a clear NoSupport error
/// instead of looping on `CMD_AUTHENTICATE`.
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_rejects_sae() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(sae_ap_config());

    let mut config = _env.client_config("Test-WIFI", Some("12345678"));
    force_fullmac(&mut config, ControlPortMode::Nl80211);

    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let err = run_until_connected(&mut client, 5)
        .await
        .expect_err("SAE must not connect on a FullMAC wiphy");
    assert_eq!(err.kind, ErrorKind::NoSupport, "unexpected error: {err}");
    assert!(err.msg.contains("SAE"), "unexpected error message: {err}");
    shutdown_client(&mut client).await;
}

/// OWE must be rejected on a FullMAC wiphy with a clear NoSupport error.
#[rstest]
#[tokio::test]
#[ignore = "requires FullMAC hardware; not supported by mac80211_hwsim"]
async fn wifi_client_fullmac_rejects_owe() {
    init_logger();
    require_root();
    let _env = WifiTestEnv::setup_ap(owe_ap_config());

    let mut config = _env.client_config("Test-WIFI-OWE", None);
    force_fullmac(&mut config, ControlPortMode::Nl80211);

    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let err = run_until_connected(&mut client, 5)
        .await
        .expect_err("OWE must not connect on a FullMAC wiphy");
    assert_eq!(err.kind, ErrorKind::NoSupport, "unexpected error: {err}");
    assert!(err.msg.contains("OWE"), "unexpected error message: {err}");
    shutdown_client(&mut client).await;
}

#[derive(Clone, Copy, Debug)]
enum BasicConnectCase {
    Open,
    Wpa2Psk,
    Sae,
}

impl BasicConnectCase {
    fn ap_config(self) -> ApConfig {
        match self {
            Self::Open => open_ap_config("Test-WIFI-NOPASS"),
            Self::Wpa2Psk => base_psk_ap_config(),
            Self::Sae => sae_ap_config(),
        }
    }

    fn ssid(self) -> &'static str {
        match self {
            Self::Open => "Test-WIFI-NOPASS",
            Self::Wpa2Psk => "Test-WIFI-PSK",
            Self::Sae => "Test-WIFI",
        }
    }

    fn password(self) -> Option<&'static str> {
        match self {
            Self::Open => None,
            Self::Wpa2Psk | Self::Sae => Some("12345678"),
        }
    }
}

/// Exercise the same client/AP handshake through rstest's parameterized case
/// mechanism.  The detailed per-security tests remain separate so failures
/// keep their protocol-specific names.
#[rstest]
#[case::open(BasicConnectCase::Open)]
#[case::wpa2_psk(BasicConnectCase::Wpa2Psk)]
#[case::sae(BasicConnectCase::Sae)]
#[tokio::test]
async fn wifi_client_rstest_connect_matrix(#[case] case: BasicConnectCase) {
    init_logger();
    require_root();

    let _env = WifiTestEnv::setup_ap(case.ap_config());
    let config = _env.client_config(case.ssid(), case.password());
    let mut client = WifiClient::init(vec![config]).await.expect("init");
    let state = run_until_connected(&mut client, 20).await.expect("connect");
    assert!(matches!(
        state,
        WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey
    ));
    shutdown_client(&mut client).await;
}
