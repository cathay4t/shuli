// SPDX-License-Identifier: Apache-2.0

use std::{
    fs,
    net::Ipv4Addr,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(crate) fn detect_interface(role: &str) -> Result<String, String> {
    let mut interfaces = Vec::new();
    let entries = fs::read_dir("/sys/class/net").map_err(|error| {
        format!("failed to list network interfaces: {error}")
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            format!("failed to read network interface entry: {error}")
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if !path.join("device").exists() || !path.join("phy80211").exists() {
            continue;
        }
        if name.starts_with("shuli_")
            || name.starts_with("test-")
            || name.starts_with("test_")
            || name.starts_with("p2p-")
        {
            continue;
        }
        interfaces.push(name);
    }
    match interfaces.as_slice() {
        [interface] => Ok(interface.clone()),
        [] => Err(format!(
            "no physical WiFi interface found for {role}; use --iface"
        )),
        _ => Err(format!(
            "multiple physical WiFi interfaces found for {role} ({}); use \
             --iface",
            interfaces.join(", ")
        )),
    }
}

pub(crate) fn prepare_interface(
    interface: &str,
    bring_up: bool,
) -> Result<(), String> {
    unmanage(interface);
    run_optional("rfkill", &["unblock", "wifi"])?;
    // A bridge case leaves the interface enslaved until its guard drops;
    // changing the interface type while enslaved fails with -EBUSY.
    run("ip", &["link", "set", interface, "nomaster"])?;
    run("ip", &["link", "set", interface, "down"])?;
    run_optional("iw", &["dev", interface, "set", "type", "managed"])?;
    run_optional("ip", &["addr", "flush", "dev", interface])?;
    if bring_up {
        run("ip", &["link", "set", interface, "up"])?;
    }
    Ok(())
}

pub(crate) fn cleanup_ap_interfaces() {
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("shuli_") || name.starts_with("wifi_test_ap") {
                let _ = run_optional("iw", &["dev", &name, "del"]);
            }
        }
    }
}

pub(crate) fn phy_name(interface: &str) -> Result<String, String> {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/phy80211/name"))
        .map(|value| value.trim().to_string())
        .map_err(|error| {
            format!("failed to determine phy for {interface}: {error}")
        })
}

fn phy_info(phy: &str) -> Result<String, String> {
    let output = Command::new("iw")
        .args(["phy", phy, "info"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("failed to run iw: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "iw phy {phy} info failed with {}:\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn ext_feature_supported(info: &str, feature: &str) -> bool {
    info.lines().any(|line| {
        line.trim()
            .strip_prefix("* [ ")
            .and_then(|rest| rest.split_once(" ]"))
            .is_some_and(|(name, _)| name == feature)
    })
}

/// Whether the wiphy advertises a named nl80211 extended feature.
pub(crate) fn supports_ext_feature(
    phy: &str,
    feature: &str,
) -> Result<bool, String> {
    Ok(ext_feature_supported(&phy_info(phy)?, feature))
}

/// Whether the wiphy can act as an AP with beacon protection.
pub(crate) fn supports_beacon_protection(phy: &str) -> Result<bool, String> {
    supports_ext_feature(phy, "BEACON_PROTECTION")
}

/// Whether the wiphy can act as a station with beacon protection.
pub(crate) fn supports_beacon_protection_client(
    phy: &str,
) -> Result<bool, String> {
    supports_ext_feature(phy, "BEACON_PROTECTION_CLIENT")
}

/// Maximum number of AP interfaces the wiphy advertises in any valid
/// interface combination. `None` means the driver did not report a
/// combination containing AP mode.
pub(crate) fn max_ap_interfaces(phy: &str) -> Result<Option<usize>, String> {
    Ok(ap_interface_limit(&phy_info(phy)?))
}

fn ap_interface_limit(info: &str) -> Option<usize> {
    let section = info
        .split_once("valid interface combinations:")
        .map(|(_, section)| section)?;
    let mut limit = None;
    for group in section.split("#{").skip(1) {
        let (types, rest) = group.split_once('}')?;
        if !types.split(',').any(|kind| kind.trim() == "AP") {
            continue;
        }
        let count = rest
            .trim_start()
            .strip_prefix("<=")?
            .trim_start()
            .split(|c: char| !c.is_ascii_digit())
            .next()?
            .parse::<usize>()
            .ok()?;
        limit = Some(limit.map_or(count, |current: usize| current.max(count)));
    }
    limit
}

pub(crate) fn mac_address(interface: &str) -> Result<[u8; 6], String> {
    let text =
        std::fs::read_to_string(format!("/sys/class/net/{interface}/address"))
            .map_err(|error| {
                format!("failed to read MAC address of {interface}: {error}")
            })?;
    let parts: Vec<&str> = text.trim().split(':').collect();
    if parts.len() != 6 {
        return Err(format!("invalid MAC address on {interface}: {text}"));
    }
    let mut mac = [0u8; 6];
    for (index, part) in parts.iter().enumerate() {
        mac[index] = u8::from_str_radix(part, 16).map_err(|error| {
            format!("invalid MAC address on {interface}: {error}")
        })?;
    }
    Ok(mac)
}

pub(crate) fn reset_driver(interface: &str) -> Result<(), String> {
    let driver_path =
        fs::canonicalize(format!("/sys/class/net/{interface}/device/driver"))
            .map_err(|error| {
            format!("failed to find driver for {interface}: {error}")
        })?;
    let driver = driver_path
        .file_name()
        .ok_or_else(|| {
            format!("invalid driver path {}", driver_path.display())
        })?
        .to_string_lossy()
        .to_string();
    let unloaded = Command::new("modprobe")
        .args(["-r", &driver])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("failed to unload {driver}: {error}"))?
        .success();
    if !unloaded {
        return Err(format!("failed to unload WiFi driver {driver}"));
    }
    let loaded = Command::new("modprobe")
        .arg(&driver)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("failed to load {driver}: {error}"))?
        .success();
    if !loaded {
        return Err(format!("failed to load WiFi driver {driver}"));
    }
    wait_interface(interface)
}

pub(crate) fn set_address(
    interface: &str,
    address: Ipv4Addr,
    prefix: u8,
) -> Result<(), String> {
    run(
        "ip",
        &[
            "addr",
            "replace",
            &format!("{address}/{prefix}"),
            "dev",
            interface,
        ],
    )
}

pub(crate) fn create_bridge(name: &str) -> Result<(), String> {
    let _ = run_optional("ip", &["link", "del", name]);
    run("ip", &["link", "add", "name", name, "type", "bridge"])?;
    run("ip", &["link", "set", name, "up"])
}

pub(crate) fn delete_bridge(name: &str) {
    let _ = run_optional("ip", &["link", "del", name]);
}

pub(crate) fn set_country(country: &str) -> Result<(), String> {
    run("iw", &["reg", "set", country])
}

pub(crate) fn ping(interface: &str, address: Ipv4Addr) -> Result<(), String> {
    let mut last_error = None;
    for _ in 0..10 {
        let output = Command::new("ping")
            .args(["-I", interface, "-c", "1", "-W", "1", &address.to_string()])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|error| format!("failed to run ping: {error}"))?;
        if output.status.success() {
            return Ok(());
        }
        last_error = Some(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ));
        thread::sleep(Duration::from_millis(500));
    }
    Err(format!(
        "ping to {address} failed:\n{}",
        last_error.unwrap_or_default()
    ))
}

pub(crate) fn wait_interface(interface: &str) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if fs::metadata(format!("/sys/class/net/{interface}")).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(200));
    }
    Err(format!("interface {interface} did not appear"))
}

fn unmanage(interface: &str) {
    let _ =
        run_optional("nmcli", &["device", "set", interface, "managed", "no"]);
}

fn run(program: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|error| format!("failed to run {program}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{program} {} failed with {}:\n{}{}",
            args.join(" "),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

fn run_optional(program: &str, args: &[&str]) -> Result<(), String> {
    match Command::new(program)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => {
            Err(format!("{program} {} failed with {status}", args.join(" ")))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "failed to run {program} {}: {error}",
            args.join(" ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::{ap_interface_limit, ext_feature_supported, run_optional};

    #[test]
    fn run_optional_rejects_nonzero_exit_and_ignores_missing_programs() {
        assert!(run_optional("true", &[]).is_ok());
        assert!(run_optional("false", &[]).is_err());
        assert!(run_optional("shuli-program-that-does-not-exist", &[]).is_ok());
    }

    #[test]
    fn ap_interface_limit_uses_the_largest_advertised_combination() {
        let info = r#"
	valid interface combinations:
		 * #{ managed, P2P-client } <= 2, #{ AP } <= 1,
		   total <= 3, #channels <= 2
		 * #{ AP } <= 2, #{ P2P-device } <= 1,
		   total <= 3, #channels <= 1
	HT Capability overrides:
        "#;
        assert_eq!(ap_interface_limit(info), Some(2));
    }

    #[test]
    fn extended_features_are_matched_by_exact_name() {
        let info = r#"
	Supported extended features:
		* [ CONTROL_PORT_OVER_NL80211 ]: control port over nl80211
		* [ BEACON_PROTECTION ]: beacon protection
		* [ BEACON_PROTECTION_CLIENT ]: beacon protection client
        "#;
        assert!(ext_feature_supported(info, "BEACON_PROTECTION"));
        assert!(ext_feature_supported(info, "BEACON_PROTECTION_CLIENT"));
        assert!(!ext_feature_supported(info, "BEACON_PROTECTION_NONE"));
    }

    #[test]
    fn ap_interface_limit_is_unknown_without_ap_combinations() {
        let info = "valid interface combinations:\n * #{ managed } <= 2\n";
        assert_eq!(ap_interface_limit(info), None);
        assert_eq!(ap_interface_limit("no combinations"), None);
    }
}
