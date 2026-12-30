// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "daemon-integration-tests")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

fn require_root() {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .expect("run id")
        .stdout;
    assert_eq!(
        String::from_utf8_lossy(&uid).trim(),
        "0",
        "daemon shutdown tests require root; rerun with `sudo env \
         \"PATH=$PATH\" \"HOME=$HOME\" cargo test -p shulid --features \
         daemon-integration-tests`"
    );
}

fn command_ignore(args: &[&str]) {
    let _ = Command::new(args[0]).args(&args[1..]).output();
}

fn command(args: &[&str]) {
    let output = Command::new(args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|error| panic!("spawn {args:?}: {error}"));
    assert!(
        output.status.success(),
        "{args:?} failed: status={:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

struct Veth {
    interface: String,
}

impl Veth {
    fn setup() -> Self {
        require_root();
        let suffix = std::process::id() % 1_000_000;
        let interface = format!("sgs{suffix}");
        let peer = format!("sgp{suffix}");
        command_ignore(&["ip", "link", "del", &interface]);
        command(&[
            "ip", "link", "add", &interface, "type", "veth", "peer", "name",
            &peer,
        ]);
        command(&["ip", "link", "set", &interface, "up"]);
        command(&["ip", "link", "set", &peer, "up"]);
        Self { interface }
    }
}

impl Drop for Veth {
    fn drop(&mut self) {
        command_ignore(&["ip", "link", "del", &self.interface]);
    }
}

struct DaemonProcess {
    child: Option<Child>,
    log: PathBuf,
    config: PathBuf,
}

impl DaemonProcess {
    fn start(interface: &str, signal: &str) -> Self {
        let suffix = std::process::id() % 1_000_000;
        let certs = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/testdata/certs");
        let log =
            std::env::temp_dir().join(format!("shulid-{signal}-{suffix}.log"));
        let config =
            std::env::temp_dir().join(format!("shulid-{signal}-{suffix}.yml"));
        let mut contents = format!(
            "version: 1\nethernets:\n  - name: {interface}\n    eap:\n      \
             identity: test\n      ca_cert: {}\n      client_cert: {}\n      \
             client_key: {}\n      server_name: localhost\n",
            certs.join("ca.pem").display(),
            certs.join("client.pem").display(),
            certs.join("client.key").display(),
        );
        contents.push_str(
            "ipsecs:\n  - name: smoke\n    local:\n      address: \
             127.0.0.1\n\x20   peers:\n      - remote:\n          address: \
             127.0.0.1\n\x20       selectors:\n          local:\n            \
             - 127.0.0.1/32\n          remote:\n            - \
             127.0.0.1/32\n\x20       auth:\n          psk: \
             test-secret-0123456789\n    dpd:\n      enabled: false\n",
        );
        fs::write(&config, contents).unwrap();
        let stderr = fs::File::create(&log).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_shulid"))
            .arg(&config)
            .env("RUST_LOG", "info")
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("spawn shulid");
        let process = Self {
            child: Some(child),
            log,
            config,
        };
        wait_for_log(&process.log, "client ready", Duration::from_secs(10));
        process
    }

    fn pid(&self) -> u32 {
        self.child.as_ref().unwrap().id()
    }

    fn signal(&self, signal: &str) {
        let pid = self.child.as_ref().unwrap().id().to_string();
        command(&["kill", &format!("-{signal}"), &pid]);
    }

    fn wait(mut self) -> (std::process::ExitStatus, String) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let Some(child) = self.child.as_mut() else {
                panic!("daemon process was already reaped");
            };
            if let Some(status) = child.try_wait().unwrap() {
                self.child = None;
                let log = fs::read_to_string(&self.log).unwrap_or_default();
                return (status, log);
            }
            assert!(Instant::now() < deadline, "daemon did not exit");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_file(&self.config);
        let _ = fs::remove_file(&self.log);
    }
}

fn wait_for_log(path: &Path, needle: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let log = fs::read_to_string(path).unwrap_or_default();
        if log.contains(needle) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "log {path:?} did not contain {needle:?}: {log}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn open_fd_count(pid: u32) -> usize {
    fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("read daemon fd directory")
        .count()
}

fn resident_kib(pid: u32) -> u64 {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))
        .expect("read daemon status");
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .expect("VmRSS in daemon status")
}

fn assert_daemon_resources_stable(process: &DaemonProcess) {
    let pid = process.pid();
    let fds_before = open_fd_count(pid);
    let rss_before = resident_kib(pid);
    std::thread::sleep(Duration::from_millis(500));
    let fds_after = open_fd_count(pid);
    let rss_after = resident_kib(pid);
    assert!(
        fds_after <= fds_before + 2,
        "daemon file descriptors grew from {fds_before} to {fds_after}"
    );
    assert!(
        rss_after <= rss_before + 8 * 1024,
        "daemon RSS grew from {rss_before} KiB to {rss_after} KiB"
    );
}

fn assert_shutdown(signal: &str, expected_log: &str) {
    let veth = Veth::setup();
    let process = DaemonProcess::start(&veth.interface, signal);
    assert_daemon_resources_stable(&process);
    process.signal(signal);
    let (status, log) = process.wait();
    assert!(
        log.contains(expected_log),
        "missing {expected_log:?} in shutdown log: {log}"
    );
    assert!(
        log.contains("shutting down wired port"),
        "wired task did not observe shutdown: {log}"
    );
    assert!(
        log.contains("IPsec connection(s)"),
        "IPsec worker was not started: {log}"
    );
    assert!(
        !status.success(),
        "an unconnected daemon must not report success: {status:?}\n{log}"
    );
}

#[test]
fn sigterm_stops_the_daemon_and_wired_task() {
    assert_shutdown("TERM", "received SIGTERM, shutting down");
}

#[test]
fn sigint_stops_the_daemon_and_wired_task() {
    assert_shutdown("INT", "received SIGINT, shutting down");
}
