// SPDX-License-Identifier: Apache-2.0

//! Root-only IKEv2 interoperability against strongSwan.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use crate::{
    IpsecEvent, IpsecIdentity,
    config::{
        IpsecAuthConfig, IpsecChildConfig, IpsecConfig, IpsecDpdConfig,
        IpsecIkeConfig, IpsecLocalConfig, IpsecPeerConfig, IpsecRekeyConfig,
        IpsecRemoteConfig, IpsecSecret, IpsecTopology,
        IpsecTrafficSelectorPair, XfrmConfig,
    },
};

const VICI_SOCKET: &str = "/var/run/charon.vici";
const CHARON_CANDIDATES: &[&str] = &[
    "/usr/lib/strongswan/charon",
    "/usr/lib/ipsec/charon",
    "/usr/libexec/strongswan/charon",
    // Ubuntu 26.04's strongswan package installs the systemd flavor.
    "/usr/sbin/charon-systemd",
];
const SWANCTL_CANDIDATES: &[&str] = &["/usr/sbin/swanctl", "/usr/bin/swanctl"];
const PSK: &str = "correct horse battery staple";

const CAPTURE_PATH_PREFIX: &str = "shuli-test-ikev2";

struct PacketCapture {
    child: Option<Child>,
    path: PathBuf,
}

impl PacketCapture {
    fn start() -> Self {
        let path = std::env::temp_dir()
            .join(format!("{CAPTURE_PATH_PREFIX}-{}.pcap", std::process::id()));
        let log = std::env::temp_dir()
            .join(format!("{CAPTURE_PATH_PREFIX}-{}.log", std::process::id()));
        let output = fs::File::create(&log).unwrap();
        let stderr = output.try_clone().unwrap();
        let child = Command::new("tcpdump")
            .args([
                "-i",
                "lo",
                "-U",
                "-n",
                "-s",
                "0",
                "-w",
                path.to_str().unwrap(),
                "udp port 500 or udp port 4500",
            ])
            .stdout(Stdio::from(output))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap_or_else(|error| {
                panic!(
                    "start tcpdump for the IKEv2 assertion: {error}; install \
                     tcpdump"
                )
            });
        std::thread::sleep(Duration::from_millis(200));
        Self {
            child: Some(child),
            path,
        }
    }

    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGINT);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while child.try_wait().ok().flatten().is_none()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(50));
        }
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

impl Drop for PacketCapture {
    fn drop(&mut self) {
        self.stop();
    }
}

fn assert_ikev2_packets(path: &Path) {
    let data = fs::read(path).unwrap_or_else(|error| {
        panic!("read IKEv2 capture {}: {error}", path.display())
    });
    assert!(data.len() >= 24, "IKEv2 capture is empty");
    let magic = &data[..4];
    let endian = match magic {
        b"\xd4\xc3\xb2\xa1" | b"\x4d\x3c\xb2\xa1" => "<",
        b"\xa1\xb2\xc3\xd4" | b"\xa1\xb2\x3c\x4d" => ">",
        other => panic!("unsupported pcap magic {other:?}"),
    };
    let linktype = match endian {
        "<" => u32::from_le_bytes(data[20..24].try_into().unwrap()),
        _ => u32::from_be_bytes(data[20..24].try_into().unwrap()),
    };
    assert_eq!(linktype, 1, "expected Ethernet pcap for loopback");
    let mut offset = 24;
    let mut ikev2 = 0;
    while offset + 16 <= data.len() {
        let included = match endian {
            "<" => u32::from_le_bytes(
                data[offset + 8..offset + 12].try_into().unwrap(),
            ),
            _ => u32::from_be_bytes(
                data[offset + 8..offset + 12].try_into().unwrap(),
            ),
        } as usize;
        offset += 16;
        let end = offset + included;
        if end > data.len() {
            break;
        }
        let frame = &data[offset..end];
        offset = end;
        if frame.len() < 14 + 20 + 8 || frame[12..14] != [0x08, 0x00] {
            continue;
        }
        let ip = &frame[14..];
        if ip[0] >> 4 != 4 || ip[9] != 17 {
            continue;
        }
        let ihl = usize::from(ip[0] & 0x0f) * 4;
        if ip.len() < ihl + 8 {
            continue;
        }
        let src_port = u16::from_be_bytes(ip[ihl..ihl + 2].try_into().unwrap());
        let dst_port =
            u16::from_be_bytes(ip[ihl + 2..ihl + 4].try_into().unwrap());
        if !matches!(src_port, 500 | 4500) && !matches!(dst_port, 500 | 4500) {
            continue;
        }
        let payload = &ip[ihl + 8..];
        if payload.len() >= 28
            && payload[17] >> 4 == 2
            && u32::from_be_bytes(payload[24..28].try_into().unwrap()) as usize
                == payload.len()
        {
            ikev2 += 1;
        }
    }
    assert!(
        ikev2 > 0,
        "capture {} has no valid IKEv2 message",
        path.display()
    );
}

fn executable(candidates: &[&str], name: &str) -> String {
    candidates
        .iter()
        .find(|path| Path::new(path).exists())
        .map(|path| (*path).to_string())
        .unwrap_or_else(|| name.to_string())
}

struct StrongSwan {
    child: Option<Child>,
    dir: PathBuf,
    config: PathBuf,
    connection: String,
}

impl Drop for StrongSwan {
    fn drop(&mut self) {
        let swanctl = executable(SWANCTL_CANDIDATES, "swanctl");
        let _ = Command::new(swanctl)
            .args(["--terminate", "--ike", &self.connection])
            .output();
        if let Some(mut child) = self.child.take() {
            unsafe {
                libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while child.try_wait().ok().flatten().is_none()
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
        let _ = fs::remove_file(&self.config);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl StrongSwan {
    fn start() -> Self {
        let dir = std::env::temp_dir()
            .join(format!("shuli-strongswan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let connection = format!("shuli-{}", std::process::id());
        // Ubuntu's swanctl AppArmor profile only permits reads below
        // /etc/swanctl, so the generated config cannot live in /tmp.
        let config_dir = Path::new("/etc/swanctl/conf.d");
        fs::create_dir_all(config_dir).unwrap();
        let config = config_dir.join(format!("{connection}.conf"));
        let _ = fs::remove_file(&config);
        let mut swan = Self {
            child: None,
            dir,
            config,
            connection,
        };
        let swanctl = executable(SWANCTL_CANDIDATES, "swanctl");
        let running = Command::new(&swanctl)
            .arg("--stats")
            .output()
            .is_ok_and(|output| output.status.success());
        if !running {
            let _ = fs::remove_file(VICI_SOCKET);
            let log = fs::File::create(swan.dir.join("charon.log")).unwrap();
            let stderr = log.try_clone().unwrap();
            let charon = executable(CHARON_CANDIDATES, "charon");
            let child = Command::new("stdbuf")
                .args([
                    "-oL",
                    "-eL",
                    &charon,
                    "--debug-dmn",
                    "1",
                    "--debug-cfg",
                    "2",
                    "--debug-ike",
                    "3",
                    "--debug-enc",
                    "4",
                ])
                .stdout(Stdio::from(log))
                .stderr(Stdio::from(stderr))
                .spawn()
                .expect("start strongSwan charon");
            swan.child = Some(child);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let ready = Command::new(&swanctl)
                .arg("--stats")
                .output()
                .is_ok_and(|output| output.status.success());
            if ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "strongSwan VICI socket did not become ready"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        swan.write_config();
        swan.swanctl(&["--load-creds", "--file"]);
        swan.swanctl(&["--load-conns", "--file"]);
        let configs = swan.loaded_connections();
        assert!(
            configs.contains(&swan.connection),
            "strongSwan did not load the test connection:\n{configs}"
        );
        swan
    }

    fn write_config(&self) {
        let child = format!("{}-child", self.connection);
        let config = format!(
            r#"connections {{
  {name} {{
    version = 2
    local_addrs = 127.0.0.2
    remote_addrs = 127.0.0.1
    proposals = aes256gcm16-prfsha256-ecp256
    local {{
      auth = psk
      id = b.example
    }}
    remote {{
      auth = psk
      id = a.example
    }}
    children {{
      {child} {{
        local_ts = 10.0.0.2/32
        remote_ts = 10.0.0.1/32
        esp_proposals = aes256gcm16-ecp256
        start_action = none
        dpd_action = clear
      }}
    }}
  }}
}}
secrets {{
  ike {{
    id = a.example
    secret = "{PSK}"
  }}
}}
"#,
            name = self.connection,
            child = child,
        );
        fs::write(&self.config, config).unwrap();
    }

    fn log(&self) -> String {
        fs::read_to_string(self.dir.join("charon.log")).unwrap_or_default()
    }

    fn swanctl(&self, args: &[&str]) {
        let swanctl = executable(SWANCTL_CANDIDATES, "swanctl");
        let output = Command::new(swanctl)
            .args(args)
            .arg(&self.config)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "swanctl {args:?} failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn loaded_connections(&self) -> String {
        let swanctl = executable(SWANCTL_CANDIDATES, "swanctl");
        let output =
            Command::new(swanctl).arg("--list-conns").output().unwrap();
        assert!(
            output.status.success(),
            "swanctl --list-conns failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
}

fn config() -> IpsecConfig {
    let local: SocketAddr = "127.0.0.1:15555".parse().unwrap();
    let child = IpsecChildConfig {
        lifetime: Duration::from_secs(4),
        ..IpsecChildConfig::default()
    };
    IpsecConfig {
        name: "strongswan-psk".to_string(),
        topology: IpsecTopology::PointToPoint,
        local: IpsecLocalConfig {
            address: Some(local.ip()),
            interface: None,
            identity: IpsecIdentity::Fqdn("a.example".into()),
            port: local.port(),
            nat_t: false,
            request_inner_address: false,
            request_dns: false,
        },
        peers: vec![IpsecPeerConfig {
            remote: IpsecRemoteConfig {
                address: Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
                identity: IpsecIdentity::Fqdn("b.example".into()),
                port: 500,
            },
            selectors: IpsecTrafficSelectorPair::hosts(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ),
            auth: IpsecAuthConfig::Psk(IpsecSecret::from(PSK)),
        }],
        ike: IpsecIkeConfig::default(),
        child,
        allow_legacy_sha1: false,
        xfrm: XfrmConfig::default(),
        rekey: IpsecRekeyConfig {
            child_margin_percent: 50,
            ..IpsecRekeyConfig::default()
        },
        dpd: IpsecDpdConfig {
            interval: Duration::from_secs(1),
            timeout: Duration::from_secs(1),
            retries: 2,
            enabled: true,
        },
    }
}

#[tokio::test]
async fn psk_child_sa_against_strongswan() {
    let _swan = StrongSwan::start();
    let mut capture = PacketCapture::start();
    let mut client = crate::IpsecClient::init(vec![config()]).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut ready = None;
    while tokio::time::Instant::now() < deadline {
        let event =
            tokio::time::timeout(Duration::from_millis(500), client.run())
                .await;
        match event {
            Ok(Ok(IpsecEvent::ChildSaReady { child, lease, .. })) => {
                ready = Some((child, lease));
                break;
            }
            Ok(Ok(IpsecEvent::Error { error, .. })) => {
                panic!("strongSwan interop error: {error}\n{}", _swan.log());
            }
            Ok(Ok(_)) | Err(_) => {}
            Ok(Err(error)) => panic!("IPsec event stream failed: {error}"),
        }
    }
    let (child, lease) = ready.unwrap_or_else(|| {
        panic!("strongSwan did not establish a Child SA\n{}", _swan.log())
    });
    assert_eq!(child.local_selectors().len(), 1);
    assert_eq!(child.remote_selectors().len(), 1);
    assert_eq!(
        lease.remote_address,
        Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)))
    );

    let old_spi = child.local_spi();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut refreshed = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), client.run())
            .await
        {
            Ok(Ok(IpsecEvent::ChildSaRefreshed { child, .. })) => {
                assert_ne!(child.local_spi(), old_spi);
                refreshed = true;
                break;
            }
            Ok(Ok(IpsecEvent::Error { error, .. })) => {
                panic!("strongSwan rekey error: {error}\n{}", _swan.log());
            }
            Ok(Ok(_)) | Err(_) => {}
            Ok(Err(error)) => panic!("IPsec event stream failed: {error}"),
        }
    }
    assert!(
        refreshed,
        "strongSwan did not accept the Child SA rekey\n{}",
        _swan.log()
    );

    client.shutdown().await;
    capture.stop();
    assert_ikev2_packets(&capture.path);
    let deadline = Instant::now() + Duration::from_secs(5);
    let swanctl = executable(SWANCTL_CANDIDATES, "swanctl");
    loop {
        let output = Command::new(&swanctl).arg("--list-sas").output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        if !text.contains(&_swan.connection) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "strongSwan kept the IKE SA after Delete:\n{text}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}
