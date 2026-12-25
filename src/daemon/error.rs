// SPDX-License-Identifier: Apache-2.0

use std::{fmt, io};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum DaemonErrorKind {
    Config,
    Nl80211,
    Io,
    InterfaceNotFound,
    ScanFailed,
    ConnectFailed,
    AuthFailed,
    WrongPassword,
    KeyInstallFailed,
    SaeFailed,
    HandshakeFailed,
    SsidNotFound,
    ConfigNotFound,
    InvalidConfig,
    NetlinkDecode,
    Roaming,
    NoSupport,
}

impl fmt::Display for DaemonErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Config => "config",
            Self::Nl80211 => "nl80211",
            Self::Io => "io",
            Self::InterfaceNotFound => "interface-not-found",
            Self::ScanFailed => "scan-failed",
            Self::ConnectFailed => "connect-failed",
            Self::AuthFailed => "auth-failed",
            Self::WrongPassword => "wrong-password",
            Self::KeyInstallFailed => "key-install-failed",
            Self::SaeFailed => "sae-failed",
            Self::HandshakeFailed => "handshake-failed",
            Self::SsidNotFound => "ssid-not-found",
            Self::ConfigNotFound => "config-not-found",
            Self::InvalidConfig => "invalid-config",
            Self::NetlinkDecode => "netlink-decode",
            Self::Roaming => "roaming",
            Self::NoSupport => "no-support",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) struct DaemonError {
    pub(crate) kind: DaemonErrorKind,
    pub(crate) msg: String,
}

impl DaemonError {
    pub(crate) fn new(kind: DaemonErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }
}

impl fmt::Display for DaemonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for DaemonError {}

impl From<io::Error> for DaemonError {
    fn from(error: io::Error) -> Self {
        Self::new(DaemonErrorKind::Io, error.to_string())
    }
}

impl From<shuli_wifi::WifiErrorKind> for DaemonErrorKind {
    fn from(kind: shuli_wifi::WifiErrorKind) -> Self {
        match kind {
            shuli_wifi::WifiErrorKind::Config => Self::Config,
            shuli_wifi::WifiErrorKind::Nl80211 => Self::Nl80211,
            shuli_wifi::WifiErrorKind::Io => Self::Io,
            shuli_wifi::WifiErrorKind::InterfaceNotFound => {
                Self::InterfaceNotFound
            }
            shuli_wifi::WifiErrorKind::ScanFailed => Self::ScanFailed,
            shuli_wifi::WifiErrorKind::ConnectFailed => Self::ConnectFailed,
            shuli_wifi::WifiErrorKind::AuthFailed => Self::AuthFailed,
            shuli_wifi::WifiErrorKind::WrongPassword => Self::WrongPassword,
            shuli_wifi::WifiErrorKind::KeyInstallFailed => {
                Self::KeyInstallFailed
            }
            shuli_wifi::WifiErrorKind::SaeFailed => Self::SaeFailed,
            shuli_wifi::WifiErrorKind::HandshakeFailed => Self::HandshakeFailed,
            shuli_wifi::WifiErrorKind::SsidNotFound => Self::SsidNotFound,
            shuli_wifi::WifiErrorKind::InvalidConfig => Self::InvalidConfig,
            shuli_wifi::WifiErrorKind::NetlinkDecode => Self::NetlinkDecode,
            shuli_wifi::WifiErrorKind::Roaming => Self::Roaming,
            shuli_wifi::WifiErrorKind::NoSupport => Self::NoSupport,
            _ => Self::ConnectFailed,
        }
    }
}

impl From<shuli_wifi::WifiError> for DaemonError {
    fn from(error: shuli_wifi::WifiError) -> Self {
        let kind = DaemonErrorKind::from(error.kind);
        let msg = match error.iface_name {
            Some(iface_name) => format!("[{iface_name}] {}", error.msg),
            None => error.msg,
        };
        Self::new(kind, msg)
    }
}

impl From<shuli_wired::WiredErrorKind> for DaemonErrorKind {
    fn from(kind: shuli_wired::WiredErrorKind) -> Self {
        match kind {
            shuli_wired::WiredErrorKind::InvalidConfig => Self::InvalidConfig,
            shuli_wired::WiredErrorKind::Io => Self::Io,
            shuli_wired::WiredErrorKind::InterfaceNotFound => {
                Self::InterfaceNotFound
            }
            shuli_wired::WiredErrorKind::HandshakeFailed => {
                Self::HandshakeFailed
            }
            shuli_wired::WiredErrorKind::AuthFailed => Self::AuthFailed,
            shuli_wired::WiredErrorKind::WrongPassword => Self::WrongPassword,
            _ => Self::HandshakeFailed,
        }
    }
}

impl From<shuli_wired::WiredError> for DaemonError {
    fn from(error: shuli_wired::WiredError) -> Self {
        Self::new(error.kind.into(), error.msg)
    }
}

impl From<shuli_ipsec::IpsecError> for DaemonError {
    fn from(error: shuli_ipsec::IpsecError) -> Self {
        let kind = match error.kind {
            shuli_ipsec::IpsecErrorKind::Config => {
                DaemonErrorKind::InvalidConfig
            }
            shuli_ipsec::IpsecErrorKind::Authentication
            | shuli_ipsec::IpsecErrorKind::Identity => {
                DaemonErrorKind::AuthFailed
            }
            shuli_ipsec::IpsecErrorKind::Timeout => {
                DaemonErrorKind::ConnectFailed
            }
            shuli_ipsec::IpsecErrorKind::Io => DaemonErrorKind::Io,
            shuli_ipsec::IpsecErrorKind::NoSupport => {
                DaemonErrorKind::NoSupport
            }
            _ => DaemonErrorKind::ConnectFailed,
        };
        Self::new(kind, error.to_string())
    }
}
