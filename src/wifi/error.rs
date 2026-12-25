// SPDX-License-Identifier: Apache-2.0

use std::{fmt, io};

use shuli_core::{CoreError, CoreErrorKind};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WifiErrorKind {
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
    InvalidConfig,
    NetlinkDecode,
    Roaming,
    NoSupport,
}

impl fmt::Display for WifiErrorKind {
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
pub struct WifiError {
    pub kind: WifiErrorKind,
    pub msg: String,
    pub iface_name: Option<String>,
    /// SSID the error is about, when known (e.g. the network a
    /// [`WifiErrorKind::NoSupport`] scan result rejected).
    pub ssid: Option<String>,
}

impl WifiError {
    pub fn new(kind: WifiErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
            iface_name: None,
            ssid: None,
        }
    }

    /// Attach the interface the error belongs to.
    pub fn with_iface_name(mut self, iface_name: impl Into<String>) -> Self {
        self.iface_name = Some(iface_name.into());
        self
    }

    /// Attach the SSID the error belongs to.
    pub fn with_ssid(mut self, ssid: impl Into<String>) -> Self {
        self.ssid = Some(ssid.into());
        self
    }

    /// A credential failure against a password-protected network.
    pub fn wrong_password(ssid: &str) -> Self {
        Self::new(
            WifiErrorKind::WrongPassword,
            format!("wrong password for SSID '{ssid}'"),
        )
    }
}

impl fmt::Display for WifiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.iface_name {
            Some(iface_name) => {
                write!(f, "[{iface_name}] {}: {}", self.kind, self.msg)
            }
            None => write!(f, "{}: {}", self.kind, self.msg),
        }
    }
}

impl std::error::Error for WifiError {}

impl From<CoreError> for WifiError {
    fn from(e: CoreError) -> Self {
        let kind = match e.kind {
            CoreErrorKind::InvalidConfig => WifiErrorKind::InvalidConfig,
            CoreErrorKind::HandshakeFailed => WifiErrorKind::HandshakeFailed,
            CoreErrorKind::SaeFailed => WifiErrorKind::SaeFailed,
            CoreErrorKind::AuthFailed => WifiErrorKind::AuthFailed,
            CoreErrorKind::WrongPassword => WifiErrorKind::WrongPassword,
            _ => WifiErrorKind::HandshakeFailed,
        };
        Self::new(kind, e.msg)
    }
}

impl From<io::Error> for WifiError {
    fn from(e: io::Error) -> Self {
        Self::new(WifiErrorKind::Io, e.to_string())
    }
}

impl From<wl_nl80211::Nl80211Error> for WifiError {
    fn from(e: wl_nl80211::Nl80211Error) -> Self {
        Self::new(WifiErrorKind::Nl80211, e.to_string())
    }
}

impl From<netlink_packet_core::DecodeError> for WifiError {
    fn from(e: netlink_packet_core::DecodeError) -> Self {
        Self::new(WifiErrorKind::NetlinkDecode, e.to_string())
    }
}
