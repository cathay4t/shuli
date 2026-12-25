// SPDX-License-Identifier: Apache-2.0

use std::{fmt, io};

use shuli_core::{CoreError, CoreErrorKind};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApErrorKind {
    InvalidConfig,
    Nl80211,
    Io,
    InterfaceNotFound,
    HandshakeFailed,
    AuthFailed,
    WrongPassword,
    SaeFailed,
    NoSupport,
}

impl fmt::Display for ApErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidConfig => "invalid-config",
            Self::Nl80211 => "nl80211",
            Self::Io => "io",
            Self::InterfaceNotFound => "interface-not-found",
            Self::HandshakeFailed => "handshake-failed",
            Self::AuthFailed => "auth-failed",
            Self::WrongPassword => "wrong-password",
            Self::SaeFailed => "sae-failed",
            Self::NoSupport => "no-support",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApError {
    pub kind: ApErrorKind,
    pub msg: String,
}

impl ApError {
    pub fn new(kind: ApErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }
}

impl fmt::Display for ApError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for ApError {}

impl From<CoreError> for ApError {
    fn from(e: CoreError) -> Self {
        let kind = match e.kind {
            CoreErrorKind::InvalidConfig => ApErrorKind::InvalidConfig,
            CoreErrorKind::HandshakeFailed => ApErrorKind::HandshakeFailed,
            CoreErrorKind::SaeFailed => ApErrorKind::SaeFailed,
            CoreErrorKind::AuthFailed => ApErrorKind::AuthFailed,
            CoreErrorKind::WrongPassword => ApErrorKind::WrongPassword,
            _ => ApErrorKind::HandshakeFailed,
        };
        Self::new(kind, e.msg)
    }
}

impl From<io::Error> for ApError {
    fn from(e: io::Error) -> Self {
        Self::new(ApErrorKind::Io, e.to_string())
    }
}

impl From<wl_nl80211::Nl80211Error> for ApError {
    fn from(e: wl_nl80211::Nl80211Error) -> Self {
        Self::new(ApErrorKind::Nl80211, e.to_string())
    }
}
