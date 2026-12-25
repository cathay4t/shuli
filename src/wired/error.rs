// SPDX-License-Identifier: Apache-2.0

use std::{fmt, io};

use shuli_core::{CoreError, CoreErrorKind};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WiredErrorKind {
    InvalidConfig,
    Io,
    InterfaceNotFound,
    HandshakeFailed,
    AuthFailed,
    WrongPassword,
}

impl fmt::Display for WiredErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidConfig => "invalid-config",
            Self::Io => "io",
            Self::InterfaceNotFound => "interface-not-found",
            Self::HandshakeFailed => "handshake-failed",
            Self::AuthFailed => "auth-failed",
            Self::WrongPassword => "wrong-password",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WiredError {
    pub kind: WiredErrorKind,
    pub msg: String,
}

impl WiredError {
    pub fn new(kind: WiredErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }
}

impl fmt::Display for WiredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for WiredError {}

impl From<CoreError> for WiredError {
    fn from(e: CoreError) -> Self {
        let kind = match e.kind {
            CoreErrorKind::InvalidConfig => WiredErrorKind::InvalidConfig,
            CoreErrorKind::HandshakeFailed => WiredErrorKind::HandshakeFailed,
            CoreErrorKind::SaeFailed => WiredErrorKind::HandshakeFailed,
            CoreErrorKind::AuthFailed => WiredErrorKind::AuthFailed,
            CoreErrorKind::WrongPassword => WiredErrorKind::WrongPassword,
            _ => WiredErrorKind::HandshakeFailed,
        };
        Self::new(kind, e.msg)
    }
}

impl From<io::Error> for WiredError {
    fn from(e: io::Error) -> Self {
        Self::new(WiredErrorKind::Io, e.to_string())
    }
}
