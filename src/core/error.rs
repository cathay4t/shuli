// SPDX-License-Identifier: Apache-2.0

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoreErrorKind {
    InvalidConfig,
    HandshakeFailed,
    SaeFailed,
    AuthFailed,
    WrongPassword,
}

impl fmt::Display for CoreErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::InvalidConfig => "invalid-config",
            Self::HandshakeFailed => "handshake-failed",
            Self::SaeFailed => "sae-failed",
            Self::AuthFailed => "auth-failed",
            Self::WrongPassword => "wrong-password",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CoreError {
    pub kind: CoreErrorKind,
    pub msg: String,
}

impl CoreError {
    pub fn new(kind: CoreErrorKind, msg: impl Into<String>) -> Self {
        Self {
            kind,
            msg: msg.into(),
        }
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.msg)
    }
}

impl std::error::Error for CoreError {}
