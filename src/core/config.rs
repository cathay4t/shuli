// SPDX-License-Identifier: Apache-2.0

/// EAP credential configuration: identity, certificate
/// paths, and the TLS server name used for certificate validation.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct EapConfig {
    /// EAP identity (outer identity) sent in the Identity exchange.
    pub identity: String,
    /// PEM CA certificate used to validate the EAP server.
    pub ca_cert: Option<std::path::PathBuf>,
    /// PEM client certificate (EAP-TLS).
    pub client_cert: Option<std::path::PathBuf>,
    /// PEM client private key (EAP-TLS).
    pub client_key: Option<std::path::PathBuf>,
    /// TLS server name for certificate validation (SNI / SAN match).
    pub server_name: Option<String>,
}

impl EapConfig {
    /// Create an EAP credential configuration with the outer identity.
    pub fn new(identity: impl Into<String>) -> Self {
        Self {
            identity: identity.into(),
            ..Self::default()
        }
    }

    /// Set the PEM CA certificate path.
    pub fn with_ca_cert(
        mut self,
        path: impl Into<Option<std::path::PathBuf>>,
    ) -> Self {
        self.ca_cert = path.into();
        self
    }

    /// Set the PEM client certificate path.
    pub fn with_client_cert(
        mut self,
        path: impl Into<Option<std::path::PathBuf>>,
    ) -> Self {
        self.client_cert = path.into();
        self
    }

    /// Set the PEM client private key path.
    pub fn with_client_key(
        mut self,
        path: impl Into<Option<std::path::PathBuf>>,
    ) -> Self {
        self.client_key = path.into();
        self
    }

    /// Set the TLS server name used for certificate validation.
    pub fn with_server_name(mut self, name: impl Into<Option<String>>) -> Self {
        self.server_name = name.into();
        self
    }
}
