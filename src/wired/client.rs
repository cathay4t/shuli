// SPDX-License-Identifier: Apache-2.0

//! Unified wired client: 802.1X/EAP and MACsec/MKA.

use shuli_core::{EapConfig, ErrorKind, WifiError};

use crate::{
    eap::{EapClient, EapState},
    mka::{MacsecConfig, MkaSession},
};

/// Authentication mode for a wired port.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WiredAuth {
    /// Wired 802.1X with EAP-TLS.
    Eap(EapConfig),
    /// MACsec with MKA (pre-shared CAK).
    Macsec(MacsecConfig),
}

/// Connection state of a wired port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WiredState {
    /// Socket ready; nothing sent yet.
    Init,
    /// EAP exchange in progress.
    Authenticating,
    /// EAP succeeded; MKA/MACsec is being established.
    Securing,
    /// Port authorized (EAP) or MACsec data path secured (MKA).
    Connected,
    /// Authentication or MKA failed; retry with a fresh client.
    Failed,
}

enum Mode {
    Eap(Box<EapClient>),
    Macsec(Box<MkaSession>),
}

/// A wired 802.1X/MACsec client for one Ethernet interface.
#[non_exhaustive]
pub struct WiredClient {
    mode: Mode,
    state: WiredState,
}

impl WiredClient {
    // coverage: integration-only-start
    /// Create a wired 802.1X/EAP client (compatibility constructor).
    pub fn init(iface_name: &str, eap: &EapConfig) -> Result<Self, WifiError> {
        Self::init_with_auth(iface_name, WiredAuth::Eap(eap.clone()))
    }

    /// Create a wired client for the selected authentication mode.
    pub fn init_with_auth(
        iface_name: &str,
        auth: WiredAuth,
    ) -> Result<Self, WifiError> {
        let mode = match auth {
            WiredAuth::Eap(eap) => {
                Mode::Eap(Box::new(EapClient::init(iface_name, &eap)?))
            }
            WiredAuth::Macsec(config) => {
                Mode::Macsec(Box::new(MkaSession::new(iface_name, &config)?))
            }
        };
        Ok(Self {
            mode,
            state: WiredState::Init,
        })
    }
    // coverage: integration-only-end

    pub fn state(&self) -> WiredState {
        self.state
    }

    fn map_eap_state(state: EapState) -> WiredState {
        match state {
            EapState::Init => WiredState::Init,
            EapState::Authenticating => WiredState::Authenticating,
            EapState::Connected => WiredState::Connected,
            EapState::Failed => WiredState::Failed,
        }
    }

    /// Report that the physical link went down. EAP drops its
    /// authentication state; MACsec requires a fresh client because
    /// its raw socket and security associations are link-bound.
    pub fn link_down(&mut self) -> WiredState {
        self.state = match &mut self.mode {
            Mode::Eap(client) => Self::map_eap_state(client.link_down()),
            Mode::Macsec(_) => WiredState::Failed,
        };
        self.state
    }

    /// Report that the physical link returned. EAP starts a fresh
    /// exchange; MACsec must be recreated by the caller.
    pub fn link_up(&mut self) -> Result<WiredState, WifiError> {
        self.state = match &mut self.mode {
            Mode::Eap(client) => Self::map_eap_state(client.link_up()?),
            Mode::Macsec(_) => {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "MACsec link recovery requires recreating the client",
                ));
            }
        };
        Ok(self.state)
    }

    /// Start a fresh EAP authentication exchange.
    pub fn reauthenticate(&mut self) -> Result<WiredState, WifiError> {
        self.state = match &mut self.mode {
            Mode::Eap(client) => Self::map_eap_state(client.reauthenticate()?),
            Mode::Macsec(_) => {
                return Err(WifiError::new(
                    ErrorKind::InvalidConfig,
                    "MKA reauthentication uses SAK rotation",
                ));
            }
        };
        Ok(self.state)
    }

    // coverage: integration-only-start
    /// Release resources: remove the MACsec netdev and its SAs.
    pub async fn shutdown(&mut self) -> Result<(), WifiError> {
        match &mut self.mode {
            Mode::Eap(_) => Ok(()),
            Mode::Macsec(session) => session.shutdown().await,
        }
    }
    // coverage: integration-only-end

    // coverage: integration-only-start
    /// Advance the wired authentication flow by one step.
    pub async fn run(&mut self) -> Result<WiredState, WifiError> {
        self.state = match &mut self.mode {
            Mode::Eap(client) => Self::map_eap_state(client.run().await?),
            Mode::Macsec(session) => {
                if session.run().await? {
                    WiredState::Connected
                } else {
                    WiredState::Securing
                }
            }
        };
        Ok(self.state)
    }
    // coverage: integration-only-end
}
