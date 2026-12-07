// SPDX-License-Identifier: Apache-2.0

//! Unified wired client: 802.1X/EAP and MACsec/MKA.

use shuli_core::{EapConfig, ErrorKind, WifiError};

use crate::{
    eap::{EapClient, EapState},
    mka::{
        MacsecConfig, MacsecEapConfig, MkaSession, derive_eap_cak_len,
        derive_eap_ckn,
    },
};

/// Authentication mode for a wired port.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum WiredAuth {
    /// Wired 802.1X with EAP-TLS.
    Eap(EapConfig),
    /// Wired 802.1X followed by MACsec/MKA using EAP-derived keys.
    EapMacsec {
        eap: EapConfig,
        macsec: MacsecEapConfig,
    },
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
    EapMacsec(Box<EapMacsec>),
    Macsec(Box<MkaSession>),
}

struct EapMacsec {
    iface_name: String,
    eap: Option<EapClient>,
    config: MacsecEapConfig,
    mka: Option<MkaSession>,
}

impl EapMacsec {
    /// Derive CAK/CKN from the completed EAP exchange and start MKA.
    fn start_mka(&mut self) -> Result<(), WifiError> {
        let eap = self.eap.as_ref().ok_or_else(|| {
            WifiError::new(
                ErrorKind::HandshakeFailed,
                "EAP-MACsec has no active EAP client",
            )
        })?;
        let msk = eap.msk().ok_or_else(|| {
            WifiError::new(
                ErrorKind::HandshakeFailed,
                "EAP did not export an MSK",
            )
        })?;
        let session_id = eap.session_id().ok_or_else(|| {
            WifiError::new(
                ErrorKind::HandshakeFailed,
                "EAP did not export a Session-Id",
            )
        })?;
        let peer_mac = eap.peer_mac().ok_or_else(|| {
            WifiError::new(
                ErrorKind::HandshakeFailed,
                "EAP authenticator MAC address is unknown",
            )
        })?;
        let local_mac = eap.mac();
        let cak_len = usize::from(self.config.cak_bits / 8);
        let cak = derive_eap_cak_len(&msk, &local_mac, &peer_mac, cak_len)?;
        let ckn = derive_eap_ckn(&msk, &session_id, &local_mac, &peer_mac)?;
        let config = self.config.to_macsec_config(cak, ckn);
        self.mka = Some(MkaSession::new(&self.iface_name, &config)?);
        // The 802.1X socket is no longer needed once MKA starts.
        self.eap = None;
        Ok(())
    }

    async fn run(&mut self) -> Result<WiredState, WifiError> {
        if self.mka.is_none() {
            let eap = self.eap.as_mut().ok_or_else(|| {
                WifiError::new(
                    ErrorKind::HandshakeFailed,
                    "EAP-MACsec has no active EAP client",
                )
            })?;
            match eap.run().await? {
                EapState::Connected => self.start_mka()?,
                state => return Ok(WiredClient::map_eap_state(state)),
            }
        }
        let secured = self
            .mka
            .as_mut()
            .ok_or_else(|| {
                WifiError::new(
                    ErrorKind::HandshakeFailed,
                    "EAP-MACsec has no active MKA session",
                )
            })?
            .run()
            .await?;
        Ok(if secured {
            WiredState::Connected
        } else {
            WiredState::Securing
        })
    }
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
            WiredAuth::EapMacsec { eap, macsec } => {
                macsec.validate()?;
                Mode::EapMacsec(Box::new(EapMacsec {
                    iface_name: iface_name.to_string(),
                    eap: Some(EapClient::init(iface_name, &eap)?),
                    config: macsec,
                    mka: None,
                }))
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
            Mode::EapMacsec(client) => match client.eap.as_mut() {
                Some(eap) => Self::map_eap_state(eap.link_down()),
                None => WiredState::Failed,
            },
            Mode::Macsec(_) => WiredState::Failed,
        };
        self.state
    }

    /// Report that the physical link returned. EAP starts a fresh
    /// exchange; MACsec must be recreated by the caller.
    pub fn link_up(&mut self) -> Result<WiredState, WifiError> {
        self.state = match &mut self.mode {
            Mode::Eap(client) => Self::map_eap_state(client.link_up()?),
            Mode::EapMacsec(client) => match client.eap.as_mut() {
                Some(eap) => Self::map_eap_state(eap.link_up()?),
                None => {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        "MACsec link recovery requires recreating the client",
                    ));
                }
            },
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
            Mode::EapMacsec(client) => match client.eap.as_mut() {
                Some(eap) => Self::map_eap_state(eap.reauthenticate()?),
                None => {
                    return Err(WifiError::new(
                        ErrorKind::InvalidConfig,
                        "MKA reauthentication uses SAK rotation",
                    ));
                }
            },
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
            Mode::EapMacsec(client) => match client.mka.take() {
                Some(mut session) => session.shutdown().await,
                None => Ok(()),
            },
            Mode::Macsec(session) => session.shutdown().await,
        }
    }
    // coverage: integration-only-end

    // coverage: integration-only-start
    /// Advance the wired authentication flow by one step.
    pub async fn run(&mut self) -> Result<WiredState, WifiError> {
        self.state = match &mut self.mode {
            Mode::Eap(client) => Self::map_eap_state(client.run().await?),
            Mode::EapMacsec(client) => client.run().await?,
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
