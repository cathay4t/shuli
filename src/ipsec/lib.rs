// SPDX-License-Identifier: Apache-2.0

//! Native IKEv2 and Linux XFRM support for shuli.
//!
//! The crate has two independent public layers:
//!
//! - [`IpsecClient`] negotiates IKE/Child SAs and reports key material and
//!   address leases as opaque handles.
//! - [`XfrmManager`] installs and removes the corresponding XFRM state,
//!   policies, and XFRM interfaces.
//!
//! Neither layer assigns IP addresses, installs ordinary routes, or writes
//! DNS configuration; that remains the job of shulid or nipart.

mod client;
mod config;
mod error;
mod identity;
mod ikev2;
mod xfrm;

#[cfg(test)]
mod unit_tests;

#[cfg(all(test, feature = "xfrm-integration-tests"))]
#[path = "unit_tests/xfrm_ownership.rs"]
mod xfrm_ownership_tests;

#[cfg(all(test, feature = "strongswan-interop-tests"))]
#[path = "unit_tests/strongswan.rs"]
mod strongswan_interop_tests;

/// Alias for the EAP-TLS client configuration used by
/// [`IpsecAuthConfig::EapTls`].
pub type EapConfig = IpsecEapTlsConfig;

pub use self::{
    client::{
        IpsecChildSaHandle, IpsecChildSaRemovalReason, IpsecClient, IpsecEvent,
        IpsecLease, IpsecState,
    },
    config::{
        ChildProposal, DhGroup, EncryptionAlgorithm, IkeProposal,
        IntegrityAlgorithm, IpsecAuthConfig, IpsecCertificateConfig,
        IpsecChildConfig, IpsecChildMode, IpsecConfig, IpsecDpdConfig,
        IpsecEapTlsConfig, IpsecIkeConfig, IpsecIpNet, IpsecLocalConfig,
        IpsecPeerConfig, IpsecRekeyConfig, IpsecRemoteConfig, IpsecSecret,
        IpsecTopology, IpsecTrafficSelector, IpsecTrafficSelectorPair,
        PrfAlgorithm, ProposalSet, XfrmConfig,
    },
    error::{IpsecError, IpsecErrorKind},
    identity::IpsecIdentity,
    xfrm::{
        XfrmEvent, XfrmInstallSpec, XfrmInstalledChildSa, XfrmInterface,
        XfrmInterfaceSpec, XfrmManager,
    },
};

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing {
    //! Parser entry points used only by the out-of-tree fuzz targets.

    pub fn fragment(data: &[u8]) {
        let _ = crate::ikev2::crypto::decode_fragment(data);
    }

    pub fn ikev2(data: &[u8]) {
        let _ = crate::ikev2::codec::Message::decode(data);
        let _ = crate::ikev2::codec::IkeHeader::decode(data);
    }
}
