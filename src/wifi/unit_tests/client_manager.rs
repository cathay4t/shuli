// SPDX-License-Identifier: Apache-2.0

use super::{WifiLinkStatus, WifiState, link_status_for_state};

#[test]
fn link_status_distinguishes_scanning_from_association() {
    assert_eq!(
        link_status_for_state(WifiState::Init),
        WifiLinkStatus::Disconnected
    );
    for state in [WifiState::Scanning, WifiState::SchedScanWait] {
        assert_eq!(
            link_status_for_state(state),
            WifiLinkStatus::Scanning,
            "{state:?}"
        );
    }
    assert_eq!(
        link_status_for_state(WifiState::Authenticating),
        WifiLinkStatus::Connecting
    );
    for state in [
        WifiState::ConnectedWithoutOffloadRekey,
        WifiState::ConnectedWithOffloadRekey,
    ] {
        assert_eq!(
            link_status_for_state(state),
            WifiLinkStatus::Connected,
            "{state:?}"
        );
    }
    for state in [WifiState::Failed, WifiState::FailedAuthentication] {
        assert_eq!(
            link_status_for_state(state),
            WifiLinkStatus::Retrying,
            "{state:?}"
        );
    }
}
