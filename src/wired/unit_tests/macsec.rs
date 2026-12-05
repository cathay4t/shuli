// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn installed_sa_packet_numbers_are_not_reapplied() {
    let mut desired = NlMacsecConfig::new(3);
    let mut tx_sa = MacsecSaConfig::new(1);
    tx_sa.pn = Some(1);
    let mut other_tx_sa = MacsecSaConfig::new(2);
    other_tx_sa.pn = Some(7);
    desired.tx_sa = Some(vec![tx_sa, other_tx_sa]);

    forget_tx_sa_pn(&mut desired, 1);

    let tx_sas = desired.tx_sa.as_ref().unwrap();
    assert_eq!(tx_sas[0].pn, None);
    assert_eq!(tx_sas[1].pn, Some(7));

    let sci = 0x1122_3344_5566_7788;
    let mut rx_sa = MacsecSaConfig::new(1);
    rx_sa.pn = Some(1);
    let mut rx_sc = MacsecRxScConfig::new(sci);
    rx_sc.sa_list = Some(vec![rx_sa]);
    desired.rx_sc = Some(vec![rx_sc]);

    forget_rx_sa_pn(&mut desired, sci, 1);

    let rx_scs = desired.rx_sc.as_ref().unwrap();
    assert_eq!(rx_scs[0].sa_list.as_ref().unwrap()[0].pn, None);
}
