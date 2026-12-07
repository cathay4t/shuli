# SPDX-License-Identifier: Apache-2.0

"""Checked-in equivalence map for ``wifi_test_bed --list`` cases."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Equivalent:
    hwsim: tuple[str, ...] = ()
    unit: tuple[str, ...] = ()
    note: str = ""


TEST_BED_EQUIVALENTS = {
    "open": Equivalent(hwsim=("wifi_client_open_connect",)),
    "ht20": Equivalent(hwsim=("wifi_client_ht20_connect",)),
    "ht40": Equivalent(hwsim=("wifi_client_ht40_connect",)),
    "vht80": Equivalent(hwsim=("wifi_client_vht80_connect",)),
    "he40": Equivalent(hwsim=("wifi_client_he40_connect",)),
    "he80": Equivalent(hwsim=("wifi_client_he80_connect",)),
    "wpa2-psk": Equivalent(hwsim=("wifi_client_wpa2_psk_connect",)),
    "open-bridge": Equivalent(hwsim=("wifi_client_ap_bridge_attachment",)),
    "open-isolate": Equivalent(
        hwsim=("wifi_client_ap_isolation_blocks_station_to_station_traffic",)
    ),
    "acl-allow": Equivalent(hwsim=("wifi_client_ap_mac_allow_list",)),
    "acl-deny": Equivalent(hwsim=("wifi_client_ap_mac_deny_list",)),
    "max-num-sta": Equivalent(
        hwsim=("wifi_client_ap_rejects_station_over_limit",)
    ),
    "max-listen-interval": Equivalent(
        hwsim=("wifi_client_ap_rejects_too_large_listen_interval",)
    ),
    "ap-inactivity": Equivalent(
        hwsim=("wifi_client_ap_inactivity_expires_station",)
    ),
    "wpa2-psk-pmf-optional": Equivalent(
        hwsim=("wifi_client_wpa2_psk_pmf_connect",)
    ),
    "wpa2-psk-pmf-required": Equivalent(
        hwsim=("wifi_client_wpa2_psk_pmf_required_connect",)
    ),
    "wpa2-psk-sha256": Equivalent(
        hwsim=("wifi_client_wpa2_psk_sha256_connect",)
    ),
    "wpa2-psk-file": Equivalent(
        hwsim=("wifi_client_wpa2_per_station_psk_file",)
    ),
    "sae-h2e": Equivalent(hwsim=("wifi_client_sae_h2e_connect",)),
    "sae-hnp": Equivalent(hwsim=("wifi_client_sae_hnp_fallback",)),
    "sae-group-19": Equivalent(hwsim=("wifi_client_sae_group_configuration",)),
    "sae-group-20": Equivalent(
        hwsim=("wifi_client_sae_group_p384_p521",)
    ),
    "sae-group-21": Equivalent(
        hwsim=("wifi_client_sae_group_p384_p521",)
    ),
    "sae-password-id": Equivalent(
        hwsim=("wifi_client_sae_password_identifier",)
    ),
    "sae-ocv": Equivalent(hwsim=("wifi_client_sae_ocv_connect",)),
    "sae-beacon-prot": Equivalent(
        hwsim=("wifi_client_sae_beacon_protection_connect",)
    ),
    "sae-anti-clogging": Equivalent(
        hwsim=("wifi_client_sae_anti_clogging",)
    ),
    "sae-bip-gmac256": Equivalent(hwsim=("wifi_client_sae_bip_gmac256",)),
    "sae-transition-disable": Equivalent(
        hwsim=("wifi_client_sae_transition_disable",)
    ),
    "sae-ext-key-id": Equivalent(hwsim=("wifi_client_sae_ext_key_id",)),
    "owe": Equivalent(hwsim=("wifi_client_owe_connect",)),
    "wpa2-eap": Equivalent(hwsim=("wifi_client_wpa2_eap_connect",)),
    "wpa3-eap": Equivalent(hwsim=("wifi_client_wpa3_eap_connect",)),
    "hidden-wpa2": Equivalent(hwsim=("wifi_client_hidden_ssid_mode1_connect",)),
    "hidden-zero-length": Equivalent(
        hwsim=("wifi_client_hidden_ssid_mode1_connect",)
    ),
    "hidden-zero-contents": Equivalent(
        hwsim=("wifi_client_hidden_ssid_mode2_connect",)
    ),
    "beacon-dtim": Equivalent(hwsim=("wifi_client_ap_base_compatibility",)),
    "custom-rates": Equivalent(hwsim=("wifi_client_ap_base_compatibility",)),
    "wmm": Equivalent(hwsim=("wifi_client_ap_base_compatibility",)),
    "wmm-uapsd": Equivalent(hwsim=("wifi_client_ap_wmm_uapsd_advertisement",)),
    "group-rekey": Equivalent(hwsim=("wifi_client_wpa2_group_rekey",)),
    "ptk-rekey": Equivalent(hwsim=("wifi_client_wpa2_ptk_rekey",)),
    "pmksa-lifetime": Equivalent(
        hwsim=("wifi_client_sae_pmksa_expiry_forces_full_sae",)
    ),
    "okc-roam": Equivalent(hwsim=("wifi_client_wpa2_okc_roam",)),
    "open-5ghz": Equivalent(hwsim=("wifi_client_ap_open_5ghz_country",)),
    "acs-5ghz": Equivalent(hwsim=("wifi_client_acs_selects_a_usable_channel",)),
    "ft-psk-roam": Equivalent(hwsim=("wifi_client_ft_psk_signal_roam",)),
    "ft-psk-file": Equivalent(
        hwsim=("wifi_client_ft_psk_per_station_psk_file",)
    ),
    "ft-sae-roam": Equivalent(hwsim=("wifi_client_ft_sae_btm_roam",)),
}
