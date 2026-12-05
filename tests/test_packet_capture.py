# SPDX-License-Identifier: Apache-2.0

"""Hermetic checks for the on-air packet capture assertions."""

import struct

from .testlib.packet_capture import summarize_pcap
from .testlib.scenario import SCENARIOS


def _pcap(frames: list[bytes], linktype: int = 127) -> bytes:
    header = b"\xd4\xc3\xb2\xa1" + struct.pack(
        "<HHIIII", 2, 4, 0, 0, 65535, linktype
    )
    records = []
    for index, frame in enumerate(frames):
        records.append(
            struct.pack("<IIII", index, 0, len(frame), len(frame)) + frame
        )
    return header + b"".join(records)


def _radiotap(frame: bytes) -> bytes:
    return b"\x00\x00\x08\x00\x00\x00\x00\x00" + frame


def _data_frame(ethertype: int, payload: bytes) -> bytes:
    header = b"\x08\x00" + b"\x00" * 22
    snap = b"\xaa\xaa\x03\x00\x00\x00" + ethertype.to_bytes(2, "big")
    return header + snap + payload


def _auth_frame(transaction: int) -> bytes:
    header = b"\xb0\x00" + b"\x00" * 22
    body = struct.pack("<HHH", 3, transaction, 0)
    return header + body


def _eapol_eap(payload: bytes) -> bytes:
    return b"\x02\x00" + len(payload).to_bytes(2, "big") + payload


def _eapol_key() -> bytes:
    body = b"\x00" * 8
    return b"\x02\x03" + len(body).to_bytes(2, "big") + body


def _reassoc_frame() -> bytes:
    return b"\x20\x00" + b"\x00" * 22


def _dhcp_ipv4() -> bytes:
    udp = struct.pack("!HHHH", 68, 67, 8, 0)
    ip = bytearray(20)
    ip[0] = 0x45
    ip[2:4] = (20 + len(udp)).to_bytes(2, "big")
    ip[8] = 64
    ip[9] = 17
    return bytes(ip) + udp


def _dhcp_frame() -> bytes:
    return _data_frame(0x0800, _dhcp_ipv4())


def _ethernet_dhcp_frame() -> bytes:
    return b"\x00" * 12 + b"\x08\x00" + _dhcp_ipv4()


def test_pcap_summary_detects_wifi_protocol_frames(tmp_path):
    path = tmp_path / "packets.pcap"
    eap_tls = bytes([2, 1, 0, 9, 13, 0, 0, 0, 0])
    path.write_bytes(
        _pcap(
            [
                _radiotap(_auth_frame(1)),
                _radiotap(_auth_frame(2)),
                _radiotap(_data_frame(0x888E, _eapol_key())),
                _radiotap(_data_frame(0x888E, _eapol_eap(eap_tls))),
                _radiotap(_reassoc_frame()),
                _radiotap(_dhcp_frame()),
            ]
        )
    )
    summary = summarize_pcap(path)
    assert summary.frames == 6
    assert summary.packets.sae_commit
    assert summary.packets.sae_confirm
    assert summary.packets.eapol_key
    assert summary.packets.eap_tls
    assert summary.packets.reassociation
    assert summary.packets.dhcp


def test_scenario_matrix_names_stay_stable():
    sae = next(item for item in SCENARIOS if item.key == "sae-h2e")
    assert sae.security == "sae"
    enterprise = next(
        item for item in SCENARIOS if item.key == "wpa2-enterprise"
    )
    assert enterprise.is_enterprise


def _sll2(payload: bytes, hatype: int, protocol: int) -> bytes:
    header = protocol.to_bytes(2, "big") + b"\x00\x00"
    header += (7).to_bytes(4, "big")
    header += hatype.to_bytes(2, "big")
    header += b"\x03\x06" + b"\x00" * 8
    return header + payload


def test_pcap_summary_handles_linux_cooked_v2_frames(tmp_path):
    path = tmp_path / "sll2.pcap"
    eap_tls = bytes([2, 1, 0, 9, 13, 0, 0, 0, 0])
    path.write_bytes(
        _pcap(
            [
                _sll2(
                    _radiotap(_auth_frame(1)),
                    803,
                    0x0004,
                ),
                _sll2(
                    _radiotap(_data_frame(0x888E, _eapol_key())),
                    803,
                    0x0004,
                ),
                _sll2(
                    _radiotap(_data_frame(0x888E, _eapol_eap(eap_tls))),
                    803,
                    0x0004,
                ),
                _sll2(_ethernet_dhcp_frame(), 1, 0x0800),
            ],
            linktype=276,
        )
    )
    summary = summarize_pcap(path)
    assert summary.packets.sae_commit
    assert summary.packets.eapol_key
    assert summary.packets.eap_tls
    assert summary.packets.dhcp
