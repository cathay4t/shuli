# SPDX-License-Identifier: Apache-2.0

"""Packet capture and protocol assertions for interop tests."""

from __future__ import annotations

import os
import signal
import struct
import subprocess
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .env import run_path

RADIOTAP_LINKTYPE = 127
IEEE80211_LINKTYPE = 105
ETHERNET_LINKTYPE = 1
LINUX_SLL_LINKTYPE = 113
LINUX_SLL2_LINKTYPE = 276
ARPHRD_ETHER = 1
ARPHRD_IEEE80211_RADIOTAP = 803
SNAP_PREFIX = b"\xaa\xaa\x03\x00\x00\x00"
EAPOL_ETHERTYPE = 0x888E
IPV4_ETHERTYPE = 0x0800
EAP_TYPE_TLS = 13
SAE_AUTH_ALGORITHM = 3


@dataclass
class PacketSummary:
    eapol_key: bool = False
    eap_tls: bool = False
    sae_commit: bool = False
    sae_confirm: bool = False
    reassociation: bool = False
    dhcp: bool = False


@dataclass
class CaptureSummary:
    frames: int = 0
    linktype: int | None = None
    packets: PacketSummary = field(default_factory=PacketSummary)


@dataclass(frozen=True)
class PcapRecord:
    timestamp: float
    frame: bytes


def _read_pcap_records(path: Path) -> tuple[int, list[PcapRecord]]:
    data = path.read_bytes()
    if len(data) < 24:
        raise RuntimeError(f"pcap {path} is missing its global header")
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian = ">"
    else:
        raise RuntimeError(f"pcap {path} has unsupported magic {magic!r}")
    _, _, _, _, _, linktype = struct.unpack(
        endian + "HHIIII", data[4:24]
    )
    records: list[PcapRecord] = []
    offset = 24
    while offset < len(data):
        if len(data) - offset < 16:
            break
        seconds, fraction, included, _ = struct.unpack(
            endian + "IIII", data[offset : offset + 16]
        )
        offset += 16
        end = offset + included
        if end > len(data):
            break
        records.append(
            PcapRecord(
                timestamp=seconds + fraction / 1_000_000,
                frame=data[offset:end],
            )
        )
        offset = end
    return linktype, records


def _strip_radiotap(frame: bytes) -> bytes:
    if len(frame) < 4:
        return frame
    header_len = int.from_bytes(frame[2:4], "little")
    if header_len > len(frame):
        return b""
    return frame[header_len:]


def _parse_auth(body: bytes, summary: PacketSummary) -> None:
    if len(body) < 4:
        return
    algorithm = int.from_bytes(body[0:2], "little")
    transaction = int.from_bytes(body[2:4], "little")
    if algorithm != SAE_AUTH_ALGORITHM:
        return
    if transaction == 1:
        summary.sae_commit = True
    elif transaction == 2:
        summary.sae_confirm = True


def _parse_eapol(payload: bytes, summary: PacketSummary) -> None:
    if len(payload) < 4:
        return
    packet_type = payload[1]
    length = int.from_bytes(payload[2:4], "big")
    body = payload[4 : 4 + length]
    if packet_type == 3:
        summary.eapol_key = True
    elif packet_type == 0 and len(body) >= 5:
        if body[0] in {1, 2} and body[4] == EAP_TYPE_TLS:
            summary.eap_tls = True


def _parse_ipv4(payload: bytes, summary: PacketSummary) -> None:
    if len(payload) < 28:
        return
    ihl = (payload[0] & 0x0F) * 4
    if payload[0] >> 4 != 4 or ihl < 20 or len(payload) < ihl + 8:
        return
    if payload[9] != 17:
        return
    src_port, dst_port = struct.unpack("!HH", payload[ihl : ihl + 4])
    if {src_port, dst_port} & {67, 68}:
        summary.dhcp = True


def _parse_80211(frame: bytes, summary: PacketSummary) -> None:
    if len(frame) < 2:
        return
    frame_control = int.from_bytes(frame[0:2], "little")
    frame_type = (frame_control >> 2) & 0x03
    subtype = (frame_control >> 4) & 0x0F
    if frame_type == 0:
        if subtype == 11 and len(frame) >= 28:
            _parse_auth(frame[24:], summary)
        elif subtype == 2:
            summary.reassociation = True
        return
    if frame_type != 2:
        return
    for offset in range(24, min(len(frame) - 8, 64)):
        if frame[offset : offset + 6] != SNAP_PREFIX:
            continue
        ethertype = int.from_bytes(frame[offset + 6 : offset + 8], "big")
        payload = frame[offset + 8 :]
        if ethertype == EAPOL_ETHERTYPE:
            _parse_eapol(payload, summary)
        elif ethertype == IPV4_ETHERTYPE:
            _parse_ipv4(payload, summary)
        return


def _parse_ethernet(frame: bytes, summary: PacketSummary) -> None:
    if len(frame) < 14:
        return
    ethertype = int.from_bytes(frame[12:14], "big")
    payload = frame[14:]
    if ethertype == EAPOL_ETHERTYPE:
        _parse_eapol(payload, summary)
    elif ethertype == IPV4_ETHERTYPE:
        _parse_ipv4(payload, summary)


def _parse_sll(frame: bytes, summary: PacketSummary, header_len: int) -> None:
    if len(frame) < header_len:
        return
    hatype = int.from_bytes(frame[8:10], "big")
    payload = frame[header_len:]
    if hatype == ARPHRD_ETHER:
        _parse_ethernet(payload, summary)
    elif hatype == ARPHRD_IEEE80211_RADIOTAP:
        _parse_80211(_strip_radiotap(payload), summary)
    else:
        _parse_80211(payload, summary)


def summarize_frames(
    frames: list[bytes], linktype: int
) -> CaptureSummary:
    summary = CaptureSummary(frames=len(frames), linktype=linktype)
    for frame in frames:
        if linktype == RADIOTAP_LINKTYPE:
            _parse_80211(_strip_radiotap(frame), summary.packets)
        elif linktype == IEEE80211_LINKTYPE:
            _parse_80211(frame, summary.packets)
        elif linktype == ETHERNET_LINKTYPE:
            _parse_ethernet(frame, summary.packets)
        elif linktype == LINUX_SLL_LINKTYPE:
            _parse_sll(frame, summary.packets, 16)
        elif linktype == LINUX_SLL2_LINKTYPE:
            _parse_sll(frame, summary.packets, 20)
    return summary


def summarize_pcap(path: Path) -> CaptureSummary:
    linktype, records = _read_pcap_records(path)
    return summarize_frames(
        [record.frame for record in records], linktype
    )


def assert_scenario_packets(path: Path, scenario) -> CaptureSummary:
    summary = summarize_pcap(path)
    assert_scenario_summary(summary, scenario, f"{scenario.key} {path}")
    return summary


def assert_scenario_summary(summary: CaptureSummary, scenario, label: str):
    packets = summary.packets
    if scenario.security == "open":
        assert summary.frames > 0, f"{label}: captured no frames"
        return
    assert packets.eapol_key, f"{label}: no EAPOL key frame"
    if scenario.security == "sae":
        assert packets.sae_commit, f"{label}: no SAE commit"
        assert packets.sae_confirm, f"{label}: no SAE confirm"
    if scenario.is_enterprise:
        assert packets.eap_tls, f"{label}: no EAP-TLS frame"


@dataclass(frozen=True)
class PendingCapture:
    scenario: object
    start: float
    end: float


class PacketCapture:
    def __init__(self, name: str, interface: str = "any"):
        self.path = Path(run_path(f"{name}.pcap"))
        self.log_path = Path(run_path(f"{name}-tcpdump.log"))
        self.interface = interface
        self.proc: subprocess.Popen | None = None
        self.log = None

    def start(self) -> None:
        self.path.unlink(missing_ok=True)
        self.log = self.log_path.open("w")
        self.proc = subprocess.Popen(
            [
                "tcpdump",
                "-i",
                self.interface,
                "-U",
                "-n",
                "-s",
                "0",
                "-w",
                str(self.path),
            ],
            stdout=self.log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        time.sleep(0.2)
        if self.proc.poll() is not None:
            raise RuntimeError(self._failure("tcpdump exited during startup"))

    def stop(self) -> None:
        if self.proc is not None:
            if self.proc.poll() is None:
                os.killpg(self.proc.pid, signal.SIGINT)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
            self.proc = None
        if self.log is not None:
            self.log.close()
            self.log = None
        if not self.path.exists():
            raise RuntimeError(self._failure("tcpdump wrote no capture"))

    def summarize_time_window(
        self, start: float, end: float
    ) -> CaptureSummary:
        linktype, records = _read_pcap_records(self.path)
        frames = [
            record.frame
            for record in records
            if start <= record.timestamp <= end
        ]
        return summarize_frames(frames, linktype)

    def _failure(self, message: str) -> str:
        log = ""
        if self.log_path.exists():
            log = self.log_path.read_text(errors="replace")
        return f"{message}: {self.log_path}\n{log}"


class PacketAssertions:
    """Collect per-test capture windows and verify after tcpdump stops."""

    def __init__(self, capture: PacketCapture):
        self.capture = capture
        self.pending: list[PendingCapture] = []

    @contextmanager
    def expect_packets(self, scenario):
        start = time.time()
        yield
        self.pending.append(
            PendingCapture(scenario=scenario, start=start, end=time.time())
        )

    def verify(self) -> None:
        self.capture.stop()
        errors = []
        for pending in self.pending:
            label = f"{pending.scenario.key} capture {self.capture.path}"
            summary = self.capture.summarize_time_window(
                pending.start, pending.end
            )
            try:
                assert_scenario_summary(summary, pending.scenario, label)
            except AssertionError as error:
                errors.append(str(error))
        if errors:
            raise AssertionError("\n".join(errors))


@contextmanager
def capture_packets(name: str):
    capture = PacketCapture(name)
    capture.start()
    try:
        yield capture
    finally:
        capture.stop()
