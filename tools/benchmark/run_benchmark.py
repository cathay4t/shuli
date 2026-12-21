#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Benchmark shulid/shuli-apd against wpa_supplicant/hostapd.

The benchmark runs on a two-node physical WiFi test bed.  The AP node and the
station node are reached over SSH; the WiFi data path is between the two WiFi
interfaces.  Four AP/STA combinations are exercised so each daemon is measured
against both counterparts:

  hostapd + wpa_supplicant
  hostapd + shulid
  shuli-apd + wpa_supplicant
  shuli-apd + shulid

For every combination the harness collects idle CPU/RSS, CPU/RSS during TCP
traffic in both directions, and iperf3 TCP throughput.
"""

from __future__ import annotations

import argparse
import json
import os
import select
import shlex
import statistics
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


BENCH_DIR = Path(__file__).resolve().parent
ROOT = BENCH_DIR.parent.parent
BENCH_REL_DIR = BENCH_DIR.relative_to(ROOT).as_posix()
DEFAULT_OUTPUT_DIR = BENCH_DIR / "results"
PAIR_SPECS = {
    "hostapd+wpa_supplicant": ("hostapd", "wpa_supplicant"),
    "hostapd+shulid": ("hostapd", "shulid"),
    "shuli-apd+wpa_supplicant": ("shuli-apd", "wpa_supplicant"),
    "shuli-apd+shulid": ("shuli-apd", "shulid"),
}
PAIR_ORDER = tuple(PAIR_SPECS)
SSID = "Shuli-Bench"
PSK = "shulibenchmark"
AP_IP = "192.168.177.1"
STA_IP = "192.168.177.2"
IPERF_PORT = 5201


class BenchmarkError(RuntimeError):
    pass


@dataclass
class Node:
    role: str
    host: str
    iface: str
    repo: str
    driver: str | None = None
    target_dir: str | None = None
    binary: str | None = None
    remote_dir: str = ""
    hostname: str = ""
    kernel: str = ""

    @property
    def iface_path(self) -> str:
        return f"/sys/class/net/{self.iface}"


@dataclass
class RemoteProcess:
    node: Node
    name: str
    pid_file: str
    log_file: str
    pid: int

    def stop(self, runner: "Runner") -> None:
        runner.stop_process(self)


class Runner:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.ssh_config = args.ssh_config or os.environ.get(
            "SHULI_BENCH_SSH_CONFIG"
        )
        self.ssh_options = shlex.split(
            args.ssh_options or os.environ.get("SHULI_BENCH_SSH_OPTS", "")
        )
        self.ssh_binary = os.environ.get("SHULI_BENCH_SSH", "ssh")
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        self.ap = Node(
            "ap",
            args.ap_host,
            args.ap_iface,
            args.remote_repo,
            driver=args.ap_driver,
            target_dir=args.ap_target_dir,
        )
        self.sta = Node(
            "sta",
            args.sta_host,
            args.sta_iface,
            args.remote_repo,
            driver=args.sta_driver,
            target_dir=args.sta_target_dir,
        )
        self.remote_root = (
            f"/tmp/shuli-bench-{self.run_id}-{os.getpid()}"
        )
        self.results: dict = {
            "metadata": {
                "run_id": self.run_id,
                "started_utc": datetime.now(timezone.utc).isoformat(),
                "ssid": SSID,
                "channel": args.channel,
                "wifi_mode": "2.4 GHz HT20 WPA2-PSK",
                "ap_wifi_ip": args.ap_wifi_ip,
                "sta_wifi_ip": args.sta_wifi_ip,
                "iperf_port": args.iperf_port,
                "idle_seconds": args.idle_seconds,
                "load_seconds": args.load_seconds,
                "repeats": args.repeats,
                "pairs": [],
                "environment": {},
            },
            "runs": [],
        }

    # ------------------------------------------------------------------
    # SSH / remote helpers
    # ------------------------------------------------------------------
    def ssh_argv(self, host: str, command: str) -> list[str]:
        argv = [self.ssh_binary]
        if self.ssh_config:
            argv += ["-F", self.ssh_config]
        argv += ["-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
        argv += self.ssh_options
        argv += [host, command]
        return argv

    def run_remote(
        self,
        host: str,
        command: str,
        *,
        check: bool = True,
        input_text: str | None = None,
        timeout: float | None = None,
        quiet: bool = False,
    ) -> subprocess.CompletedProcess:
        if not quiet:
            print(f"+ [{host}] {command}", flush=True)
        try:
            proc = subprocess.run(
                self.ssh_argv(host, command),
                input=input_text,
                text=True,
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as error:
            raise BenchmarkError(
                f"[{host}] command timed out: {command}"
            ) from error
        if check and proc.returncode != 0:
            raise BenchmarkError(
                f"[{host}] command failed ({proc.returncode}): {command}\n"
                f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
            )
        return proc

    def remote_ok(self, host: str, command: str) -> bool:
        proc = self.run_remote(
            host, command, check=False, quiet=True, timeout=20
        )
        return proc.returncode == 0

    def write_remote_file(self, host: str, path: str, content: str) -> None:
        parent = str(Path(path).parent)
        self.run_remote(
            host,
            f"mkdir -p {shlex.quote(parent)} && cat > {shlex.quote(path)}",
            input_text=content,
            quiet=True,
        )

    def read_remote_file(self, host: str, path: str) -> str:
        proc = self.run_remote(
            host, f"cat {shlex.quote(path)}", quiet=True
        )
        return proc.stdout

    def wait_until(
        self,
        description: str,
        predicate,
        timeout: float,
        interval: float = 0.4,
    ) -> None:
        deadline = time.monotonic() + timeout
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except Exception as error:  # noqa: BLE001 - surfaced on timeout
                last_error = error
            time.sleep(interval)
        suffix = f"; last error: {last_error}" if last_error else ""
        raise BenchmarkError(f"timed out waiting for {description}{suffix}")

    # ------------------------------------------------------------------
    # Process lifecycle
    # ------------------------------------------------------------------
    def node_process_alive(self, node: Node, pid: int) -> bool:
        return self.remote_ok(node.host, f"sudo -n kill -0 {pid}")

    def start_process(
        self,
        node: Node,
        name: str,
        command: list[str],
        *,
        sudo: bool,
        env: dict[str, str] | None = None,
        timeout: float = 20,
    ) -> RemoteProcess:
        pid_file = f"{node.remote_dir}/{name}.pid"
        log_file = f"{node.remote_dir}/{name}.log"
        argv = ["env"] + [f"{key}={value}" for key, value in (env or {}).items()]
        argv += command
        helper = [
            "python3",
            f"{node.repo}/{BENCH_REL_DIR}/launch_process.py",
            "--pid-file",
            pid_file,
            "--log-file",
            log_file,
            "--cwd",
            node.repo,
            "--",
            *argv,
        ]
        if sudo:
            helper = ["sudo", "-n", *helper]
        remote = (
            "nohup "
            + " ".join(shlex.quote(part) for part in helper)
            + " >/dev/null 2>&1 </dev/null &"
        )
        self.run_remote(node.host, remote, quiet=True, timeout=timeout)
        self.wait_until(
            f"{name} PID file",
            lambda: self.remote_ok(
                node.host, f"test -s {shlex.quote(pid_file)}"
            ),
            timeout=8,
            interval=0.1,
        )
        pid = int(self.read_remote_file(node.host, pid_file).strip())
        self.wait_until(
            f"{name} process {pid}",
            lambda: self.node_process_alive(node, pid),
            timeout=8,
            interval=0.1,
        )
        return RemoteProcess(node, name, pid_file, log_file, pid)

    def stop_process(self, process: RemoteProcess) -> None:
        node = process.node
        pid = process.pid
        self.run_remote(
            node.host,
            f"sudo -n kill -TERM {pid} 2>/dev/null || true",
            check=False,
            quiet=True,
        )
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if not self.node_process_alive(node, pid):
                break
            time.sleep(0.2)
        else:
            self.run_remote(
                node.host,
                f"sudo -n kill -KILL {pid} 2>/dev/null || true",
                check=False,
                quiet=True,
            )
        self.run_remote(
            node.host,
            f"rm -f {shlex.quote(process.pid_file)}",
            check=False,
            quiet=True,
        )

    def tail_log(self, node: Node, log_file: str, lines: int = 80) -> str:
        proc = self.run_remote(
            node.host,
            f"tail -n {lines} {shlex.quote(log_file)} 2>/dev/null || true",
            check=False,
            quiet=True,
        )
        return proc.stdout

    # ------------------------------------------------------------------
    # Environment and radio setup
    # ------------------------------------------------------------------
    def detect_driver(self, node: Node) -> str:
        proc = self.run_remote(
            node.host,
            f"readlink -f {shlex.quote(node.iface_path + '/device/driver')}",
            check=False,
            quiet=True,
        )
        path = proc.stdout.strip()
        if proc.returncode == 0 and path:
            return Path(path).name
        if node.role == "ap":
            return "mt7921u"
        return "mt7921u"

    def preflight(self) -> None:
        print("\n== Preflight ==", flush=True)
        tool_sets = (
            (
                self.ap,
                (
                    "hostapd",
                    "iperf3",
                    "iw",
                    "ip",
                    "sudo",
                    "python3",
                    "cargo",
                ),
            ),
            (
                self.sta,
                (
                    "wpa_supplicant",
                    "wpa_cli",
                    "iperf3",
                    "iw",
                    "ip",
                    "sudo",
                    "python3",
                    "cargo",
                ),
            ),
        )
        for node, tools in tool_sets:
            self.run_remote(node.host, "sudo -n true")
            missing = []
            for tool in tools:
                if not self.remote_ok(
                    node.host, f"command -v {shlex.quote(tool)} >/dev/null"
                ):
                    missing.append(tool)
            if missing:
                raise BenchmarkError(
                    f"{node.host} is missing required tools: "
                    + ", ".join(missing)
                )
            if not self.remote_ok(
                node.host, f"test -e {shlex.quote(node.iface_path)}"
            ):
                raise BenchmarkError(
                    f"{node.host}: WiFi interface {node.iface} not found"
                )
            node.hostname = self.run_remote(
                node.host, "hostname", quiet=True
            ).stdout.strip()
            node.kernel = self.run_remote(
                node.host, "uname -r", quiet=True
            ).stdout.strip()
            if node.driver is None:
                node.driver = self.detect_driver(node)
            node.remote_dir = f"{self.remote_root}/{node.role}"
            self.run_remote(
                node.host,
                f"rm -rf {shlex.quote(node.remote_dir)} && "
                f"mkdir -p {shlex.quote(node.remote_dir)}",
                quiet=True,
            )
            print(
                f"{node.role}: {node.hostname} ({node.host}) "
                f"iface={node.iface} driver={node.driver} "
                f"kernel={node.kernel}",
                flush=True,
            )

        versions = {}
        for node, commands in (
            (
                self.ap,
                {
                    "hostapd": "hostapd -v 2>&1 | head -n 2",
                    "cargo": "cargo --version",
                },
            ),
            (
                self.sta,
                {
                    "wpa_supplicant": "wpa_supplicant -v 2>&1 | head -n 2",
                    "cargo": "cargo --version",
                },
            ),
        ):
            versions[node.role] = {}
            for key, command in commands.items():
                versions[node.role][key] = self.run_remote(
                    node.host, command, check=False, quiet=True
                ).stdout.strip()
            versions[node.role]["iperf3"] = self.run_remote(
                node.host, "iperf3 --version 2>&1 | head -n 1", quiet=True
            ).stdout.strip()
            versions[node.role]["nproc"] = self.run_remote(
                node.host, "nproc", quiet=True
            ).stdout.strip()
            versions[node.role]["memory_total"] = self.run_remote(
                node.host,
                "awk '/MemTotal/ {print $2 \" KiB\"}' /proc/meminfo",
                quiet=True,
            ).stdout.strip()
            versions[node.role]["cpu_model"] = self.run_remote(
                node.host,
                "awk -F: '/model name/ {gsub(/^ +/, \"\", $2); "
                "print $2; exit}' /proc/cpuinfo",
                quiet=True,
            ).stdout.strip()
        self.results["metadata"]["environment"] = versions

    def build_binaries(self) -> None:
        if self.args.skip_build:
            self.ap.binary = (
                self.args.ap_binary
                or f"{self.ap.repo}/{self.args.ap_target_dir}/release/shuli-apd"
            )
            self.sta.binary = (
                self.args.sta_binary
                or f"{self.sta.repo}/{self.args.sta_target_dir}/release/shulid"
            )
        else:
            print("\n== Build release binaries ==", flush=True)
            package_specs = (
                (self.ap, "shuli-apd", self.args.ap_target_dir),
                (self.sta, "shulid", self.args.sta_target_dir),
            )
            for node, package, target_dir in package_specs:
                command = (
                    f"cd {shlex.quote(node.repo)} && "
                    f"cargo build --release -p {shlex.quote(package)} "
                    f"--target-dir {shlex.quote(target_dir)}"
                )
                self.run_remote(node.host, command, timeout=1800)
                node.target_dir = target_dir
                node.binary = f"{node.repo}/{target_dir}/release/{package}"
        for node in (self.ap, self.sta):
            if not self.remote_ok(
                node.host, f"test -x {shlex.quote(str(node.binary))}"
            ):
                raise BenchmarkError(
                    f"{node.host}: benchmark binary is not executable: "
                    f"{node.binary}"
                )
            print(f"{node.role} binary: {node.binary}", flush=True)

    def reset_radio(self, node: Node) -> None:
        if node.driver is None:
            raise BenchmarkError("driver is not known")
        iface = shlex.quote(node.iface)
        driver = shlex.quote(node.driver)
        path = shlex.quote(node.iface_path)
        command = f"""
set -e
if command -v nmcli >/dev/null 2>&1; then
  sudo -n nmcli device set {iface} managed no >/dev/null 2>&1 || true
fi
sudo -n rfkill unblock wifi >/dev/null 2>&1 || true
sudo -n ip link set {iface} down >/dev/null 2>&1 || true
sudo -n modprobe -r {driver} >/dev/null 2>&1 || true
sleep 0.5
sudo -n modprobe {driver} >/dev/null 2>&1 || true
for i in $(seq 1 80); do
  [ -e {path} ] && break
  sleep 0.25
done
[ -e {path} ]
if command -v nmcli >/dev/null 2>&1; then
  sudo -n nmcli device set {iface} managed no >/dev/null 2>&1 || true
fi
sudo -n iw dev {iface} set type managed >/dev/null 2>&1 || true
sudo -n ip link set {iface} up
sudo -n ip addr flush dev {iface} >/dev/null 2>&1 || true
"""
        self.run_remote(node.host, command, timeout=60, quiet=True)

    def reset_radios(self) -> None:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [
                pool.submit(self.reset_radio, self.ap),
                pool.submit(self.reset_radio, self.sta),
            ]
            for future in futures:
                future.result()

    # ------------------------------------------------------------------
    # WiFi backend startup
    # ------------------------------------------------------------------
    def hostapd_config(self, node: Node) -> str:
        control = f"{node.remote_dir}/hostapd-ctrl"
        return f"""interface={node.iface}
driver=nl80211
ctrl_interface={control}
hw_mode=g
channel={self.args.channel}
ssid={SSID}
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase={PSK}
ieee80211n=1
wmm_enabled=1
ht_capab=[HT20][SHORT-GI-20]
auth_algs=1
"""

    def shuli_apd_config(self, node: Node) -> str:
        return f"""---
control_socket: {node.remote_dir}/shuli-apd.sock
radios:
  - interface: {node.iface}
    channel: {self.args.channel}
    hw_mode: g
    ieee80211n: true
    bss:
      - ssid: {SSID}
        wmm_enabled: true
        security:
          mode: wpa2-psk
          passphrase: "{PSK}"
          pmf: disabled
"""

    def wpa_supplicant_config(self, node: Node) -> str:
        control = f"{node.remote_dir}/wpa-ctrl"
        return f"""ctrl_interface={control}
update_config=1
network={{
    ssid="{SSID}"
    key_mgmt=WPA-PSK
    psk="{PSK}"
    ieee80211w=0
    scan_freq=2412
}}
"""

    def shulid_config(self, node: Node) -> str:
        return f"""---
version: 1
wifis:
  - ssid: {SSID}
    password: "{PSK}"
    interface: {node.iface}
    roaming: false
    hints:
      frequencies-mhz: [2412]
"""

    def start_ap(self, ap_backend: str) -> tuple[RemoteProcess, float]:
        node = self.ap
        start = time.monotonic()
        if ap_backend == "hostapd":
            control = f"{node.remote_dir}/hostapd-ctrl"
            self.run_remote(
                node.host,
                f"rm -rf {shlex.quote(control)} && "
                f"mkdir -p {shlex.quote(control)}",
                quiet=True,
            )
            config_path = f"{node.remote_dir}/hostapd.conf"
            self.write_remote_file(
                node.host, config_path, self.hostapd_config(node)
            )
            process = self.start_process(
                node,
                "hostapd",
                ["hostapd", config_path],
                sudo=True,
            )
        elif ap_backend == "shuli-apd":
            config_path = f"{node.remote_dir}/shuli-apd.yml"
            self.write_remote_file(
                node.host, config_path, self.shuli_apd_config(node)
            )
            socket_path = f"{node.remote_dir}/shuli-apd.sock"
            process = self.start_process(
                node,
                "shuli-apd",
                [str(node.binary), "-c", config_path],
                sudo=True,
                env={"RUST_LOG": "info"},
            )
        else:
            raise BenchmarkError(f"unknown AP backend {ap_backend}")

        def ready() -> bool:
            if not self.node_process_alive(node, process.pid):
                raise BenchmarkError(
                    f"{ap_backend} exited during startup:\n"
                    + self.tail_log(node, process.log_file)
                )
            iw = self.run_remote(
                node.host,
                f"iw dev {shlex.quote(node.iface)} info 2>/dev/null || true",
                quiet=True,
            ).stdout
            if "type AP" not in iw:
                return False
            if ap_backend == "hostapd":
                log = self.tail_log(node, process.log_file, lines=20)
                return "AP-ENABLED" in log
            return self.remote_ok(
                node.host,
                f"test -S {shlex.quote(socket_path)}",
            )

        try:
            self.wait_until(f"{ap_backend} AP ready", ready, timeout=25)
            self.assign_ip(node, self.args.ap_wifi_ip)
        except BaseException:
            self.stop_process(process)
            raise
        return process, time.monotonic() - start

    def start_sta(self, sta_backend: str) -> tuple[RemoteProcess, float]:
        node = self.sta
        start = time.monotonic()
        if sta_backend == "wpa_supplicant":
            control = f"{node.remote_dir}/wpa-ctrl"
            self.run_remote(
                node.host,
                f"rm -rf {shlex.quote(control)} && "
                f"mkdir -p {shlex.quote(control)}",
                quiet=True,
            )
            config_path = f"{node.remote_dir}/wpa.conf"
            self.write_remote_file(
                node.host, config_path, self.wpa_supplicant_config(node)
            )
            process = self.start_process(
                node,
                "wpa_supplicant",
                [
                    "wpa_supplicant",
                    "-i",
                    node.iface,
                    "-c",
                    config_path,
                    "-D",
                    "nl80211",
                ],
                sudo=True,
            )

            def connected() -> bool:
                if not self.node_process_alive(node, process.pid):
                    raise BenchmarkError(
                        "wpa_supplicant exited during connection:\n"
                        + self.tail_log(node, process.log_file)
                    )
                status = self.run_remote(
                    node.host,
                    "sudo -n wpa_cli "
                    f"-p {shlex.quote(control)} -i {shlex.quote(node.iface)} "
                    "status 2>/dev/null || true",
                    quiet=True,
                ).stdout
                return "wpa_state=COMPLETED" in status

        elif sta_backend == "shulid":
            config_path = f"{node.remote_dir}/shulid.yml"
            self.write_remote_file(
                node.host, config_path, self.shulid_config(node)
            )
            process = self.start_process(
                node,
                "shulid",
                [str(node.binary), config_path],
                sudo=True,
                env={"RUST_LOG": "info"},
            )

            def connected() -> bool:
                if not self.node_process_alive(node, process.pid):
                    raise BenchmarkError(
                        "shulid exited during connection:\n"
                        + self.tail_log(node, process.log_file)
                    )
                log = self.read_remote_file(node.host, process.log_file)
                return "connection established" in log

        else:
            raise BenchmarkError(f"unknown STA backend {sta_backend}")

        try:
            self.wait_until(
                f"{sta_backend} connected", connected, timeout=35
            )
            self.assign_ip(node, self.args.sta_wifi_ip)
            self.wait_until(
                f"{sta_backend} data path",
                lambda: self.ping_from_sta(),
                timeout=12,
                interval=0.5,
            )
        except BaseException:
            self.stop_process(process)
            raise
        return process, time.monotonic() - start

    def assign_ip(self, node: Node, address: str) -> None:
        self.run_remote(
            node.host,
            f"sudo -n ip addr replace {shlex.quote(address + '/24')} "
            f"dev {shlex.quote(node.iface)} && "
            f"sudo -n ip link set {shlex.quote(node.iface)} up",
            quiet=True,
        )

    def ping_from_sta(self) -> bool:
        proc = self.run_remote(
            self.sta.host,
            f"ping -I {shlex.quote(self.sta.iface)} -c 1 -W 2 "
            f"{shlex.quote(self.args.ap_wifi_ip)}",
            check=False,
            quiet=True,
            timeout=10,
        )
        return proc.returncode == 0

    # ------------------------------------------------------------------
    # Traffic
    # ------------------------------------------------------------------
    def start_iperf_server(self) -> RemoteProcess:
        node = self.ap
        process = self.start_process(
            node,
            "iperf3-server",
            [
                "iperf3",
                "-s",
                "-B",
                self.args.ap_wifi_ip,
                "-p",
                str(self.args.iperf_port),
                "--forceflush",
            ],
            sudo=False,
        )

        def ready() -> bool:
            if not self.node_process_alive(self.ap, process.pid):
                raise BenchmarkError(
                    "iperf3 server exited during startup:\n"
                    + self.tail_log(self.ap, process.log_file)
                )
            log = self.tail_log(self.ap, process.log_file, lines=10)
            if "Server listening" in log or "server listening" in log:
                return True
            return self.remote_ok(
                self.ap.host,
                "ss -ltn 2>/dev/null | grep -q "
                f"':{self.args.iperf_port} '",
            )

        try:
            self.wait_until("iperf3 server", ready, timeout=8)
        except BaseException:
            self.stop_process(process)
            raise
        return process

    def iperf_run(
        self, reverse: bool, *, duration: int | None = None, omit: int = 1
    ) -> dict:
        duration = duration or self.args.load_seconds
        command = (
            f"iperf3 -c {shlex.quote(self.args.ap_wifi_ip)} "
            f"-B {shlex.quote(self.args.sta_wifi_ip)} "
            f"-p {self.args.iperf_port} -t {duration} -O {omit} -J"
        )
        if reverse:
            command += " -R"
        proc = self.run_remote(
            self.sta.host,
            command,
            timeout=duration + 30,
            quiet=True,
        )
        text = proc.stdout
        start = text.find("{")
        if start < 0:
            raise BenchmarkError("iperf3 did not produce JSON output")
        try:
            data = json.loads(text[start:])
        except json.JSONDecodeError as error:
            raise BenchmarkError(
                f"cannot parse iperf3 JSON: {error}\n{text}"
            ) from error
        end = data.get("end", {})
        received = end.get("sum_received", {})
        sent = end.get("sum_sent", {})
        bits = (
            received.get("bits_per_second")
            or end.get("sum", {}).get("bits_per_second")
            or sent.get("bits_per_second")
            or 0.0
        )
        return {
            "direction": "down" if reverse else "up",
            "mbit_per_second": bits / 1_000_000.0,
            "bytes": received.get("bytes") or sent.get("bytes"),
            "retransmits": sent.get("retransmits"),
            "json": data,
        }

    # ------------------------------------------------------------------
    # Remote process sampling
    # ------------------------------------------------------------------
    def start_sampler(self, node: Node, pid: int) -> subprocess.Popen:
        command = (
            f"sudo -n python3 {shlex.quote(node.repo)}/{BENCH_REL_DIR}/"
            f"process_sampler.py --pid {pid} --interval 0.25"
        )
        return subprocess.Popen(
            self.ssh_argv(node.host, command),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def wait_sampler_ready(
        self, node: Node, process: subprocess.Popen, timeout: float = 10
    ) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process.stdout is None:
                raise BenchmarkError("sampler stdout is closed")
            readable, _, _ = select.select([process.stdout], [], [], 0.2)
            if readable:
                line = process.stdout.readline()
                if line.strip() == "READY":
                    return
                if process.poll() is not None:
                    break
            elif process.poll() is not None:
                break
        stderr = ""
        if process.stderr is not None:
            stderr = process.stderr.read()
        raise BenchmarkError(
            f"{node.host} process sampler failed before READY: {stderr}"
        )

    def stop_sampler(
        self, node: Node, process: subprocess.Popen
    ) -> dict:
        if process.stdin is None:
            raise BenchmarkError("sampler stdin is closed")
        process.stdin.write("STOP\n")
        process.stdin.flush()
        try:
            stdout, stderr = process.communicate(timeout=15)
        except subprocess.TimeoutExpired as error:
            process.kill()
            process.wait()
            raise BenchmarkError(
                f"{node.host} process sampler did not stop"
            ) from error
        if process.returncode != 0:
            raise BenchmarkError(
                f"{node.host} process sampler failed: {stderr}\n{stdout}"
            )
        for line in reversed(stdout.splitlines()):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                result = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "cpu_seconds" in result:
                return result
        raise BenchmarkError(
            f"{node.host} process sampler produced no JSON: {stdout}"
        )

    def measure_phase(
        self,
        label: str,
        ap_pid: int,
        sta_pid: int,
        action,
    ) -> tuple[dict, dict, dict]:
        print(f"  phase {label}", flush=True)
        ap_sampler = self.start_sampler(self.ap, ap_pid)
        sta_sampler = self.start_sampler(self.sta, sta_pid)
        try:
            self.wait_sampler_ready(self.ap, ap_sampler)
            self.wait_sampler_ready(self.sta, sta_sampler)
            action_result = action()
        except BaseException:
            for process in (ap_sampler, sta_sampler):
                if process.poll() is None:
                    process.kill()
                    process.wait()
            raise
        ap_metrics = self.stop_sampler(self.ap, ap_sampler)
        sta_metrics = self.stop_sampler(self.sta, sta_sampler)
        return ap_metrics, sta_metrics, action_result

    # ------------------------------------------------------------------
    # One benchmark trial
    # ------------------------------------------------------------------
    def run_trial(
        self,
        pair_name: str,
        repeat: int,
        sequence: int,
    ) -> dict:
        ap_backend, sta_backend = PAIR_SPECS[pair_name]
        print(
            f"\n== {pair_name} repeat {repeat + 1}/{self.args.repeats} "
            f"(run {sequence}) ==",
            flush=True,
        )
        self.reset_radios()
        for node in (self.ap, self.sta):
            node.remote_dir = (
                f"{self.remote_root}/{node.role}-{sequence:02d}"
            )
            self.run_remote(
                node.host,
                f"rm -rf {shlex.quote(node.remote_dir)} && "
                f"mkdir -p {shlex.quote(node.remote_dir)}",
                quiet=True,
            )

        ap_process = None
        sta_process = None
        iperf_server = None
        try:
            ap_process, ap_ready = self.start_ap(ap_backend)
            print(f"  {ap_backend} ready in {ap_ready:.2f}s", flush=True)
            iperf_server = self.start_iperf_server()
            sta_process, sta_ready = self.start_sta(sta_backend)
            print(f"  {sta_backend} connected in {sta_ready:.2f}s", flush=True)

            warmup = min(2, self.args.load_seconds)
            for reverse in (True, False):
                self.iperf_run(reverse, duration=warmup, omit=1)
                time.sleep(0.2)
            print("  warmup complete", flush=True)

            idle_ap, idle_sta, _ = self.measure_phase(
                "idle",
                ap_process.pid,
                sta_process.pid,
                lambda: time.sleep(self.args.idle_seconds),
            )
            down_ap, down_sta, down = self.measure_phase(
                "down",
                ap_process.pid,
                sta_process.pid,
                lambda: self.iperf_run(reverse=True),
            )
            up_ap, up_sta, up = self.measure_phase(
                "up",
                ap_process.pid,
                sta_process.pid,
                lambda: self.iperf_run(reverse=False),
            )

            result = {
                "sequence": sequence,
                "pair": pair_name,
                "ap_backend": ap_backend,
                "sta_backend": sta_backend,
                "repeat": repeat,
                "ap": {
                    "process": ap_backend,
                    "idle": idle_ap,
                    "down": down_ap,
                    "up": up_ap,
                },
                "sta": {
                    "process": sta_backend,
                    "idle": idle_sta,
                    "down": down_sta,
                    "up": up_sta,
                },
                "iperf": {
                    "down": down,
                    "up": up,
                },
                "ap_ready_seconds": ap_ready,
                "sta_connected_seconds": sta_ready,
            }
            summary = {
                "pair": pair_name,
                "repeat": repeat,
                "down_mbit": down["mbit_per_second"],
                "up_mbit": up["mbit_per_second"],
                "ap_idle_cpu": idle_ap["cpu_percent_one_core"],
                "sta_idle_cpu": idle_sta["cpu_percent_one_core"],
                "ap_load_cpu": statistics.mean(
                    [
                        down_ap["cpu_percent_one_core"],
                        up_ap["cpu_percent_one_core"],
                    ]
                ),
                "sta_load_cpu": statistics.mean(
                    [
                        down_sta["cpu_percent_one_core"],
                        up_sta["cpu_percent_one_core"],
                    ]
                ),
                "ap_rss_mib": statistics.mean(
                    [
                        down_ap["rss_median_kib"],
                        up_ap["rss_median_kib"],
                    ]
                )
                / 1024.0,
                "sta_rss_mib": statistics.mean(
                    [
                        down_sta["rss_median_kib"],
                        up_sta["rss_median_kib"],
                    ]
                )
                / 1024.0,
            }
            print(
                f"  result: down={summary['down_mbit']:.1f} Mbit/s "
                f"up={summary['up_mbit']:.1f} Mbit/s "
                f"AP cpu={summary['ap_load_cpu']:.3f}% "
                f"STA cpu={summary['sta_load_cpu']:.3f}%",
                flush=True,
            )
            return result
        except BaseException:
            if sta_process is not None:
                print(
                    "--- STA log ---\n"
                    + self.tail_log(self.sta, sta_process.log_file),
                    file=sys.stderr,
                )
            if ap_process is not None:
                print(
                    "--- AP log ---\n"
                    + self.tail_log(self.ap, ap_process.log_file),
                    file=sys.stderr,
                )
            raise
        finally:
            if iperf_server is not None:
                self.stop_process(iperf_server)
            if sta_process is not None:
                self.stop_process(sta_process)
            if ap_process is not None:
                self.stop_process(ap_process)

    # ------------------------------------------------------------------
    # Results and orchestration
    # ------------------------------------------------------------------
    def save_results(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text(
            json.dumps(self.results, indent=2, sort_keys=True) + "\n"
        )
        temporary.replace(path)

    def run(self) -> None:
        print("shuli WiFi daemon benchmark", flush=True)
        print(f"AP node:  {self.ap.host}", flush=True)
        print(f"STA node: {self.sta.host}", flush=True)
        print(f"run id:   {self.run_id}", flush=True)
        self.preflight()
        self.build_binaries()
        self.results["metadata"]["pairs"] = self.args.pairs
        self.results["metadata"]["ap"] = {
            "host": self.ap.host,
            "hostname": self.ap.hostname,
            "iface": self.ap.iface,
            "driver": self.ap.driver,
            "kernel": self.ap.kernel,
            "binary": self.ap.binary,
        }
        self.results["metadata"]["sta"] = {
            "host": self.sta.host,
            "hostname": self.sta.hostname,
            "iface": self.sta.iface,
            "driver": self.sta.driver,
            "kernel": self.sta.kernel,
            "binary": self.sta.binary,
        }

        sequence = 0
        output_path = Path(self.args.output)
        try:
            # Interleave pairings so slow RF drift does not favour one stack.
            for repeat in range(self.args.repeats):
                for pair_name in self.args.pairs:
                    sequence += 1
                    result = self.run_trial(pair_name, repeat, sequence)
                    self.results["runs"].append(result)
                    self.save_results(output_path)
        finally:
            self.results["metadata"]["finished_utc"] = datetime.now(
                timezone.utc
            ).isoformat()
            self.results["metadata"]["remote_directories"] = {
                "ap": self.ap.remote_dir,
                "sta": self.sta.remote_dir,
            }
            self.save_results(output_path)
            print(f"\nraw results: {output_path}", flush=True)
            try:
                self.reset_radios()
            except Exception as error:  # noqa: BLE001 - best-effort cleanup
                print(
                    f"warning: final radio reset failed: {error}",
                    file=sys.stderr,
                )

        if self.args.plot:
            plot_script = BENCH_DIR / "plot_results.py"
            plot_command = [
                sys.executable,
                str(plot_script),
                "--input",
                str(output_path),
                "--output-dir",
                str(self.args.output_dir),
            ]
            print("\n== Plot ==", flush=True)
            subprocess.run(plot_command, check=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Benchmark shuli and reference WiFi daemons"
    )
    parser.add_argument("--ap-host", required=True)
    parser.add_argument("--sta-host", required=True)
    parser.add_argument("--ap-iface", default="wlp3s0u4")
    parser.add_argument("--sta-iface", default="wlp2s0u4")
    parser.add_argument(
        "--remote-repo",
        default=str(ROOT),
        help="checkout path visible on both nodes",
    )
    parser.add_argument("--ap-driver", default=None)
    parser.add_argument("--sta-driver", default=None)
    parser.add_argument(
        "--ap-target-dir",
        default="target/benchmark-ap",
    )
    parser.add_argument(
        "--sta-target-dir",
        default="target/benchmark-sta",
    )
    parser.add_argument("--ap-binary", default=None)
    parser.add_argument("--sta-binary", default=None)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--idle-seconds", type=float, default=6.0)
    parser.add_argument("--load-seconds", type=int, default=10)
    parser.add_argument("--channel", type=int, default=1)
    parser.add_argument("--ap-wifi-ip", default=AP_IP)
    parser.add_argument("--sta-wifi-ip", default=STA_IP)
    parser.add_argument("--iperf-port", type=int, default=IPERF_PORT)
    parser.add_argument(
        "--pairs",
        default="all",
        help=(
            "comma-separated pair names or 'all'; names: "
            + ", ".join(PAIR_SPECS)
        ),
    )
    parser.add_argument(
        "--output-dir", default=str(DEFAULT_OUTPUT_DIR)
    )
    parser.add_argument("--output", default=None)
    parser.add_argument("--ssh-config", default=None)
    parser.add_argument("--ssh-options", default=None)
    parser.add_argument("--plot", dest="plot", action="store_true")
    parser.add_argument("--no-plot", dest="plot", action="store_false")
    parser.set_defaults(plot=True)
    args = parser.parse_args()

    if args.pairs.strip() == "all":
        args.pairs = list(PAIR_ORDER)
    else:
        args.pairs = [
            item.strip() for item in args.pairs.split(",") if item.strip()
        ]
        unknown = [item for item in args.pairs if item not in PAIR_SPECS]
        if unknown:
            parser.error(f"unknown pairs: {', '.join(unknown)}")
    if args.repeats < 1:
        parser.error("--repeats must be at least 1")
    if args.load_seconds < 3:
        parser.error("--load-seconds must be at least 3")
    if args.idle_seconds < 1:
        parser.error("--idle-seconds must be at least 1")
    if args.output is None:
        args.output = os.path.join(args.output_dir, "benchmark.json")
    return args


def main() -> int:
    args = parse_args()
    runner = Runner(args)
    try:
        runner.run()
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    except BenchmarkError as error:
        print(f"benchmark failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
