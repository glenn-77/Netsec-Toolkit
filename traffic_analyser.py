#!/usr/bin/env python3
"""
Network traffic sniffer and basic anomaly detector (SYN flood & port scan detection).
Note: Requires root privileges or CAP_NET_RAW capability to capture packets.
Usage example:
    sudo python3 traffic_analyser.py -i eth0 -d 15 --syn-threshold 30 -o traffic.json --format json
"""

import argparse
import csv
import json
import logging
import os
import sys
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from scapy.all import ICMP, IP, TCP, UDP, Packet, sniff
from scapy.error import Scapy_Exception

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

PROTOCOL_MAP: Dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


@dataclass
class PacketRecord:
    timestamp: str
    src_ip: str
    dst_ip: str
    protocol: str
    src_port: Optional[int]
    dst_port: Optional[int]
    tcp_flags: str
    size: int


class TrafficAnalyzer:
    """Captures IP packets, tracks flow metrics, and detects basic network anomalies."""

    def __init__(
        self,
        syn_threshold: int = 30,
        port_scan_threshold: int = 15,
        max_packets: int = 50000,
    ) -> None:
        self.syn_threshold = syn_threshold
        self.port_scan_threshold = port_scan_threshold
        self.max_packets = max_packets

        self.records: List[PacketRecord] = []
        self._syn_counts_by_src: Counter[str] = Counter()
        self._dst_ports_by_src_dst: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
        self._packet_count_by_dst: Counter[str] = Counter()

    def process_packet(self, packet: Packet) -> None:
        """Callback executed for each captured packet."""
        if not packet.haslayer(IP):
            return

        ip_layer = packet[IP]
        proto_num = int(ip_layer.proto)
        proto_name = PROTOCOL_MAP.get(proto_num, f"OTHER({proto_num})")

        src_port: Optional[int] = None
        dst_port: Optional[int] = None
        tcp_flags = ""

        if packet.haslayer(TCP):
            tcp_layer = packet[TCP]
            src_port = int(tcp_layer.sport)
            dst_port = int(tcp_layer.dport)
            tcp_flags = str(tcp_layer.flags)

            # Detect pure SYN packets (SYN set, ACK not set)
            if "S" in tcp_flags and "A" not in tcp_flags:
                self._syn_counts_by_src[ip_layer.src] += 1
                self._dst_ports_by_src_dst[(ip_layer.src, ip_layer.dst)].add(dst_port)

        elif packet.haslayer(UDP):
            udp_layer = packet[UDP]
            src_port = int(udp_layer.sport)
            dst_port = int(udp_layer.dport)
            self._dst_ports_by_src_dst[(ip_layer.src, ip_layer.dst)].add(dst_port)

        elif packet.haslayer(ICMP):
            proto_name = "ICMP"

        self._packet_count_by_dst[ip_layer.dst] += 1

        # Cap in-memory packet storage to prevent unbounded RAM growth
        if len(self.records) < self.max_packets:
            self.records.append(
                PacketRecord(
                    timestamp=datetime.now(timezone.utc).isoformat(),
                    src_ip=ip_layer.src,
                    dst_ip=ip_layer.dst,
                    protocol=proto_name,
                    src_port=src_port,
                    dst_port=dst_port,
                    tcp_flags=tcp_flags,
                    size=len(packet),
                )
            )

    def capture(self, interface: Optional[str] = None, duration: int = 10, bpf_filter: str = "ip") -> None:
        """Start packet capture on the specified interface."""
        iface_label = interface if interface else "default interface"
        logger.info("Starting capture on %s for %ds (filter='%s')...", iface_label, duration, bpf_filter)

        try:
            sniff(
                iface=interface,
                filter=bpf_filter,
                prn=self.process_packet,
                timeout=duration,
                store=False,
            )
        except PermissionError:
            logger.error(
                "Permission denied: packet capture requires root privileges (sudo) "
                "or CAP_NET_RAW capability."
            )
            raise
        except Scapy_Exception as exc:
            logger.error("Scapy capture error: %s", exc)
            raise

        logger.info("Capture complete. Analyzed %d packet(s).", len(self.records))

    def detect_anomalies(self) -> List[Dict[str, object]]:
        """Analyze tracked counters to surface potential SYN floods and port scans."""
        anomalies: List[Dict[str, object]] = []

        for src_ip, syn_count in self._syn_counts_by_src.items():
            if syn_count >= self.syn_threshold:
                anomalies.append(
                    {
                        "type": "HIGH_SYN_RATE",
                        "source_ip": src_ip,
                        "count": syn_count,
                        "threshold": self.syn_threshold,
                        "description": f"{src_ip} sent {syn_count} pure TCP SYN packets.",
                    }
                )

        for (src_ip, dst_ip), ports in self._dst_ports_by_src_dst.items():
            if len(ports) >= self.port_scan_threshold:
                anomalies.append(
                    {
                        "type": "POTENTIAL_PORT_SCAN",
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "unique_ports": len(ports),
                        "threshold": self.port_scan_threshold,
                        "description": (
                            f"{src_ip} probed {len(ports)} distinct ports on {dst_ip}."
                        ),
                    }
                )

        return anomalies

    def export_report(self, output_path: Path, fmt: str = "json") -> None:
        """Export captured packets and detected anomalies to JSON or CSV."""
        output_path.parent.mkdir(parents=True, exist_ok=True)
        anomalies = self.detect_anomalies()

        if fmt == "json":
            payload = {
                "summary": {
                    "total_packets_stored": len(self.records),
                    "total_anomalies": len(anomalies),
                },
                "anomalies": anomalies,
                "packets": [asdict(record) for record in self.records],
            }
            with output_path.open("w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
        elif fmt == "csv":
            fieldnames = [
                "timestamp",
                "src_ip",
                "dst_ip",
                "protocol",
                "src_port",
                "dst_port",
                "tcp_flags",
                "size",
            ]
            with output_path.open("w", encoding="utf-8", newline="") as f:
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for record in self.records:
                    writer.writerow(asdict(record))

        logger.info("Report saved to %s (%s)", output_path, fmt.upper())


def check_privileges() -> bool:
    """Return True if running with root privileges on POSIX systems."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return True


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Capture network traffic and detect SYN floods or port scans."
    )
    parser.add_argument("-i", "--interface", default=None, help="Network interface to sniff on")
    parser.add_argument(
        "-d", "--duration", type=int, default=10, help="Capture duration in seconds"
    )
    parser.add_argument(
        "--filter", default="ip", help="BPF capture filter (default: 'ip')"
    )
    parser.add_argument(
        "--syn-threshold",
        type=int,
        default=30,
        help="Threshold of pure TCP SYN packets from a single IP to flag an anomaly",
    )
    parser.add_argument(
        "--port-scan-threshold",
        type=int,
        default=15,
        help="Threshold of distinct destination ports probed by one source IP",
    )
    parser.add_argument(
        "-o", "--output", default="traffic_report.json", help="Output report file path"
    )
    parser.add_argument(
        "--format", choices=["json", "csv"], default="json", help="Output file format"
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    if not check_privileges():
        logger.warning(
            "Not running as root. Packet capture may fail unless CAP_NET_RAW is granted."
        )

    analyzer = TrafficAnalyzer(
        syn_threshold=args.syn_threshold,
        port_scan_threshold=args.port_scan_threshold,
    )

    try:
        analyzer.capture(
            interface=args.interface,
            duration=args.duration,
            bpf_filter=args.filter,
        )
    except (PermissionError, Scapy_Exception):
        return 1
    except KeyboardInterrupt:
        logger.info("Capture interrupted by user.")

    anomalies = analyzer.detect_anomalies()
    if anomalies:
        for alert in anomalies:
            logger.warning("[%s] %s", alert["type"], alert["description"])
    else:
        logger.info("No anomalies detected.")

    analyzer.export_report(Path(args.output), fmt=args.format)
    return 0


if __name__ == "__main__":
    sys.exit(main())