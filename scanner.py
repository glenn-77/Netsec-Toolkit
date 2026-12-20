#!/usr/bin/env python3
"""
Network port scanner, Nmap service/vulnerability enumerator, and CVE lookup tool.
Usage example:
    python3 scanner.py -t 127.0.0.1 -p 20-1024 -o report.json --format json
"""

import argparse
import csv
import ipaddress
import json
import logging
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import nmap
import requests

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger(__name__)

VULNERS_API_URL = "https://vulners.com/api/v3/search/lucene/"


def validate_target(target: str) -> str:
    """Validate that the target is a valid IPv4/IPv6 address or resolvable hostname."""
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        try:
            resolved_ip = socket.gethostbyname(target)
            logger.info("Resolved hostname %s -> %s", target, resolved_ip)
            return resolved_ip
        except socket.gaierror as exc:
            raise ValueError(f"Invalid target or unresolvable hostname: {target}") from exc


def parse_ports(port_spec: str) -> List[int]:
    """Parse a port specification string like '22,80,443' or '20-1024'."""
    ports = set()
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start, end = int(start_str), int(end_str)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port number: {port}")
            ports.add(port)
    return sorted(ports)


def _check_tcp_port(ip: str, port: int, timeout: float) -> Optional[int]:
    """Attempt a TCP connection to a single port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((ip, port)) == 0:
                return port
    except OSError:
        return None
    return None


def fast_port_scan(
    ip: str, ports: List[int], timeout: float = 0.5, max_workers: int = 100
) -> List[int]:
    """Perform a multithreaded TCP connect scan to quickly discover open ports."""
    logger.info("Starting fast TCP scan on %s (%d ports, %d workers)...", ip, len(ports), max_workers)
    open_ports: List[int] = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_check_tcp_port, ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result is not None:
                open_ports.append(result)

    open_ports.sort()
    logger.info("Discovered %d open port(s): %s", len(open_ports), open_ports)
    return open_ports


def query_vulners_cves(
    product: str, version: str, api_key: Optional[str] = None, timeout: int = 10
) -> List[str]:
    """Query the Vulners API for CVEs matching a specific product and version."""
    query = f"{product} {version}".strip()
    if not query:
        return []

    payload: Dict[str, Any] = {"query": query, "size": 10}
    if api_key:
        payload["apiKey"] = api_key

    try:
        response = requests.post(VULNERS_API_URL, json=payload, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        if data.get("result") == "OK" and data.get("data", {}).get("total", 0) > 0:
            return [
                item["id"]
                for item in data["data"].get("search", [])
                if "id" in item
            ]
    except requests.RequestException as exc:
        logger.warning("Vulners API request failed for '%s': %s", query, exc)
    except (KeyError, ValueError) as exc:
        logger.warning("Failed to parse Vulners API response for '%s': %s", query, exc)

    return []


def run_nmap_scan(
    ip: str,
    ports: List[int],
    run_vuln_script: bool = True,
    vulners_api_key: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Run Nmap service/version detection only on previously discovered open ports."""
    if not ports:
        logger.info("No open ports to scan with Nmap.")
        return []

    port_str = ",".join(map(str, ports))
    arguments = f"-sV -p {port_str}"
    if run_vuln_script:
        arguments += " --script vuln"

    logger.info("Running Nmap with arguments: %s %s", arguments, ip)
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=ip, arguments=arguments)
    except nmap.PortScannerError as exc:
        logger.error("Nmap execution failed: %s", exc)
        return []

    results: List[Dict[str, Any]] = []
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            for port in sorted(nm[host][proto].keys()):
                info = nm[host][proto][port]
                service = info.get("name", "unknown")
                product = info.get("product", "")
                version = info.get("version", "")
                state = info.get("state", "unknown")
                nse_scripts = info.get("script", {})

                api_cves: List[str] = []
                if product and version:
                    logger.info("Checking CVEs for %s %s (port %d)...", product, version, port)
                    api_cves = query_vulners_cves(product, version, api_key=vulners_api_key)

                results.append(
                    {
                        "host": host,
                        "protocol": proto,
                        "port": port,
                        "state": state,
                        "service": service,
                        "product": product,
                        "version": version,
                        "nmap_vuln_scripts": nse_scripts,
                        "api_cves": api_cves,
                    }
                )
    return results


def export_results(results: List[Dict[str, Any]], output_path: Path, fmt: str) -> None:
    """Export scan results to JSON or CSV."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        with output_path.open("w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, ensure_ascii=False)
    elif fmt == "csv":
        fieldnames = [
            "host",
            "protocol",
            "port",
            "state",
            "service",
            "product",
            "version",
            "nmap_vuln_scripts",
            "api_cves",
        ]
        with output_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for row in results:
                flat_row = dict(row)
                flat_row["nmap_vuln_scripts"] = json.dumps(row["nmap_vuln_scripts"])
                flat_row["api_cves"] = ", ".join(row["api_cves"])
                writer.writerow(flat_row)

    logger.info("Report exported successfully to %s (%s)", output_path, fmt.upper())


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Multithreaded TCP port scanner with Nmap version detection and CVE lookup."
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports", default="20-1024", help="Port range or list (e.g. 22,80,443 or 20-1024)"
    )
    parser.add_argument(
        "-w", "--workers", type=int, default=100, help="Number of concurrent threads for TCP scan"
    )
    parser.add_argument(
        "--timeout", type=float, default=0.5, help="Socket timeout in seconds per port"
    )
    parser.add_argument(
        "--skip-vuln-script",
        action="store_true",
        help="Skip Nmap NSE --script vuln for faster scanning",
    )
    parser.add_argument(
        "--vulners-key",
        default=None,
        help="Optional Vulners API key for CVE queries",
    )
    parser.add_argument(
        "-o", "--output", default="scan_results.json", help="Output report file path"
    )
    parser.add_argument(
        "--format", choices=["json", "csv"], default="json", help="Output file format"
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    try:
        target_ip = validate_target(args.target)
        ports = parse_ports(args.ports)
    except ValueError as exc:
        logger.error("%s", exc)
        return 1

    open_ports = fast_port_scan(
        target_ip, ports, timeout=args.timeout, max_workers=args.workers
    )
    if not open_ports:
        logger.info("Scan finished: no open ports found.")
        return 0

    results = run_nmap_scan(
        target_ip,
        open_ports,
        run_vuln_script=not args.skip_vuln_script,
        vulners_api_key=args.vulners_key,
    )
    export_results(results, Path(args.output), args.format)
    return 0


if __name__ == "__main__":
    sys.exit(main())