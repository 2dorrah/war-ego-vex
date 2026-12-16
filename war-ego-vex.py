#!/usr/bin/env python3
"""
VEX WAR EGO 3.0 — Standalone Internet Intelligence Utility
Pure Python / standard library only. Python 3.8+

Features:
  • DNS resolution diagnostics
  • HTTPS/TLS connectivity checks
  • Download throughput measurement
  • Continuous TCP/HTTPS monitoring
  • JSON and CSV report export
  • Basic network-security guidance

This tool performs benign diagnostics against destinations you specify.
It does not scan ports, exploit systems, bypass security, or modify settings.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import platform
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

APP_NAME = "VEX WAR EGO 3.0"
DEFAULT_HOST = "example.com"
DEFAULT_URL = "https://www.cloudflare.com/"
DEFAULT_SPEED_URL = "https://speed.cloudflare.com/__down?bytes=5000000"
USER_AGENT = "VexWarEgo/3.0 (Python standard-library diagnostics)"
TIMEOUT = 8.0


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def banner() -> None:
    print("=" * 68)
    print(f"  {APP_NAME}")
    print("  STANDALONE PYTHON EDITION  |  CONNECT • ANALYZE • PROTECT")
    print("=" * 68)


def resolve_dns(host: str, timeout: float = TIMEOUT) -> Dict[str, Any]:
    """Resolve a hostname and report elapsed time and returned addresses."""
    start = time.perf_counter()
    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        addresses = sorted({item[4][0] for item in records})
        return {
            "test": "dns",
            "target": host,
            "success": True,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            "addresses": addresses,
            "timestamp": now_iso(),
        }
    except Exception as exc:
        return {
            "test": "dns",
            "target": host,
            "success": False,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            "error": f"{type(exc).__name__}: {exc}",
            "timestamp": now_iso(),
        }
    finally:
        socket.setdefaulttimeout(old_timeout)


def check_https(url: str, timeout: float = TIMEOUT) -> Dict[str, Any]:
    """Make a small HTTPS GET request and record status and response time."""
    start = time.perf_counter()
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT, "Range": "bytes=0-0"},
        method="GET",
    )
    try:
        context = ssl.create_default_context()
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            # Read only a byte so the test stays lightweight.
            response.read(1)
            return {
                "test": "https",
                "target": url,
                "success": 200 <= response.status < 400,
                "status_code": response.status,
                "latency_ms": round((time.perf_counter() - start) * 1000, 2),
                "final_url": response.geturl(),
                "tls_verified": True,
                "timestamp": now_iso(),
            }
    except urllib.error.HTTPError as exc:
        return {
            "test": "https",
            "target": url,
            "success": False,
            "status_code": exc.code,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            "error": str(exc),
            "timestamp": now_iso(),
        }
    except Exception as exc:
        return {
            "test": "https",
            "target": url,
            "success": False,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            "error": f"{type(exc).__name__}: {exc}",
            "timestamp": now_iso(),
        }


def tcp_connect(host: str, port: int = 443, timeout: float = TIMEOUT) -> Dict[str, Any]:
    """Measure TCP connection setup time to a host and port."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed = (time.perf_counter() - start) * 1000
        return {
            "test": "tcp_connect",
            "target": f"{host}:{port}",
            "success": True,
            "latency_ms": round(elapsed, 2),
            "timestamp": now_iso(),
        }
    except Exception as exc:
        return {
            "test": "tcp_connect",
            "target": f"{host}:{port}",
            "success": False,
            "latency_ms": round((time.perf_counter() - start) * 1000, 2),
            "error": f"{type(exc).__name__}: {exc}",
            "timestamp": now_iso(),
        }


def download_speed(url: str = DEFAULT_SPEED_URL, timeout: float = 20.0,
                   max_bytes: int = 10_000_000) -> Dict[str, Any]:
    """
    Estimate download throughput by reading up to max_bytes from a test URL.
    The remote endpoint may impose limits; results are approximate.
    """
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    start = time.perf_counter()
    received = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            while received < max_bytes:
                chunk = response.read(min(65536, max_bytes - received))
                if not chunk:
                    break
                received += len(chunk)
        elapsed = max(time.perf_counter() - start, 0.000001)
        mbps = (received * 8) / elapsed / 1_000_000
        return {
            "test": "download_speed",
            "target": url,
            "success": received > 0,
            "bytes_received": received,
            "duration_seconds": round(elapsed, 3),
            "megabits_per_second": round(mbps, 2),
            "timestamp": now_iso(),
        }
    except Exception as exc:
        return {
            "test": "download_speed",
            "target": url,
            "success": False,
            "bytes_received": received,
            "error": f"{type(exc).__name__}: {exc}",
            "timestamp": now_iso(),
        }


def full_diagnostics(host: str, url: str, timeout: float) -> List[Dict[str, Any]]:
    parsed = urllib.parse.urlparse(url)
    https_host = parsed.hostname or host
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return [
        resolve_dns(host, timeout),
        tcp_connect(https_host, port, timeout),
        check_https(url, timeout),
    ]


def monitor(host: str, interval: float, count: int, timeout: float) -> List[Dict[str, Any]]:
    """Periodically test DNS and TCP reachability; count=0 means run until Ctrl+C."""
    rows: List[Dict[str, Any]] = []
    iteration = 0
    print(f"Monitoring {host} every {interval:g}s. Press Ctrl+C to stop.")
    try:
        while count == 0 or iteration < count:
            iteration += 1
            dns = resolve_dns(host, timeout)
            tcp = tcp_connect(host, 443, timeout)
            row = {
                "test": "monitor",
                "target": host,
                "iteration": iteration,
                "timestamp": now_iso(),
                "dns_success": dns["success"],
                "dns_latency_ms": dns.get("latency_ms"),
                "tcp_success": tcp["success"],
                "tcp_latency_ms": tcp.get("latency_ms"),
                "error": tcp.get("error") or dns.get("error"),
            }
            rows.append(row)
            state = "ONLINE" if dns["success"] and tcp["success"] else "DEGRADED/OFFLINE"
            latency = tcp.get("latency_ms")
            suffix = f" | TCP {latency:.1f} ms" if latency is not None else ""
            print(f"[{row['timestamp']}] #{iteration}: {state}{suffix}")
            if count == 0 or iteration < count:
                time.sleep(max(0.0, interval))
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
    return rows


def security_guidance() -> List[str]:
    return [
        "Keep your operating system, browser, and router firmware updated.",
        "Use WPA2-AES or WPA3 Wi-Fi security and a strong, unique router password.",
        "Prefer HTTPS websites; do not ignore browser certificate warnings.",
        "Disable router remote administration unless you specifically need it.",
        "Use multi-factor authentication on important accounts.",
        "Avoid entering sensitive information on untrusted public Wi-Fi.",
        "A successful connectivity test does not prove a device or network is secure.",
    ]


def print_result(result: Dict[str, Any]) -> None:
    label = result.get("test", "result").replace("_", " ").upper()
    status = "OK" if result.get("success") else "FAILED"
    print(f"\n[{label}] {status}")
    for key, value in result.items():
        if key not in {"test", "success", "timestamp"}:
            print(f"  {key.replace('_', ' ')}: {value}")


def save_json(data: Any, filename: str) -> str:
    with open(filename, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, ensure_ascii=False)
    return os.path.abspath(filename)


def save_csv(rows: List[Dict[str, Any]], filename: str) -> str:
    if not rows:
        raise ValueError("There are no results to export.")
    # CSV requires a consistent header; union keys across all result rows.
    fields: List[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(key)
    with open(filename, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return os.path.abspath(filename)


def run_cli(args: argparse.Namespace) -> int:
    banner()
    results: List[Dict[str, Any]] = []
    host = args.host
    url = args.url

    if args.mode == "dns":
        results = [resolve_dns(host, args.timeout)]
    elif args.mode == "https":
        results = [check_https(url, args.timeout)]
    elif args.mode == "speed":
        results = [download_speed(args.speed_url, args.speed_timeout, args.max_bytes)]
    elif args.mode == "monitor":
        results = monitor(host, args.interval, args.count, args.timeout)
    elif args.mode == "security":
        print("\nNETWORK SECURITY GUIDANCE")
        for item in security_guidance():
            print(f"  • {item}")
        return 0
    else:
        results = full_diagnostics(host, url, args.timeout)
        if args.include_speed:
            results.append(download_speed(args.speed_url, args.speed_timeout, args.max_bytes))

    for result in results:
        print_result(result)

    if args.json:
        path = save_json({"application": APP_NAME, "platform": platform.platform(),
                          "generated_at": now_iso(), "results": results}, args.json)
        print(f"\nJSON report saved: {path}")
    if args.csv:
        path = save_csv(results, args.csv)
        print(f"CSV report saved: {path}")

    if not results:
        print("\nNo monitoring samples were collected.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=f"{APP_NAME}: standard-library network diagnostics"
    )
    parser.add_argument(
        "--mode",
        choices=("all", "dns", "https", "speed", "monitor", "security"),
        default="all",
        help="diagnostic mode (default: all)",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help=f"hostname for DNS/TCP tests (default: {DEFAULT_HOST})")
    parser.add_argument("--url", default=DEFAULT_URL, help=f"HTTPS URL to test (default: {DEFAULT_URL})")
    parser.add_argument("--speed-url", default=DEFAULT_SPEED_URL, help="URL serving downloadable test data")
    parser.add_argument("--timeout", type=float, default=TIMEOUT, help="DNS/TCP/HTTPS timeout in seconds")
    parser.add_argument("--speed-timeout", type=float, default=20.0, help="download test timeout in seconds")
    parser.add_argument("--max-bytes", type=int, default=10_000_000, help="maximum bytes to read during speed test")
    parser.add_argument("--include-speed", action="store_true", help="include download speed test in --mode all")
    parser.add_argument("--interval", type=float, default=5.0, help="monitor interval in seconds")
    parser.add_argument("--count", type=int, default=12, help="monitor samples; use 0 to run until Ctrl+C")
    parser.add_argument("--json", metavar="FILE", help="write JSON report")
    parser.add_argument("--csv", metavar="FILE", help="write CSV report")
    return parser


def interactive() -> int:
    """Simple menu for users who launch the script without command-line options."""
    banner()
    print("1. Full connectivity diagnostics")
    print("2. DNS resolution test")
    print("3. HTTPS connectivity test")
    print("4. Download speed test")
    print("5. Continuous network monitoring")
    print("6. Security guidance")
    print("0. Exit")
    choice = input("\nSelect an option: ").strip()
    mapping = {"1": "all", "2": "dns", "3": "https", "4": "speed",
               "5": "monitor", "6": "security", "0": "exit"}
    if choice not in mapping:
        print("Invalid selection.")
        return 2
    if mapping[choice] == "exit":
        return 0
    parser = build_parser()
    args = parser.parse_args(["--mode", mapping[choice]])
    if choice in {"1", "2", "5"}:
        value = input(f"Hostname [{DEFAULT_HOST}]: ").strip()
        if value:
            args.host = value
    if choice in {"1", "3"}:
        value = input(f"HTTPS URL [{DEFAULT_URL}]: ").strip()
        if value:
            args.url = value
    if choice == "5":
        value = input("Monitoring interval in seconds [5]: ").strip()
        if value:
            args.interval = max(0.5, float(value))
        value = input("Number of samples [12; 0 = until Ctrl+C]: ").strip()
        if value:
            args.count = max(0, int(value))
    if choice in {"1", "4"}:
        args.include_speed = choice == "1"
    export = input("Save JSON report? Enter filename or press Enter to skip: ").strip()
    if export:
        args.json = export
    return run_cli(args)


def main() -> int:
    parser = build_parser()
    if len(sys.argv) == 1:
        try:
            return interactive()
        except (EOFError, ValueError) as exc:
            print(f"Input error: {exc}", file=sys.stderr)
            return 2
    args = parser.parse_args()
    if args.timeout <= 0 or args.speed_timeout <= 0 or args.max_bytes <= 0:
        parser.error("timeouts and max-bytes must be positive")
    if args.interval <= 0 or args.count < 0:
        parser.error("interval must be positive and count cannot be negative")
    return run_cli(args)


if __name__ == "__main__":
    raise SystemExit(main())
