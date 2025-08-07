#!/usr/bin/env python3
"""
Internet Detail Lister

Cross-platform CLI utility to list local network interface details, default gateway,
DNS servers, Wi‑Fi SSID, public IP, optional geolocation, and optional speed test.

Design goals:
- Safe defaults: no heavy network calls unless requested
- Cross-platform: Windows, macOS, Linux
- Graceful degradation if optional dependencies are missing
- Human-readable output by default, JSON available via --json

Optional dependencies:
- psutil        (interface/addrs/stats)
- netifaces     (default gateway)
- requests      (public IP + geolocation)
- speedtest-cli (speed testing)

Examples:
  python internet_details.py --quick
  python internet_details.py --json
  python internet_details.py --full
  python internet_details.py --speed --json
"""

from __future__ import annotations

import argparse
import json
import platform
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Tuple


def try_import(module_name: str) -> Optional[Any]:
    """Attempt to import a module; return None if it is not installed."""
    try:
        return __import__(module_name)
    except Exception:
        return None


psutil = try_import("psutil")
netifaces = try_import("netifaces")
requests = try_import("requests")


def execute_command(command: List[str], timeout_seconds: int = 5) -> Tuple[int, str, str]:
    """Run a system command and return (returncode, stdout, stderr)."""
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
        return process.returncode, process.stdout.strip(), process.stderr.strip()
    except Exception as error:  # pragma: no cover - best-effort utility
        return 1, "", str(error)


def get_hostname() -> str:
    try:
        return socket.gethostname()
    except Exception:
        return "unknown"


def get_local_ips() -> List[str]:
    """Return a best-effort list of local IP addresses (non-loopback)."""
    addresses: List[str] = []
    try:
        host_name = get_hostname()
        infos = socket.getaddrinfo(host_name, None)
        for family, _, _, _, sockaddr in infos:
            if family in (socket.AF_INET, getattr(socket, "AF_INET6", object())):
                ip = sockaddr[0]
                if not ip.startswith("127.") and ip != "::1":
                    if ip not in addresses:
                        addresses.append(ip)
    except Exception:
        pass
    return addresses


@dataclass
class InterfaceAddress:
    address: str
    netmask: Optional[str]
    family: str  # "IPv4" | "IPv6" | "MAC" | other


@dataclass
class InterfaceDetails:
    name: str
    is_up: Optional[bool]
    speed_mbps: Optional[int]
    mtu: Optional[int]
    mac_address: Optional[str]
    addresses: List[InterfaceAddress]


def collect_interfaces() -> List[InterfaceDetails]:
    """Collect per-interface details using psutil when available; degrade gracefully."""
    interfaces: List[InterfaceDetails] = []

    if psutil is not None:  # Preferred: rich, cross-platform
        try:
            stats_by_name = psutil.net_if_stats()  # type: ignore[attr-defined]
            addrs_by_name = psutil.net_if_addrs()  # type: ignore[attr-defined]
            for interface_name, addr_list in addrs_by_name.items():
                stats = stats_by_name.get(interface_name)
                addresses: List[InterfaceAddress] = []
                mac_address: Optional[str] = None
                for address in addr_list:
                    family_name = str(address.family)
                    if hasattr(socket, "AF_LINK") and address.family == socket.AF_LINK:
                        family_label = "MAC"
                        mac_address = address.address
                    elif address.family == socket.AF_INET:
                        family_label = "IPv4"
                    elif getattr(socket, "AF_INET6", None) and address.family == socket.AF_INET6:
                        family_label = "IPv6"
                    else:
                        family_label = family_name
                    addresses.append(
                        InterfaceAddress(
                            address=address.address,
                            netmask=getattr(address, "netmask", None),
                            family=family_label,
                        )
                    )

                interfaces.append(
                    InterfaceDetails(
                        name=interface_name,
                        is_up=(stats.isup if stats else None),
                        speed_mbps=(stats.speed if stats else None),
                        mtu=(stats.mtu if stats else None),
                        mac_address=mac_address,
                        addresses=addresses,
                    )
                )
            return interfaces
        except Exception:
            # Fall through to best-effort methods below
            interfaces.clear()

    # Fallback: best-effort using OS commands to extract minimal info
    system_name = platform.system().lower()
    if system_name == "windows":
        rc, stdout, _ = execute_command(["ipconfig", "/all"], timeout_seconds=8)
        if rc == 0 and stdout:
            interfaces.extend(_parse_ipconfig_all(stdout))
    elif system_name == "darwin":  # macOS
        # ifconfig provides addresses; networksetup can provide hardware addresses per device
        rc, stdout, _ = execute_command(["ifconfig"], timeout_seconds=8)
        if rc == 0 and stdout:
            interfaces.extend(_parse_ifconfig(stdout))
    else:  # Linux/Unix
        # Prefer `ip` if present, else ifconfig
        rc, stdout, _ = execute_command(["ip", "-details", "addr", "show"], timeout_seconds=8)
        if rc == 0 and stdout:
            interfaces.extend(_parse_ip_addr(stdout))
        else:
            rc2, stdout2, _ = execute_command(["ifconfig", "-a"], timeout_seconds=8)
            if rc2 == 0 and stdout2:
                interfaces.extend(_parse_ifconfig(stdout2))

    return interfaces


def _parse_ipconfig_all(text: str) -> List[InterfaceDetails]:
    interfaces: List[InterfaceDetails] = []
    current_name: Optional[str] = None
    current_addrs: List[InterfaceAddress] = []
    mac_address: Optional[str] = None
    is_up: Optional[bool] = None
    mtu: Optional[int] = None
    speed_mbps: Optional[int] = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        # Adapter section header ends with ':'
        if raw_line.endswith(":") and ("adapter" in raw_line.lower() or raw_line.lower().startswith("ethernet") or raw_line.lower().startswith("wireless")):
            if current_name is not None:
                interfaces.append(
                    InterfaceDetails(
                        name=current_name,
                        is_up=is_up,
                        speed_mbps=speed_mbps,
                        mtu=mtu,
                        mac_address=mac_address,
                        addresses=current_addrs,
                    )
                )
            current_name = raw_line.rstrip(":").strip()
            current_addrs = []
            mac_address = None
            is_up = None
            mtu = None
            speed_mbps = None
            continue

        if ":" in line:
            key, value = [part.strip() for part in line.split(":", 1)]
            lower_key = key.lower()
            if lower_key in ("ipv4 address", "ipv4-adres", "ipv4-adresse") and value:
                # Windows may append (Preferred)
                ip = value.split("(")[0].strip()
                current_addrs.append(InterfaceAddress(address=ip, netmask=None, family="IPv4"))
            elif lower_key.startswith("ipv6") and value:
                ip = value.split("(")[0].strip()
                current_addrs.append(InterfaceAddress(address=ip, netmask=None, family="IPv6"))
            elif lower_key in ("physical address", "fysisk adresse", "physikalische adresse"):
                mac_address = value.replace("-", ":").strip()
            elif lower_key == "dhcp enabled":
                # up/down not directly shown; treat presence of details as up
                is_up = True

    if current_name is not None:
        interfaces.append(
            InterfaceDetails(
                name=current_name,
                is_up=is_up,
                speed_mbps=speed_mbps,
                mtu=mtu,
                mac_address=mac_address,
                addresses=current_addrs,
            )
        )
    return interfaces


def _parse_ifconfig(text: str) -> List[InterfaceDetails]:
    interfaces: List[InterfaceDetails] = []
    current_name: Optional[str] = None
    current_addrs: List[InterfaceAddress] = []
    mac_address: Optional[str] = None
    is_up: Optional[bool] = None
    mtu: Optional[int] = None
    speed_mbps: Optional[int] = None

    for raw_line in text.splitlines():
        if not raw_line:
            continue
        if not raw_line.startswith("\t") and not raw_line.startswith(" "):
            # New interface header
            if current_name is not None:
                interfaces.append(
                    InterfaceDetails(
                        name=current_name,
                        is_up=is_up,
                        speed_mbps=speed_mbps,
                        mtu=mtu,
                        mac_address=mac_address,
                        addresses=current_addrs,
                    )
                )
            current_name = raw_line.split(":", 1)[0].strip()
            current_addrs = []
            mac_address = None
            is_up = "UP" in raw_line
            mtu = None
            speed_mbps = None
            continue

        line = raw_line.strip()
        if "inet " in line and "inet6" not in line:
            parts = line.split()
            # Typical: inet 192.168.1.10 netmask 0xffffff00 broadcast 192.168.1.255
            try:
                ip_index = parts.index("inet") + 1
                ip = parts[ip_index]
                netmask = None
                if "netmask" in parts:
                    netmask = parts[parts.index("netmask") + 1]
                current_addrs.append(InterfaceAddress(address=ip, netmask=netmask, family="IPv4"))
            except Exception:
                pass
        elif "inet6 " in line:
            parts = line.split()
            try:
                ip_index = parts.index("inet6") + 1
                ip = parts[ip_index]
                current_addrs.append(InterfaceAddress(address=ip, netmask=None, family="IPv6"))
            except Exception:
                pass
        elif any(key in line for key in ("ether ", "lladdr ")):
            parts = line.split()
            try:
                mac = parts[1]
                mac_address = mac
            except Exception:
                pass
        elif "mtu" in line:
            parts = line.split()
            try:
                mtu = int(parts[parts.index("mtu") + 1])
            except Exception:
                pass

    if current_name is not None:
        interfaces.append(
            InterfaceDetails(
                name=current_name,
                is_up=is_up,
                speed_mbps=speed_mbps,
                mtu=mtu,
                mac_address=mac_address,
                addresses=current_addrs,
            )
        )

    return interfaces


def _parse_ip_addr(text: str) -> List[InterfaceDetails]:
    interfaces: List[InterfaceDetails] = []
    current_name: Optional[str] = None
    current_addrs: List[InterfaceAddress] = []
    mac_address: Optional[str] = None
    is_up: Optional[bool] = None
    mtu: Optional[int] = None
    speed_mbps: Optional[int] = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if raw_line and not raw_line.startswith(" "):
            # e.g., 2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 ...
            if current_name is not None:
                interfaces.append(
                    InterfaceDetails(
                        name=current_name,
                        is_up=is_up,
                        speed_mbps=speed_mbps,
                        mtu=mtu,
                        mac_address=mac_address,
                        addresses=current_addrs,
                    )
                )
            try:
                after_colon = raw_line.split(":", 2)
                if len(after_colon) >= 2:
                    current_name = after_colon[1].split("@")[0].strip()
                else:
                    current_name = raw_line.split(":", 1)[0].strip()
            except Exception:
                current_name = raw_line.strip()
            current_addrs = []
            mac_address = None
            is_up = "<" in raw_line and "UP" in raw_line
            mtu = None
            speed_mbps = None
            if "mtu" in raw_line:
                try:
                    mtu = int(raw_line.split("mtu", 1)[1].split()[0])
                except Exception:
                    pass
            continue
        if line.startswith("link/") and len(line.split()) >= 2:
            # link/ether 0a:00:27:00:00:00
            parts = line.split()
            if parts[0].startswith("link/") and parts[0] != "link/loopback":
                mac_address = parts[1]
        elif line.startswith("inet "):
            parts = line.split()
            try:
                ip = parts[1].split("/")[0]
                current_addrs.append(InterfaceAddress(address=ip, netmask=None, family="IPv4"))
            except Exception:
                pass
        elif line.startswith("inet6 "):
            parts = line.split()
            try:
                ip = parts[1].split("/")[0]
                current_addrs.append(InterfaceAddress(address=ip, netmask=None, family="IPv6"))
            except Exception:
                pass

    if current_name is not None:
        interfaces.append(
            InterfaceDetails(
                name=current_name,
                is_up=is_up,
                speed_mbps=speed_mbps,
                mtu=mtu,
                mac_address=mac_address,
                addresses=current_addrs,
            )
        )
    return interfaces


def get_default_gateways() -> Dict[str, str]:
    """Return mapping of address family (IPv4/IPv6) to default gateway address."""
    gateways: Dict[str, str] = {}

    # Preferred: netifaces
    if netifaces is not None:
        try:  # type: ignore[attr-defined]
            gws = netifaces.gateways()  # type: ignore[attr-defined]
            for family, entries in gws.items():
                # entries may be [(gateway, interface, is_default)]
                if isinstance(entries, list) and entries:
                    best = next((e for e in entries if len(e) >= 3 and e[2]), entries[0])
                    if family == netifaces.AF_INET:  # type: ignore[attr-defined]
                        gateways["IPv4"] = str(best[0])
                    elif family == netifaces.AF_INET6:  # type: ignore[attr-defined]
                        gateways["IPv6"] = str(best[0])
        except Exception:
            pass

    if gateways:
        return gateways

    # Fallbacks
    system_name = platform.system().lower()
    if system_name == "windows":
        rc, stdout, _ = execute_command(["route", "print", "-4"], timeout_seconds=5)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                if line.strip().startswith("0.0.0.0"):
                    parts = [p for p in line.split(" ") if p]
                    if len(parts) >= 3:
                        gateways["IPv4"] = parts[2]
                        break
        rc6, stdout6, _ = execute_command(["route", "print", "-6"], timeout_seconds=5)
        if rc6 == 0 and stdout6:
            for line in stdout6.splitlines():
                if line.strip().startswith("::/0"):
                    parts = [p for p in line.split(" ") if p]
                    if len(parts) >= 3:
                        gateways["IPv6"] = parts[2]
                        break
    elif system_name == "darwin":
        rc, stdout, _ = execute_command(["route", "-n", "get", "default"], timeout_seconds=5)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                if line.strip().startswith("gateway:"):
                    gateways["IPv4"] = line.split(":", 1)[1].strip()
                    break
        rc6, stdout6, _ = execute_command(["route", "-n", "get", "-inet6", "default"], timeout_seconds=5)
        if rc6 == 0 and stdout6:
            for line in stdout6.splitlines():
                if line.strip().startswith("gateway:"):
                    gateways["IPv6"] = line.split(":", 1)[1].strip()
                    break
    else:  # Linux
        rc, stdout, _ = execute_command(["ip", "route", "show", "default"], timeout_seconds=5)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                parts = line.split()
                if "via" in parts:
                    gateways["IPv4"] = parts[parts.index("via") + 1]
                    break
        rc6, stdout6, _ = execute_command(["ip", "-6", "route", "show", "default"], timeout_seconds=5)
        if rc6 == 0 and stdout6:
            for line in stdout6.splitlines():
                parts = line.split()
                if "via" in parts:
                    gateways["IPv6"] = parts[parts.index("via") + 1]
                    break

    return gateways


def get_dns_servers() -> List[str]:
    """Return a best-effort list of configured DNS servers."""
    servers: List[str] = []
    system_name = platform.system().lower()

    if system_name == "windows":
        rc, stdout, _ = execute_command(["ipconfig", "/all"], timeout_seconds=8)
        if rc == 0 and stdout:
            for raw_line in stdout.splitlines():
                line = raw_line.strip()
                if line.lower().startswith("dns servers"):
                    # First DNS server might be on same line
                    parts = line.split(":", 1)
                    if len(parts) == 2 and parts[1].strip():
                        servers.append(parts[1].strip())
                elif raw_line.startswith(" ") and raw_line.strip().count(".") >= 1 and (
                    "(Preferred)" not in raw_line
                ) and any(char.isdigit() for char in raw_line):
                    # Subsequent DNS servers are typically indented on following lines
                    maybe_ip = raw_line.strip()
                    if maybe_ip and maybe_ip not in servers:
                        servers.append(maybe_ip)
    elif system_name == "darwin":
        rc, stdout, _ = execute_command(["scutil", "--dns"], timeout_seconds=8)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                line = line.strip()
                if line.startswith("nameserver["):
                    parts = line.split(":", 1)
                    if len(parts) == 2:
                        servers.append(parts[1].strip())
    else:  # Linux
        try:
            with open("/etc/resolv.conf", "r", encoding="utf-8", errors="ignore") as file:
                for line in file:
                    line = line.strip()
                    if line.startswith("nameserver"):
                        parts = line.split()
                        if len(parts) >= 2:
                            servers.append(parts[1])
        except Exception:
            pass

    # Deduplicate while preserving order
    unique_servers: List[str] = []
    for server in servers:
        if server not in unique_servers:
            unique_servers.append(server)
    return unique_servers


def get_wifi_ssid() -> Optional[str]:
    """Attempt to obtain the active Wi‑Fi SSID. Returns None if not available."""
    system_name = platform.system().lower()
    if system_name == "windows":
        rc, stdout, _ = execute_command(["netsh", "wlan", "show", "interfaces"], timeout_seconds=5)
        if rc == 0 and stdout:
            for line in stdout.splitlines():
                if ":" in line:
                    key, value = [p.strip() for p in line.split(":", 1)]
                    if key.lower() == "ssid" and value:
                        return value
        return None
    elif system_name == "darwin":
        rc, stdout, _ = execute_command([
            "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
            "-I",
        ])
        if rc == 0 and stdout:
            for raw_line in stdout.splitlines():
                if ":" in raw_line:
                    key, value = [p.strip() for p in raw_line.split(":", 1)]
                    if key == "SSID":
                        return value
        # Fallback
        rc2, stdout2, _ = execute_command(["networksetup", "-getairportnetwork", "en0"], timeout_seconds=5)
        if rc2 == 0 and stdout2 and ": " in stdout2:
            return stdout2.split(": ", 1)[1].strip()
        return None
    else:  # Linux
        rc, stdout, _ = execute_command(["iwgetid", "-r"], timeout_seconds=3)
        if rc == 0 and stdout:
            return stdout.strip()
        rc2, stdout2, _ = execute_command(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"], timeout_seconds=5)
        if rc2 == 0 and stdout2:
            for line in stdout2.splitlines():
                if line.startswith("yes:"):
                    return line.split(":", 1)[1]
        return None


def get_public_ip(timeout_seconds: int = 4) -> Optional[str]:
    """Return the public IP via simple HTTPS calls. Requires `requests`."""
    if requests is None:
        return None
    endpoints = [
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://ip.seeip.org",
        "https://ipv4.icanhazip.com",
    ]
    for url in endpoints:
        try:
            response = requests.get(url, timeout=timeout_seconds)  # type: ignore[call-arg]
            if response.ok:
                content = response.text.strip()
                if content:
                    return content
        except Exception:
            continue
    return None


def geolocate_ip(ip: str, timeout_seconds: int = 4) -> Optional[Dict[str, Any]]:
    """Optional geolocation based on public IP using ipinfo.io or ipapi.co."""
    if requests is None:
        return None
    endpoints = [
        f"https://ipinfo.io/{ip}/json",
        f"https://ipapi.co/{ip}/json/",
    ]
    for url in endpoints:
        try:
            response = requests.get(url, timeout=timeout_seconds)  # type: ignore[call-arg]
            if response.ok:
                data: Dict[str, Any] = response.json()
                # Normalize a few keys
                normalized = {
                    "ip": data.get("ip", ip),
                    "city": data.get("city"),
                    "region": data.get("region") or data.get("region_name"),
                    "country": data.get("country") or data.get("country_name"),
                    "org": data.get("org") or data.get("asn"),
                    "loc": data.get("loc") or (
                        f"{data.get('latitude')},{data.get('longitude')}"
                        if data.get("latitude") and data.get("longitude")
                        else None
                    ),
                }
                return {k: v for k, v in normalized.items() if v}
        except Exception:
            continue
    return None


def run_speed_test(timeout_seconds: int = 60) -> Optional[Dict[str, Any]]:
    """Run an optional speed test using speedtest-cli (module). Returns None on failure."""
    try:
        # speedtest-cli can be imported as `speedtest`
        speedtest = __import__("speedtest")
    except Exception:
        return None
    try:
        speed_test = speedtest.Speedtest()
        # Prevent long hangs by limiting server retrieval time using overall timeout
        start_time = time.time()
        speed_test.get_best_server()
        if time.time() - start_time > timeout_seconds:
            return None
        download_bps = speed_test.download()
        if time.time() - start_time > timeout_seconds:
            return None
        upload_bps = speed_test.upload(pre_allocate=False)
        result = speed_test.results.dict()
        return {
            "ping_ms": result.get("ping"),
            "download_mbps": round(download_bps / 1_000_000, 2),
            "upload_mbps": round(upload_bps / 1_000_000, 2),
            "server": result.get("server"),
            "timestamp": result.get("timestamp"),
        }
    except Exception:
        return None


def detect_connectivity(host: str = "1.1.1.1", port: int = 53, timeout_seconds: int = 2) -> bool:
    """Attempt a TCP connect to a well-known DNS resolver as a lightweight connectivity check."""
    try:
        with socket.create_connection((host, port), timeout=timeout_seconds):
            return True
    except Exception:
        return False


def build_report(
    include_public_ip: bool,
    include_geo: bool,
    include_wifi: bool,
    include_speed: bool,
    http_timeout: int,
) -> Dict[str, Any]:
    report: Dict[str, Any] = {
        "system": {
            "hostname": get_hostname(),
            "os": platform.platform(),
            "python": sys.version.split(" ")[0],
            "arch": platform.machine(),
        },
        "connectivity": {
            "can_connect": detect_connectivity(),
        },
        "local_ips": get_local_ips(),
        "interfaces": [asdict(i) for i in collect_interfaces()],
        "gateways": get_default_gateways(),
        "dns_servers": get_dns_servers(),
    }

    if include_wifi:
        report["wifi_ssid"] = get_wifi_ssid()

    public_ip: Optional[str] = None
    if include_public_ip:
        public_ip = get_public_ip(timeout_seconds=http_timeout)
        report["public_ip"] = public_ip

    if include_geo and public_ip:
        report["geo"] = geolocate_ip(public_ip, timeout_seconds=http_timeout)

    if include_speed:
        report["speed_test"] = run_speed_test()

    return report


def print_human_readable(report: Dict[str, Any]) -> None:
    def section(title: str) -> None:
        print(f"\n=== {title} ===")

    system = report.get("system", {})
    section("System")
    print(f"Hostname       : {system.get('hostname')}")
    print(f"OS             : {system.get('os')}")
    print(f"Python         : {system.get('python')} ({system.get('arch')})")

    connectivity = report.get("connectivity", {})
    section("Connectivity")
    print(f"Online (TCP to 1.1.1.1:53): {'yes' if connectivity.get('can_connect') else 'no'}")

    if "wifi_ssid" in report:
        section("Wi‑Fi")
        print(f"SSID           : {report.get('wifi_ssid') or 'N/A'}")

    section("Local IPs")
    local_ips = report.get("local_ips", [])
    if local_ips:
        for ip in local_ips:
            print(f"- {ip}")
    else:
        print("(none)")

    section("Interfaces")
    interfaces = report.get("interfaces", [])
    if not interfaces:
        print("(no interfaces found)")
    for iface in interfaces:
        print(f"{iface.get('name')}")
        print(f"  Up           : {iface.get('is_up')}")
        if iface.get("speed_mbps") is not None:
            print(f"  Speed        : {iface.get('speed_mbps')} Mbps")
        if iface.get("mtu") is not None:
            print(f"  MTU          : {iface.get('mtu')}")
        print(f"  MAC          : {iface.get('mac_address')}")
        for addr in iface.get("addresses", []):
            fam = addr.get("family")
            nm = addr.get("netmask")
            print(f"  {fam:>4}        : {addr.get('address')}{' / ' + nm if nm else ''}")

    section("Gateways")
    for fam, gw in report.get("gateways", {}).items():
        print(f"{fam:<4} default : {gw}")

    section("DNS Servers")
    dns_servers = report.get("dns_servers", [])
    if dns_servers:
        for server in dns_servers:
            print(f"- {server}")
    else:
        print("(none)")

    if "public_ip" in report:
        section("Public IP")
        print(f"Address        : {report.get('public_ip') or 'N/A'}")
    if "geo" in report:
        geo = report.get("geo") or {}
        print("Location       : ")
        for key in ("city", "region", "country", "org", "loc"):
            if key in geo and geo[key]:
                print(f"  {key.capitalize():<12}: {geo[key]}")

    if "speed_test" in report:
        section("Speed Test")
        st = report.get("speed_test") or {}
        if not st:
            print("(not available)")
        else:
            print(f"Ping          : {st.get('ping_ms')} ms")
            print(f"Download      : {st.get('download_mbps')} Mbps")
            print(f"Upload        : {st.get('upload_mbps')} Mbps")
            if st.get("server"):
                server = st["server"]
                desc = f"{server.get('sponsor')} - {server.get('name')} ({server.get('country')})"
                print(f"Server        : {desc}")


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="List internet/network details in a cross-platform way",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--json", action="store_true", help="Output the full report as JSON")
    parser.add_argument("--quick", action="store_true", help="Skip public IP, geolocation, and speed test")
    parser.add_argument("--no-public-ip", action="store_true", help="Do not query public IP")
    parser.add_argument("--no-geo", action="store_true", help="Do not geolocate the public IP")
    parser.add_argument("--no-wifi", action="store_true", help="Do not attempt to read Wi‑Fi SSID")
    parser.add_argument("--speed", action="store_true", help="Run a speed test (requires speedtest-cli)")
    parser.add_argument("--full", action="store_true", help="Convenience: include public IP, geolocation, and speed test")
    parser.add_argument("--http-timeout", type=int, default=4, help="Timeout for HTTP calls (seconds)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)

    include_public_ip = not args.no_public_ip and (args.full or not args.quick)
    include_geo = not args.no_geo and (args.full or not args.quick)
    include_wifi = not args.no_wifi
    include_speed = args.speed or args.full

    # If quick mode is requested, override
    if args.quick:
        include_public_ip = False
        include_geo = False
        include_speed = False

    report = build_report(
        include_public_ip=include_public_ip,
        include_geo=include_geo,
        include_wifi=include_wifi,
        include_speed=include_speed,
        http_timeout=args.http_timeout,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_human_readable(report)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())


