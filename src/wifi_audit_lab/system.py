"""Read-only access to the OS: the only module that runs commands.

Every command goes through run(), which refuses anything not on a short
allowlist of passive, read-only invocations.
"""
import ipaddress
import os
import re
import subprocess
from pathlib import Path
from typing import List, Optional

from . import parsers
from .models import AP

IFACE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
FIELDS_RE = re.compile(r"^[A-Z0-9.,-]+$")
BLOCKED_FIELD_WORDS = ("SECRET", "PSK", "PASSWORD", "KEY")
RFC1918 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
PING_ARGS = ["-c", "3", "-W", "2"]  # fixed small count, short wait
PROC_WIRELESS = "/proc/net/wireless"
RESOLV_CONF = "/etc/resolv.conf"


class PingRefused(Exception):
    pass


def _nmcli_ok(args: List[str]) -> bool:
    rest, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "-t":
            i += 1
        elif a == "-f" and i + 1 < len(args):
            f = args[i + 1]
            if not FIELDS_RE.match(f) or any(w in f for w in BLOCKED_FIELD_WORDS):
                return False
            i += 2
        else:
            rest.append(a)
            i += 1
    return rest in (["device", "wifi", "list"], ["device", "show"], ["device"], ["device", "status"])


def is_allowed(argv: List[str]) -> bool:
    if not argv or any(not isinstance(a, str) or "secret" in a.lower() for a in argv):
        return False
    exe, args = os.path.basename(argv[0]), argv[1:]
    if exe == "nmcli":
        return _nmcli_ok(args)
    if exe == "iw":
        return len(args) == 3 and args[0] == "dev" and bool(IFACE_RE.match(args[1])) and args[2] in ("scan", "link")
    if exe == "iwlist":
        return len(args) == 2 and bool(IFACE_RE.match(args[0])) and args[1] == "scan"
    if exe == "ip":
        return args == ["route"]
    if exe == "ping":
        return len(args) == 5 and args[:4] == PING_ARGS and _is_ip(args[4])
    return False


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def run(argv: List[str], timeout: int = 30, ok_codes=(0,)) -> Optional[str]:
    """Run an allowlisted command; return stdout, or None on any failure."""
    if not is_allowed(argv):
        raise PermissionError("command not allowed")
    env = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return proc.stdout if proc.returncode in ok_codes else None


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def wifi_interface(proc_path: str = PROC_WIRELESS) -> Optional[str]:
    text = _read(proc_path)
    if text:
        names = list(parsers.parse_proc_wireless(text))
        if names:
            return names[0]
    out = run(["nmcli", "-t", "-f", "DEVICE,TYPE", "device"])
    for line in (out or "").splitlines():
        parts = parsers.split_terse(line)
        if len(parts) >= 2 and parts[1] == "wifi":
            return parts[0]
    return None


class ScanResult:
    def __init__(self, aps=None, source="", iface=None):
        self.aps: List[AP] = aps or []
        self.source = source
        self.iface = iface


def scan(iface: Optional[str] = None, proc_path: str = PROC_WIRELESS) -> ScanResult:
    """Read visible networks: iw (richest), then nmcli, then iwlist."""
    iface = iface or wifi_interface(proc_path)
    if iface:
        aps = parsers.parse_iw_scan(run(["iw", "dev", iface, "scan"]) or "")
        if aps:
            return ScanResult(aps, "iw", iface)
    out = run(["nmcli", "-t", "-f", ",".join(parsers.NMCLI_FIELDS), "device", "wifi", "list"])
    aps = parsers.parse_nmcli(out or "")
    if aps:
        return ScanResult(aps, "nmcli", iface)
    if iface:
        aps = parsers.parse_iwlist(run(["iwlist", iface, "scan"]) or "")
        if aps:
            return ScanResult(aps, "iwlist", iface)
    return ScanResult([], "", iface)


def link_info(iface: Optional[str] = None, proc_path: str = PROC_WIRELESS, resolv_path: str = RESOLV_CONF) -> dict:
    iface = iface or wifi_interface(proc_path)
    info: dict = {"iface": iface, "connected": False, "source": ""}
    if iface:
        iw = parsers.parse_iw_link(run(["iw", "dev", iface, "link"]) or "")
        if iw.get("connected"):
            info.update(iw)
            info["source"] = "iw"
        proc = parsers.parse_proc_wireless(_read(proc_path) or "").get(iface)
        if proc and "signal_dbm" not in info:
            info["signal_dbm"] = proc["level"]
            info["quality"] = int(round(proc["quality"]))
            info["connected"] = info["connected"] or proc["link"] > 0
            info["source"] = info["source"] or "/proc/net/wireless"
    nm = parsers.parse_nmcli_device_show(run(["nmcli", "-t", "device", "show"]) or "")
    gateway = parsers.parse_default_gateway(run(["ip", "route"]) or "") or nm.get("gateway")
    dns = parsers.parse_resolv(_read(resolv_path) or "") or list(nm.get("dns", []))
    info["gateway"] = gateway
    info["dns"] = dns
    if nm.get("connection"):
        info["connection"] = nm["connection"]
    return info


def validate_ping_target(target: str, gateway: Optional[str]) -> str:
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise PingRefused("not an IP address")
    if gateway and _is_ip(gateway) and ip == ipaddress.ip_address(gateway):
        return str(ip)
    if ip.version == 4 and any(ip in net for net in RFC1918):
        return str(ip)
    raise PingRefused("target is neither the default gateway nor RFC1918")


def ping(target: str, gateway: Optional[str]) -> Optional[dict]:
    """Opt-in ping with a fixed small count; refuses unsafe targets."""
    ip = validate_ping_target(target, gateway)
    out = run(["ping"] + PING_ARGS + [ip], timeout=15, ok_codes=(0, 1))
    if out is None:
        return None
    loss = re.search(r"([\d.]+)% packet loss", out)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", out)
    return {"target": ip, "loss": float(loss.group(1)) if loss else None, "avg_ms": float(rtt.group(1)) if rtt else None}
