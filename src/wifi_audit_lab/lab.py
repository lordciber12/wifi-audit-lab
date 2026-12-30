"""Lab mode: run the real pipeline on bundled sample text, no hardware."""
from pathlib import Path
from typing import List, Tuple

from . import parsers
from .models import AP
from .scope import Scope

DATA = Path(__file__).parent / "data"
LAB_SSIDS = ("HomeNet-Demo", "Cafe-Guest-Demo")


def _text(name: str) -> str:
    return (DATA / name).read_text(encoding="utf-8")


def lab_scope() -> Scope:
    """In-memory scope for the fictional lab networks; nothing is written to disk."""
    return Scope([{"ssid": s, "bssid": None, "attestation": "lab sample data", "attested_at": "lab"} for s in LAB_SSIDS])


def lab_inputs() -> Tuple[List[AP], dict]:
    aps = parsers.parse_iw_scan(_text("lab_iw_scan.txt"))
    link = {"iface": "wlan0", "connected": False, "source": "lab"}
    link.update(parsers.parse_iw_link(_text("lab_iw_link.txt")))
    link["gateway"] = parsers.parse_default_gateway(_text("lab_ip_route.txt"))
    link["dns"] = parsers.parse_resolv(_text("lab_resolv.txt"))
    return aps, link
