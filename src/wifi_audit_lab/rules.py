"""Rule engine: findings per in-scope AP and a 0-100 score."""
import re
from typing import Callable, List, Optional

from . import channels
from .models import AP, SEVERITIES, Finding

WEAK_DBM = -75.0
CONGESTED_SCORE = 50

DEFAULT_SSID_PATTERNS = [
    r"(?i)^(tp-?link)[_-][0-9a-f]{4,6}$",
    r"(?i)^movistar_[0-9a-f]{4}$",
    r"(?i)^wlan_?[0-9a-f]{4}$",
    r"(?i)^jazztel_[0-9a-f]{4}$",
    r"(?i)^vodafone[-_]?[0-9a-f]{4,6}$",
    r"(?i)^orange-[0-9a-f]{4}$",
    r"(?i)^mifibra-[0-9a-f]{4}$",
    r"(?i)^(netgear|linksys|dlink|d-link|asus|huawei|zyxel|belkin)([-_ ]?[0-9a-f]{0,6})(-?[25]g?)?$",
    r"(?i)^fritz!box [0-9a-z ]+$",
    r"(?i)^(att|bt|sky|virginmedia|telekom)([-_][0-9a-f]{4,8}|[0-9]{4,8})$",
    r"(?i)^(default|router|wifi|wireless|home|internet)$",
]
PENALTY = {"critical": 60, "high": 35, "medium": 15, "low": 5, "info": 0}


def looks_default(ssid: str) -> bool:
    return any(re.match(p, ssid) for p in DEFAULT_SSID_PATTERNS)


class Context:
    def __init__(self, all_aps: List[AP]):
        self.aps = all_aps

    def congestion(self, ap: AP) -> int:
        return channels.ap_congestion(ap, self.aps)


def _open(ap, ctx):
    return Finding("OPEN_NETWORK", "critical") if ap.kind == "open" else None


def _wep(ap, ctx):
    return Finding("WEP", "critical") if ap.kind == "wep" else None


def _tkip(ap, ctx):
    return Finding("WPA_TKIP", "high") if ap.kind == "wpa" or "TKIP" in ap.ciphers else None


def _no_pmf(ap, ctx):
    if ap.kind == "wpa2" and ap.pmf == "no" and "802.1X" not in ap.akm:
        return Finding("WPA2_NO_PMF", "medium")
    return None


def _transition(ap, ctx):
    return Finding("WPA3_TRANSITION", "low") if ap.kind == "transition" else None


def _wps(ap, ctx):
    return Finding("WPS_ADVERTISED", "medium") if ap.wps is True else None


def _hidden(ap, ctx):
    return Finding("HIDDEN_SSID", "info") if ap.hidden else None


def _default(ap, ctx):
    if ap.ssid and looks_default(ap.ssid):
        return Finding("DEFAULT_SSID", "low", {"ssid": ap.ssid})
    return None


def _wide(ap, ctx):
    if ap.band == "2.4" and (ap.width or 20) >= 40:
        score = ctx.congestion(ap)
        if score >= CONGESTED_SCORE:
            return Finding("WIDE_24GHZ_CONGESTED", "low", {"score": score})
    return None


def _weak(ap, ctx):
    if ap.signal_dbm is not None and ap.signal_dbm < WEAK_DBM:
        return Finding("WEAK_SIGNAL", "low", {"dbm": int(round(ap.signal_dbm))})
    return None


RULES: List[Callable[[AP, Context], Optional[Finding]]] = [
    _open, _wep, _tkip, _no_pmf, _transition, _wps, _hidden, _default, _wide, _weak,
]
RULE_IDS = (
    "OPEN_NETWORK", "WEP", "WPA_TKIP", "WPA2_NO_PMF", "WPA3_TRANSITION", "WPS_ADVERTISED",
    "HIDDEN_SSID", "DEFAULT_SSID", "WIDE_24GHZ_CONGESTED", "WEAK_SIGNAL",
)


def evaluate(ap: AP, all_aps: List[AP]) -> List[Finding]:
    ctx = Context(all_aps)
    found = [f for f in (r(ap, ctx) for r in RULES) if f]
    return sorted(found, key=lambda f: SEVERITIES.index(f.severity))


def score(findings: List[Finding]) -> int:
    value = max(0, 100 - sum(PENALTY[f.severity] for f in findings))
    sevs = {f.severity for f in findings}
    if "critical" in sevs:
        value = min(value, 25)
    elif "high" in sevs:
        value = min(value, 60)
    return value


def grade(value: int) -> str:
    return "good" if value >= 85 else "fair" if value >= 65 else "poor" if value >= 40 else "bad"
