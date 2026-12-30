"""Channel occupancy, overlap math, congestion score and channel advice."""
import math
from typing import Dict, Iterable, List, Optional

from .models import AP, band_of

BANDS = ("2.4", "5", "6")
CANDIDATES = {
    "2.4": [1, 6, 11],
    "5": [36, 40, 44, 48, 149, 153, 157, 161, 165],  # non-DFS only
    "6": list(range(5, 230, 16)),  # preferred scanning channels
}
MIN_GAIN = 15  # points of congestion improvement before advising a change


def center_freq(band: str, channel: int) -> int:
    if band == "2.4":
        return 2484 if channel == 14 else 2407 + 5 * channel
    if band == "5":
        return 5000 + 5 * channel
    return 5950 + 5 * channel


def overlap_fraction(f1: float, w1: float, f2: float, w2: float) -> float:
    """Share of the first span (f1 +/- w1/2) covered by the second span."""
    lo = max(f1 - w1 / 2.0, f2 - w2 / 2.0)
    hi = min(f1 + w1 / 2.0, f2 + w2 / 2.0)
    return max(0.0, hi - lo) / float(w1)


def signal_weight(dbm: Optional[float]) -> float:
    if dbm is None:
        return 0.5
    return max(0.1, min(1.0, (dbm + 95.0) / 50.0))


def load(freq: int, width: int, aps: Iterable[AP], exclude: Optional[str] = None) -> float:
    total = 0.0
    for ap in aps:
        if not ap.freq or (exclude and ap.bssid == exclude.upper()):
            continue
        total += overlap_fraction(freq, width, ap.freq, ap.width or 20) * signal_weight(ap.signal_dbm)
    return total


def congestion_score(value: float) -> int:
    """Map summed weighted overlap to 0-100 (0 = empty air)."""
    return int(min(100, round(100 * (1 - math.exp(-value / 2.5)))))


def congestion_level(score: int) -> str:
    return "low" if score < 25 else "moderate" if score < 50 else "high" if score < 75 else "severe"


def ap_congestion(ap: AP, aps: Iterable[AP]) -> int:
    """Congestion seen by this AP at its own width, excluding itself."""
    if not ap.freq:
        return 0
    return congestion_score(load(ap.freq, ap.width or 20, aps, exclude=ap.bssid))


def occupancy(aps: Iterable[AP]) -> Dict[str, Dict[int, int]]:
    """Per band: AP count per primary channel."""
    out: Dict[str, Dict[int, int]] = {b: {} for b in BANDS}
    for ap in aps:
        band = ap.band or band_of(ap.freq)
        if band in out and ap.channel:
            out[band][ap.channel] = out[band].get(ap.channel, 0) + 1
    return {b: dict(sorted(v.items())) for b, v in out.items()}


def band_summary(aps: List[AP]) -> Dict[str, dict]:
    """Aggregate view per band: counts, occupancy and congestion of candidates."""
    occ = occupancy(aps)
    out = {}
    for band in BANDS:
        n = sum(occ[band].values())
        if not n:
            continue
        cands = {c: congestion_score(load(center_freq(band, c), 20, aps)) for c in CANDIDATES[band]}
        out[band] = {"ap_count": n, "channels": occ[band], "candidates": cands}
    return out


def recommend(ap: AP, aps: List[AP]) -> Optional[dict]:
    """Best channel for an in-scope AP assuming a 20 MHz primary footprint."""
    if not ap.freq or ap.band not in CANDIDATES:
        return None
    cur = ap_congestion(ap, aps)
    best_ch, best_score = ap.channel, cur
    ranked = sorted(
        (congestion_score(load(center_freq(ap.band, c), 20, aps, exclude=ap.bssid)), c)
        for c in CANDIDATES[ap.band]
    )
    if ranked and ranked[0][0] <= cur - MIN_GAIN and ranked[0][1] != ap.channel:
        best_score, best_ch = ranked[0]
    return {
        "band": ap.band,
        "current_channel": ap.channel,
        "current_score": cur,
        "best_channel": best_ch,
        "best_score": best_score,
        "change": best_ch != ap.channel,
    }


def signal_label(dbm: Optional[float]) -> str:
    if dbm is None:
        return "unknown"
    if dbm >= -50:
        return "excellent"
    if dbm >= -60:
        return "good"
    if dbm >= -70:
        return "fair"
    if dbm >= -80:
        return "weak"
    return "very_weak"
