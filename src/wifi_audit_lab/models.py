"""Plain data structures and frequency helpers."""
from dataclasses import dataclass, field
from typing import Dict, List, Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")


def band_of(freq: int) -> str:
    if 2400 <= freq <= 2500:
        return "2.4"
    if 5150 <= freq <= 5895:
        return "5"
    if 5925 <= freq <= 7125:
        return "6"
    return ""


def freq_to_channel(freq: int) -> int:
    band = band_of(freq)
    if band == "2.4":
        return 14 if freq == 2484 else (freq - 2407) // 5
    if band == "5":
        return (freq - 5000) // 5
    if band == "6":
        return (freq - 5950) // 5
    return 0


def quality_to_dbm(quality: float) -> float:
    """Usual NetworkManager style mapping of a 0-100 quality to dBm."""
    return max(0.0, min(100.0, quality)) / 2.0 - 100.0


def dbm_to_quality(dbm: float) -> int:
    return int(max(0, min(100, round(2 * (dbm + 100)))))


@dataclass
class AP:
    ssid: str = ""
    bssid: str = ""
    freq: int = 0
    channel: int = 0
    band: str = ""
    signal_dbm: Optional[float] = None
    quality: Optional[int] = None
    width: Optional[int] = None
    kind: str = "unknown"  # open wep wpa wpa2 wpa3 transition owe unknown
    ciphers: List[str] = field(default_factory=list)
    akm: List[str] = field(default_factory=list)
    pmf: str = "unknown"  # required capable no unknown
    wps: Optional[bool] = None  # None = not observable from this data source
    hidden: bool = False
    standards: List[str] = field(default_factory=list)
    in_use: bool = False
    source: str = ""

    def finish(self) -> "AP":
        """Fill derived fields once the raw ones are set."""
        if self.freq and not self.band:
            self.band = band_of(self.freq)
        if self.freq and not self.channel:
            self.channel = freq_to_channel(self.freq)
        if self.signal_dbm is not None and self.quality is None:
            self.quality = dbm_to_quality(self.signal_dbm)
        if self.signal_dbm is None and self.quality is not None:
            self.signal_dbm = quality_to_dbm(self.quality)
        self.bssid = self.bssid.upper()
        self.hidden = self.hidden or not self.ssid
        return self


@dataclass
class Finding:
    id: str
    severity: str
    params: Dict[str, object] = field(default_factory=dict)
