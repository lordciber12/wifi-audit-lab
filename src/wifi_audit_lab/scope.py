"""Authorization scope: the gate that decides which networks may be audited."""
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from .models import AP

ATTESTATION = "I own this network or have explicit permission"
BSSID_RE = re.compile(r"(?i)^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def home_dir() -> Path:
    env = os.environ.get("WIFI_AUDIT_LAB_HOME")
    return Path(env) if env else Path.home() / ".config" / "wifi-audit-lab"


def scope_path() -> Path:
    return home_dir() / "scope.json"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def write_private(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path.parent), 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    os.replace(str(tmp), str(path))


class Scope:
    """Entry with a BSSID matches that BSSID only; an SSID-only entry matches by SSID."""

    def __init__(self, entries: Optional[List[dict]] = None):
        self.entries = entries or []

    @classmethod
    def load(cls, path: Optional[Path] = None) -> "Scope":
        path = path or scope_path()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            entries = [e for e in data.get("entries", []) if isinstance(e, dict) and e.get("ssid")]
        except (OSError, ValueError, AttributeError):
            entries = []
        return cls(entries)

    def save(self, path: Optional[Path] = None) -> None:
        write_private(path or scope_path(), {"version": 1, "entries": self.entries})

    @property
    def empty(self) -> bool:
        return not self.entries

    def add(self, ssid: str, bssid: Optional[str] = None, attest: bool = False) -> dict:
        if not attest:
            raise PermissionError("attestation required")
        if not 1 <= len(ssid) <= 32:
            raise ValueError("ssid")
        if bssid and not BSSID_RE.match(bssid):
            raise ValueError("bssid")
        entry = {
            "ssid": ssid,
            "bssid": bssid.upper() if bssid else None,
            "attestation": ATTESTATION,
            "attested_at": _now(),
        }
        self.entries = [e for e in self.entries if (e["ssid"], e.get("bssid")) != (ssid, entry["bssid"])]
        self.entries.append(entry)
        return entry

    def remove(self, ssid: str, bssid: Optional[str] = None) -> int:
        key = bssid.upper() if bssid else None
        before = len(self.entries)
        self.entries = [e for e in self.entries if not (e["ssid"] == ssid and (key is None or e.get("bssid") == key))]
        return before - len(self.entries)

    def matches(self, ap: AP) -> bool:
        for e in self.entries:
            if e.get("bssid"):
                if ap.bssid.upper() == e["bssid"].upper():
                    return True
            elif ap.ssid and ap.ssid == e["ssid"]:
                return True
        return False

    def split(self, aps: List[AP]):
        """Return (in_scope, neighbors); neighbors are sorted strongest first."""
        mine = [a for a in aps if self.matches(a)]
        rest = [a for a in aps if not self.matches(a)]
        rest.sort(key=lambda a: (-(a.signal_dbm if a.signal_dbm is not None else -200), a.bssid))
        return mine, rest
