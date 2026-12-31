"""Parsers for nmcli (terse), iw scan/link, iwlist and /proc/net/wireless text.

All parsers are pure functions over text; they never touch the system.
"""
import re
from typing import Dict, List, Optional

from .models import AP

NMCLI_FIELDS = ["IN-USE", "SSID", "BSSID", "MODE", "CHAN", "FREQ", "RATE", "SIGNAL", "SECURITY"]
_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")


def decode_ssid(raw: str) -> str:
    """Decode iw/iwlist style \\xNN escapes; all-NUL SSIDs mean hidden."""
    if "\\x" in raw:
        data = bytearray()
        pos = 0
        for m in _HEX_ESC.finditer(raw):
            data += raw[pos:m.start()].encode("utf-8")
            data.append(int(m.group(1), 16))
            pos = m.end()
        data += raw[pos:].encode("utf-8")
        raw = data.decode("utf-8", errors="replace")
    return "" if not raw.strip("\x00 ") else raw


def _uniq(items):
    out = []
    for i in items:
        if i and i not in out:
            out.append(i)
    return out


def classify(privacy: bool, rsn: Optional[dict], wpa: Optional[dict]) -> str:
    """rsn/wpa are dicts with an 'akm' list, or None when the IE is absent."""
    if rsn is not None:
        akm = rsn.get("akm", [])
        if "OWE" in akm and not {"PSK", "SAE", "802.1X"} & set(akm):
            return "owe"
        if "SAE" in akm:
            return "transition" if "PSK" in akm else "wpa3"
        return "wpa2"
    if wpa is not None:
        return "wpa"
    return "wep" if privacy else "open"


def _norm_akm(text: str) -> List[str]:
    text = text.replace("IEEE ", "").replace("802.1x", "802.1X")
    out = []
    for tok in text.split():
        if "SAE" in tok:
            out.append("SAE")
        elif "OWE" in tok:
            out.append("OWE")
        elif "802.1X" in tok:
            out.append("802.1X")
        elif "PSK" in tok:
            out.append("PSK")
    return _uniq(out)


def _norm_ciphers(text: str) -> List[str]:
    out = []
    for tok in re.split(r"[\s,]+", text):
        tok = tok.upper().strip()
        if tok in ("TKIP", "CCMP", "GCMP", "CCMP-256", "GCMP-256", "WEP-40", "WEP-104"):
            out.append(tok)
    return _uniq(out)


# --------------------------------------------------------------- nmcli ---
def split_terse(line: str) -> List[str]:
    """Split an nmcli terse line on unescaped colons and unescape \\: and \\\\."""
    parts, cur, i = [], [], 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            cur.append(line[i + 1])
            i += 2
            continue
        if c == ":":
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    parts.append("".join(cur))
    return parts


def parse_nmcli(text: str, fields: Optional[List[str]] = None) -> List[AP]:
    fields = fields or NMCLI_FIELDS
    aps = []
    for line in text.splitlines():
        if not line.strip():
            continue
        parts = split_terse(line)
        extra = len(parts) - len(fields)
        if extra < 0:
            continue
        if extra > 0 and "SSID" in fields:  # unescaped colons inside the SSID
            i = fields.index("SSID")
            parts[i:i + extra + 1] = [":".join(parts[i:i + extra + 1])]
        row = dict(zip(fields, parts))
        bssid = row.get("BSSID", "")
        if not re.fullmatch(r"(?i)[0-9a-f]{2}(:[0-9a-f]{2}){5}", bssid):
            continue
        ssid = row.get("SSID", "")
        ap = AP(ssid="" if ssid == "--" else ssid, bssid=bssid, source="nmcli")
        ap.in_use = row.get("IN-USE", "").strip() == "*"
        m = re.match(r"(\d+)", row.get("FREQ", ""))
        ap.freq = int(m.group(1)) if m else 0
        if row.get("CHAN", "").isdigit():
            ap.channel = int(row["CHAN"])
        if row.get("SIGNAL", "").isdigit():
            ap.quality = int(row["SIGNAL"])
        _nmcli_security(ap, row.get("SECURITY", ""))
        aps.append(ap.finish())
    return aps


def _nmcli_security(ap: AP, sec: str) -> None:
    toks = set(sec.replace("--", " ").split())
    ent = "802.1X" in toks
    if "WPA3" in toks and "WPA2" in toks:
        ap.kind, ap.akm, ap.pmf = "transition", ["PSK", "SAE"], "capable"
    elif "WPA3" in toks:
        ap.kind, ap.akm, ap.pmf = "wpa3", ["802.1X" if ent else "SAE"], "required"
    elif "WPA2" in toks:
        ap.kind, ap.akm = "wpa2", ["802.1X" if ent else "PSK"]
    elif "WPA1" in toks or "WPA" in toks:
        ap.kind, ap.akm = "wpa", ["802.1X" if ent else "PSK"]
    elif "OWE" in toks:
        ap.kind, ap.akm = "owe", ["OWE"]
    elif "WEP" in toks:
        ap.kind = "wep"
    else:
        ap.kind = "open"


# ------------------------------------------------------------------ iw ---
_WIDTH_VHT = {"1": 80, "2": 160, "3": 160}


def parse_iw_scan(text: str) -> List[AP]:
    blocks, cur = [], None
    for line in text.splitlines():
        if line.startswith("BSS "):
            cur = [line]
            blocks.append(cur)
        elif cur is not None:
            cur.append(line)
    parsed = [_iw_block(b) for b in blocks]
    return [a for a in parsed if a is not None]


def _iw_block(lines: List[str]) -> Optional[AP]:
    m = re.match(r"BSS\s+([0-9A-Fa-f:]{17})", lines[0])
    if not m:
        return None
    ap = AP(bssid=m.group(1), source="iw", in_use="associated" in lines[0])
    section, privacy = "", False
    sec: Dict[str, dict] = {}
    ht_width, ht_off, vht_width = None, "", None
    standards = []
    wps = False
    for raw in lines[1:]:
        s = raw.strip()
        if not s:
            continue
        if s.startswith("*"):
            key, _, val = s[1:].partition(":")
            _iw_bullet(section, key.strip(), val.strip(), sec)
            if section in ("HT operation", "VHT operation", "HE operation"):
                k, v = key.strip().lower(), val.strip()
                if section == "HT operation" and k == "secondary channel offset":
                    ht_off = v
                elif section == "HT operation" and k == "sta channel width":
                    ht_width = v
                elif k == "channel width" and v[:1] in _WIDTH_VHT:
                    vht_width = _WIDTH_VHT[v[:1]]
            continue
        key, _, val = s.partition(":")
        key, val = key.strip(), val.strip()
        if val.startswith("*"):  # "RSN:\t * Version: 1"
            section = key
            wps = wps or key == "WPS"
            k2, _, v2 = val[1:].partition(":")
            _iw_bullet(section, k2.strip(), v2.strip(), sec)
            continue
        section = key
        if key == "freq":
            try:
                ap.freq = int(float(val))
            except ValueError:
                pass
        elif key == "signal":
            m2 = re.match(r"(-?\d+(?:\.\d+)?)", val)
            if m2:
                ap.signal_dbm = float(m2.group(1))
        elif key == "SSID":
            ap.ssid = decode_ssid(val)
        elif key == "capability":
            privacy = "Privacy" in val.split("(")[0].split()
        elif key == "DS Parameter set":
            m3 = re.search(r"channel (\d+)", val)
            if m3:
                ap.channel = int(m3.group(1))
        elif key == "WPS":
            wps = True
        elif key in ("HT capabilities", "VHT capabilities", "HE capabilities", "EHT capabilities"):
            standards.append({"HT": "n", "VHT": "ac", "HE": "ax", "EHT": "be"}[key.split()[0]])
        if key in ("RSN", "WPA"):
            sec.setdefault(key, {"akm": [], "ciphers": [], "pmf": None})
    rsn, wpa = sec.get("RSN"), sec.get("WPA")
    ap.kind = classify(privacy, rsn, wpa)
    ap.akm = _uniq((rsn or {}).get("akm", []) + (wpa or {}).get("akm", []))
    ap.ciphers = _uniq((rsn or {}).get("ciphers", []) + (wpa or {}).get("ciphers", []))
    if rsn is not None:
        ap.pmf = rsn.get("pmf") or "no"
    ap.wps = wps
    ap.standards = _uniq(standards)
    if vht_width:
        ap.width = vht_width
    elif ht_width is not None:
        wide = ht_width.lower() == "any" or "40" in ht_width
        ap.width = 40 if wide and "no secondary" not in ht_off else 20
    elif ap.freq:
        ap.width = 20
    return ap.finish()


def _iw_bullet(section: str, key: str, val: str, sec: Dict[str, dict]) -> None:
    if section not in ("RSN", "WPA"):
        return
    d = sec.setdefault(section, {"akm": [], "ciphers": [], "pmf": None})
    k = key.lower()
    if k == "group cipher":
        d["ciphers"] += _norm_ciphers(val)
    elif k.startswith("pairwise cipher"):
        d["ciphers"] += _norm_ciphers(val)
    elif k.startswith("authentication suite"):
        d["akm"] += _norm_akm(val)
    elif k == "capabilities":
        if "MFP-required" in val:
            d["pmf"] = "required"
        elif "MFP-capable" in val:
            d["pmf"] = "capable"


def parse_iw_link(text: str) -> Dict[str, object]:
    out: Dict[str, object] = {"connected": False}
    if not text.strip() or text.lstrip().startswith("Not connected"):
        return out
    m = re.search(r"Connected to ([0-9A-Fa-f:]{17})", text)
    if not m:
        return out
    out["connected"] = True
    out["bssid"] = m.group(1).upper()
    for key, pat, cast in (
        ("ssid", r"SSID: (.*)", lambda v: decode_ssid(v.strip())),
        ("freq", r"freq: (\d+)", lambda v: int(v)),
        ("signal_dbm", r"signal: (-?\d+(?:\.\d+)?) dBm", float),
        ("tx_bitrate", r"tx bitrate: (.*)", lambda v: v.strip()),
        ("rx_bitrate", r"rx bitrate: (.*)", lambda v: v.strip()),
    ):
        mm = re.search(pat, text)
        if mm:
            out[key] = cast(mm.group(1))
    return out


# --------------------------------------------------------------- iwlist ---
def parse_iwlist(text: str) -> List[AP]:
    aps, ap, ie = [], None, None
    sec: Dict[str, dict] = {}

    def close():
        if ap is None:
            return
        if not ap.freq and ap.channel:  # only a channel number was printed
            ap.freq = 2407 + 5 * ap.channel if ap.channel <= 13 else 5000 + 5 * ap.channel
            ap.channel = 0
        ap.kind = classify(privacy[0], sec.get("rsn"), sec.get("wpa"))
        ap.akm = _uniq(sum((d["akm"] for d in sec.values()), []))
        ap.ciphers = _uniq(sum((d["ciphers"] for d in sec.values()), []))
        aps.append(ap.finish())

    privacy = [False]
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"Cell \d+ - Address: ([0-9A-Fa-f:]{17})", s)
        if m:
            close()
            ap, ie, sec, privacy = AP(bssid=m.group(1), source="iwlist"), None, {}, [False]
            continue
        if ap is None:
            continue
        if s.startswith("ESSID:"):
            ap.ssid = decode_ssid(s[6:].strip().strip('"'))
        elif s.startswith("Encryption key:"):
            privacy[0] = s.endswith("on")
        elif s.startswith("Frequency") or s.startswith("Channel:"):
            m2 = re.search(r"Frequency[:=]\s*([\d.]+)\s*GHz", s)
            if m2:
                ap.freq = int(round(float(m2.group(1)) * 1000))
            m3 = re.search(r"Channel[: ]\s*(\d+)", s)
            if m3 and not ap.channel:
                ap.channel = int(m3.group(1))
        elif "Quality" in s or "Signal level" in s:
            m4 = re.search(r"Signal level[=:](-?\d+)\s*dBm", s)
            m5 = re.search(r"Quality[=:](\d+)/(\d+)", s)
            if m4:
                ap.signal_dbm = float(m4.group(1))
            if m5 and int(m5.group(2)):
                ap.quality = int(round(100.0 * int(m5.group(1)) / int(m5.group(2))))
            if not m4:
                m6 = re.search(r"Signal level[=:](\d+)/(\d+)", s)
                if m6 and int(m6.group(2)):
                    ap.quality = int(round(100.0 * int(m6.group(1)) / int(m6.group(2))))
        elif s.startswith("IE:"):
            low = s.lower()
            if "wpa2" in low or "802.11i" in low:
                ie = "rsn"
            elif "wpa" in low:
                ie = "wpa"
            else:
                ie = None
            if ie:
                sec[ie] = {"akm": [], "ciphers": [], "pmf": None}
        elif ie and ":" in s:
            k, _, v = s.partition(":")
            k = k.lower()
            if "cipher" in k:
                sec[ie]["ciphers"] += _norm_ciphers(v)
            elif "authentication" in k:
                sec[ie]["akm"] += _norm_akm(v)
    close()
    return aps


# ------------------------------------------------------- /proc, ip, dns ---
def parse_proc_wireless(text: str) -> Dict[str, Dict[str, float]]:
    out = {}
    for line in text.splitlines():
        if ":" not in line or line.lstrip().startswith(("Inter", "face")):
            continue
        name, _, rest = line.partition(":")
        f = rest.split()
        if len(f) < 3:
            continue
        try:
            link = float(f[1].rstrip("."))
            level = float(f[2].rstrip("."))
        except ValueError:
            continue
        if level > 0:
            level -= 256
        out[name.strip()] = {"link": link, "level": level, "quality": min(100.0, link / 70.0 * 100.0)}
    return out


def parse_default_gateway(route_text: str) -> Optional[str]:
    for line in route_text.splitlines():
        m = re.match(r"default via (\d+\.\d+\.\d+\.\d+)", line.strip())
        if m:
            return m.group(1)
    return None


def parse_resolv(text: str) -> List[str]:
    out = []
    for line in text.splitlines():
        parts = line.split("#")[0].split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            out.append(parts[1])
    return out


def parse_nmcli_device_show(text: str) -> Dict[str, object]:
    out: Dict[str, object] = {"dns": []}
    for line in text.splitlines():
        parts = split_terse(line)
        if len(parts) < 2:
            continue
        key, val = parts[0], ":".join(parts[1:])
        if key.startswith("IP4.DNS") and val:
            out["dns"].append(val)
        elif key == "IP4.GATEWAY" and val and val != "--":
            out["gateway"] = val
        elif key == "GENERAL.CONNECTION" and val and val != "--":
            out["connection"] = val
        elif key == "GENERAL.DEVICE":
            out["device"] = val
    return out
