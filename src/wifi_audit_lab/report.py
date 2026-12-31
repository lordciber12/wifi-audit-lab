"""Build the audit data structure (JSON) and render it as text or Markdown."""
import json
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__, channels, rules
from .i18n import LANGS, t
from .models import AP
from .scope import Scope


def bi(key: str, **params) -> dict:
    return {lang: t(key, lang, **params) for lang in LANGS}


def redact_bssid(bssid: str) -> str:
    parts = bssid.upper().split(":")
    return ":".join(parts[:3] + ["XX"] * 3) if len(parts) == 6 else "XX"


def _bssid(value: str, redact: bool) -> str:
    return redact_bssid(value) if redact else value.upper()


def _network(ap: AP, aps: List[AP], redact: bool) -> dict:
    findings = rules.evaluate(ap, aps)
    value = rules.score(findings)
    adv = channels.recommend(ap, aps)
    if adv:
        adv["text"] = bi("advice.move", cur=adv["current_channel"], cs=adv["current_score"],
                         best=adv["best_channel"], bs=adv["best_score"]) if adv["change"] else \
            bi("advice.keep", cur=adv["current_channel"], cs=adv["current_score"])
    cong = channels.ap_congestion(ap, aps)
    return {
        "ssid": ap.ssid, "bssid": _bssid(ap.bssid, redact), "hidden": ap.hidden, "in_use": ap.in_use,
        "band": ap.band, "channel": ap.channel, "freq": ap.freq, "width": ap.width,
        "standards": ap.standards, "signal_dbm": ap.signal_dbm, "quality": ap.quality,
        "signal": {"label": channels.signal_label(ap.signal_dbm),
                   "text": bi("signal." + channels.signal_label(ap.signal_dbm))},
        "security": {"kind": ap.kind, "label": bi("sec." + ap.kind), "ciphers": ap.ciphers,
                     "akm": ap.akm, "pmf": ap.pmf, "wps": ap.wps},
        "score": value, "grade": {"level": rules.grade(value), "text": bi("grade." + rules.grade(value))},
        "congestion": {"score": cong, "level": channels.congestion_level(cong)},
        "channel_advice": adv,
        "findings": [{"id": f.id, "severity": f.severity,
                      "title": bi("rule.%s.title" % f.id),
                      "explain": bi("rule.%s.explain" % f.id, **f.params),
                      "fix": bi("rule.%s.fix" % f.id, **f.params)} for f in findings],
    }


def build_audit(aps: List[AP], scope: Scope, link: Optional[dict] = None, lab: bool = False,
                redact: bool = True, source: str = "", now: Optional[datetime] = None) -> dict:
    mine, others = scope.split(aps)
    now = now or datetime.now(timezone.utc)
    link_out = None
    if link is not None:
        link_out = {k: v for k, v in link.items() if k not in ("ssid", "bssid", "connection")}
        ssid = link.get("ssid")
        if ssid and any(e["ssid"] == ssid for e in scope.entries):
            link_out["ssid"] = ssid
        if link.get("bssid"):
            link_out["bssid"] = _bssid(link["bssid"], redact)
        sig = link.get("signal_dbm")
        link_out["signal"] = {"label": channels.signal_label(sig), "text": bi("signal." + channels.signal_label(sig))}
    return {
        "tool": "wifi-audit-lab", "version": __version__,
        "generated_at": now.replace(microsecond=0).isoformat(),
        "mode": "lab" if lab else "live", "source": source,
        "advisory": bi("disclaimer"),
        "scope": [{"ssid": e["ssid"], "bssid": _bssid(e["bssid"], redact) if e.get("bssid") else None,
                   "attested_at": e.get("attested_at")} for e in scope.entries],
        "networks": [_network(a, aps, redact) for a in mine],
        "neighbors": {"count": len(others), "masked": True,
                      "per_band": {b: v["ap_count"] for b, v in channels.band_summary(others).items()}},
        "channels": {b: {"ap_count": v["ap_count"],
                         "channels": {str(c): n for c, n in v["channels"].items()},
                         "candidates": {str(c): s for c, s in v["candidates"].items()}}
                     for b, v in channels.band_summary(aps).items()},
        "link": link_out,
    }


def to_json(audit: dict) -> str:
    return json.dumps(audit, indent=2, ensure_ascii=False) + "\n"


# ------------------------------------------------------------ rendering ---
CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "cyan": "36", "boldred": "1;31"}
SEV_COLOR = {"critical": "boldred", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}
GRADE_COLOR = {"good": "green", "fair": "yellow", "poor": "red", "bad": "boldred"}


class Style:
    def __init__(self, enabled: bool = False):
        self.enabled = enabled

    def __call__(self, text: str, name: str) -> str:
        return "\033[%sm%s\033[0m" % (CODES[name], text) if self.enabled and name else text


def _heading(level: int, text: str, md: bool, st: Style) -> str:
    return ("#" * level + " " + text) if md else "\n" + st(text, "bold")


def _width(w) -> str:
    return "%d MHz" % w if w else "?"


def render(audit: dict, lang: str = "en", md: bool = False, color: bool = False) -> str:
    st = Style(color and not md)
    L = lambda s: s[lang]  # noqa: E731
    out = []
    title = "WiFi Audit Lab " + audit["version"]
    out.append(("# " + title) if md else st(title, "bold"))
    out.append("" if md else "")
    if audit["mode"] == "lab":
        out.append(("> " if md else "") + st(t("lab.banner", lang), "yellow"))
    out.append(("> " if md else "") + L(audit["advisory"]))
    out.append(("- " if md else "") + t("scan.source", lang, source=audit["source"] or "-"))
    out.append(("- " if md else "") + audit["generated_at"])
    out.append(_heading(2, t("h.scope", lang), md, st))
    for e in audit["scope"]:
        out.append("- %s%s" % (e["ssid"], " (%s)" % e["bssid"] if e["bssid"] else ""))
    out.append(_heading(2, t("h.networks", lang), md, st))
    for n in audit["networks"]:
        name = n["ssid"] or t("lbl.hidden", lang)
        sc = "%d/100 %s" % (n["score"], L(n["grade"]["text"]))
        out.append(_heading(3, "%s  [%s %s]" % (name, t("lbl.score", lang), st(sc, GRADE_COLOR[n["grade"]["level"]])), md, st))
        sec = n["security"]
        det = ", ".join(sec["ciphers"] + sec["akm"])
        out.append("- %s: %s" % (t("lbl.bssid", lang), n["bssid"]))
        out.append("- %s / %s / %s: %s GHz / %s / %s" % (t("lbl.band", lang), t("lbl.channel", lang), t("lbl.width", lang),
                                                         n["band"], n["channel"], _width(n["width"])))
        dbm = "%d dBm" % round(n["signal_dbm"]) if n["signal_dbm"] is not None else "?"
        out.append("- %s: %s (%s)" % (t("lbl.signal", lang), dbm, L(n["signal"]["text"])))
        out.append("- %s: %s%s, PMF: %s, WPS: %s" % (
            t("lbl.security", lang), L(sec["label"]), " (%s)" % det if det else "", sec["pmf"],
            {True: "yes", False: "no", None: "?"}[sec["wps"]]))
        out.append("- %s: %d/100 (%s)" % (t("lbl.congestion", lang), n["congestion"]["score"],
                                         t("level." + n["congestion"]["level"], lang)))
        if n["channel_advice"]:
            out.append("- %s: %s" % (t("h.advice", lang), L(n["channel_advice"]["text"])))
        for f in n["findings"]:
            tag = "[%s]" % t("sev." + f["severity"], lang)
            out.append(("- **%s** " % tag if md else "  " + st(tag, SEV_COLOR[f["severity"]]) + " ") + L(f["title"]))
            out.append("    %s" % L(f["explain"]))
            out.append("    -> %s" % L(f["fix"]))
        if not n["findings"]:
            out.append("  OK")
    if not audit["networks"]:
        out.append(t("audit.no_inscope", lang))
    out.append(_heading(2, t("h.neighbors", lang), md, st))
    nb = audit["neighbors"]
    out.append("- " + t("neighbor.summary", lang, count=nb["count"]))
    for band, cnt in nb["per_band"].items():
        out.append("- %s GHz: %d %s" % (band, cnt, t("lbl.aps", lang)))
    out.append(_heading(2, t("h.channels", lang), md, st))
    out.extend(channel_lines(audit, lang))
    if audit["link"]:
        out.append(_heading(2, t("h.link", lang), md, st))
        out.extend(render_link(audit["link"], lang))
    return "\n".join(out) + "\n"


def channel_lines(audit: dict, lang: str) -> List[str]:
    out = []
    for band, v in audit["channels"].items():
        out.append("- %s GHz (%d %s)" % (band, v["ap_count"], t("lbl.aps", lang)))
        for ch, cnt in v["channels"].items():
            out.append("    ch %-3s %s %d" % (ch, "#" * min(cnt, 20), cnt))
        best = sorted(v["candidates"].items(), key=lambda kv: (kv[1], int(kv[0])))[:3]
        out.append("    %s: %s" % (t("lbl.congestion", lang), ", ".join("ch %s=%d" % kv for kv in best)))
    return out


def render_link(link: dict, lang: str) -> List[str]:
    out = []
    if not link.get("connected"):
        out.append("- " + t("link.not_connected", lang))
    else:
        if link.get("ssid"):
            out.append("- SSID: %s" % link["ssid"])
        if link.get("signal_dbm") is not None:
            out.append("- " + t("link.quality", lang, label=link["signal"]["text"][lang], dbm=round(link["signal_dbm"])))
        for k in ("tx_bitrate", "rx_bitrate"):
            if link.get(k):
                out.append("- %s %s: %s" % (t("lbl.rate", lang), k[:2], link[k]))
    out.append("- %s: %s" % (t("lbl.gateway", lang), link.get("gateway") or t("lbl.none", lang)))
    out.append("- %s: %s" % (t("lbl.dns", lang), ", ".join(link.get("dns") or []) or t("lbl.none", lang)))
    if any(d.startswith("127.") for d in link.get("dns") or []):
        out.append("  " + t("link.dns_stub", lang))
    out.append("  " + t("link.dns_info", lang))
    ping = link.get("ping")
    if ping:
        out.append("- " + t("ping.result", lang, target=ping["target"], loss=ping["loss"], avg=ping["avg_ms"]))
    return out


def render_scan(aps: List[AP], scope: Scope, lang: str, color: bool = False,
                show_bssid: bool = False, unmask: bool = False) -> str:
    """List visible networks; neighbors are numbered, never named (unless unmask)."""
    st = Style(color)
    mine, others = scope.split(aps)
    rows = [(a, a.ssid or t("lbl.hidden", lang), True) for a in mine]
    for i, a in enumerate(others, 1):
        rows.append((a, (a.ssid or t("lbl.hidden", lang)) if unmask else t("neighbor.name", lang, n=i), False))
    lines = [st(t("h.visible", lang), "bold")]
    for a, name, own in rows:
        sig = "%d dBm" % round(a.signal_dbm) if a.signal_dbm is not None else "?"
        bssid = "  " + (a.bssid if show_bssid else redact_bssid(a.bssid)) if own else ""
        lines.append("%-22s %s GHz ch %-3s %-8s %s%s%s" % (
            st(name, "green") if own else name, a.band or "?", a.channel or "?", sig,
            t("sec." + a.kind, lang), bssid, "  *" if a.in_use else ""))
    return "\n".join(lines) + "\n"
