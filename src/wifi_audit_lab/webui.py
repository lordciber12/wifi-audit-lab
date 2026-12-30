"""Local dashboard: a tiny JSON API plus one static page, bound to 127.0.0.1 only.

All data comes from the same functions the command line uses (system.scan, report.build_audit,
Scope, lab), so the authorization gate and neighbor masking are identical. Nothing is sent
anywhere; the server never makes outbound connections.
"""
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs, urlparse

from . import __version__, lab, report, system
from .i18n import CATALOG, LANGS, detect_lang, t
from .scope import ATTESTATION, Scope

HOST = "127.0.0.1"
MAX_BODY = 16 * 1024
DASHBOARD = Path(__file__).parent / "data" / "dashboard.html"
TOKEN_PLACEHOLDER = "__SESSION_TOKEN__"
LAB_PLACEHOLDER = "__LAB_DEFAULT__"
# Catalog prefixes the page may use (everything else stays server side).
UI_PREFIXES = ("ui.", "h.", "lbl.", "level.", "sev.", "sec.", "signal.", "grade.", "link.", "lab.banner",
               "scope.", "audit.", "scan.", "disclaimer", "neighbor.", "advice.")
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def ui_strings(lang: str) -> dict:
    return {k: v for k, v in CATALOG[lang].items() if k.startswith(UI_PREFIXES)}


class Session:
    """Server state: random token, cached scan per mode (scope is always re-read from disk)."""

    def __init__(self, lab_default: bool = False):
        self.token = secrets.token_urlsafe(32)
        self.lab_default = lab_default
        self._lock = threading.Lock()
        self._cache = {}

    def inputs(self, lab_mode: bool, refresh: bool = False):
        """Return (aps, link, source, error_key)."""
        with self._lock:
            if lab_mode:
                aps, link = lab.lab_inputs()
                return aps, link, "lab sample data", None
            if refresh or "live" not in self._cache:
                res = system.scan()
                link = system.link_info(res.iface)
                self._cache["live"] = (res.aps, link, res.source, None if res.aps else "scan.failed")
            return self._cache["live"]

    def scope(self, lab_mode: bool) -> Scope:
        return lab.lab_scope() if lab_mode else Scope.load()

    def audit(self, lab_mode: bool, refresh: bool = False):
        aps, link, source, err = self.inputs(lab_mode, refresh)
        sc = self.scope(lab_mode)
        return report.build_audit(aps, sc, link, lab=lab_mode, source=source, redact=True), aps, sc, err

    def state(self, lang: str, lab_mode: bool, refresh: bool = False) -> dict:
        audit, aps, sc, err = self.audit(lab_mode, refresh)
        mine, others = sc.split(aps)
        visible = [{"name": a.ssid or t("lbl.hidden", lang), "in_scope": True, "band": a.band, "channel": a.channel,
                    "signal_dbm": a.signal_dbm, "security": a.kind, "in_use": a.in_use} for a in mine]
        # neighbors are numbered, never named, and carry no BSSID
        visible += [{"name": t("neighbor.name", lang, n=i), "in_scope": False, "band": a.band, "channel": a.channel,
                     "signal_dbm": a.signal_dbm, "security": a.kind, "in_use": False}
                    for i, a in enumerate(others, 1)]
        return {
            "version": __version__, "lang": lang, "lab": lab_mode, "source": audit["source"],
            "error": t(err, lang) if err else None,
            "scope": {"empty": sc.empty, "editable": not lab_mode, "attestation": ATTESTATION,
                      "entries": audit["scope"]},
            "visible": visible, "networks": audit["networks"], "neighbors": audit["neighbors"],
            "channels": audit["channels"], "link": audit["link"], "advisory": audit["advisory"][lang],
            "generated_at": audit["generated_at"], "i18n": ui_strings(lang),
        }


def render_page(session: Session) -> bytes:
    text = DASHBOARD.read_text(encoding="utf-8")
    return text.replace(TOKEN_PLACEHOLDER, session.token).replace(LAB_PLACEHOLDER, "1" if session.lab_default else "0").encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "WifiAuditLab"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep the console quiet
        pass

    # ---- plumbing
    def _send(self, code: int, body: bytes, ctype: str, extra: Optional[dict] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data) -> None:
        self._send(code, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        port = self.server.server_address[1]
        return (self.headers.get("Host") or "").lower() in ("127.0.0.1:%d" % port, "localhost:%d" % port)

    def _token_ok(self) -> bool:
        given = self.headers.get("X-Session-Token") or ""
        return secrets.compare_digest(given.encode("utf-8"), self.server.session.token.encode("utf-8"))

    def _params(self):
        q = parse_qs(urlparse(self.path).query)
        lang = (q.get("lang") or [""])[0]
        lang = lang if lang in LANGS else detect_lang()
        lab_mode = (q.get("lab") or ["1" if self.server.session.lab_default else "0"])[0] == "1"
        return q, lang, lab_mode

    # ---- verbs
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        path = urlparse(self.path).path
        session = self.server.session
        try:
            if path in ("/", "/index.html"):
                return self._send(200, render_page(session), "text/html; charset=utf-8")
            if path == "/api/state":
                _, lang, lab_mode = self._params()
                return self._json(200, session.state(lang, lab_mode))
            if path == "/api/report":
                return self._report()
        except Exception as exc:  # never leak a traceback to the page
            return self._json(500, {"error": type(exc).__name__})
        return self._json(404, {"error": "not found"})

    def _report(self):
        q, lang, lab_mode = self._params()
        fmt = (q.get("format") or ["json"])[0]
        if fmt not in ("json", "md"):
            return self._json(400, {"error": "format must be json or md"})
        audit, _, sc, err = self.server.session.audit(lab_mode)
        if sc.empty:  # same gates as the CLI
            return self._json(403, {"error": t("scope.required", lang)})
        if not audit["networks"]:
            return self._json(409, {"error": t("scan.failed", lang) if err else t("audit.no_inscope", lang)})
        if fmt == "md":
            return self._send(200, report.render(audit, lang, md=True).encode("utf-8"),
                              "text/markdown; charset=utf-8", {"Content-Disposition": "inline; filename=report.md"})
        return self._send(200, report.to_json(audit).encode("utf-8"), "application/json; charset=utf-8")

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "forbidden host"})
        if not self._token_ok():
            return self._json(403, {"error": "missing or bad session token"})
        path = urlparse(self.path).path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._json(413, {"error": "bad body size"})
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
            if not isinstance(body, dict):
                raise ValueError
        except ValueError:
            return self._json(400, {"error": "invalid JSON"})
        _, lang, lab_mode = self._params()
        try:
            if path == "/api/refresh":
                return self._json(200, self.server.session.state(lang, lab_mode, refresh=True))
            if path == "/api/scope":
                return self._scope(body, lang, lab_mode)
        except Exception as exc:
            return self._json(500, {"error": type(exc).__name__})
        return self._json(404, {"error": "not found"})

    def _scope(self, body: dict, lang: str, lab_mode: bool):
        if lab_mode:
            return self._json(400, {"error": t("lab.banner", lang)})
        ssid, bssid = body.get("ssid"), body.get("bssid") or None
        if not isinstance(ssid, str) or (bssid is not None and not isinstance(bssid, str)):
            return self._json(400, {"error": t("scope.bad_ssid", lang)})
        sc = Scope.load()
        if body.get("action") == "remove":
            if not sc.remove(ssid, bssid):
                return self._json(404, {"error": t("scope.not_found", lang, name=ssid)})
            sc.save()
        else:
            if body.get("attest") is not True:
                return self._json(400, {"error": t("scope.attest_needed", lang)})
            try:
                sc.add(ssid, bssid, attest=True)
            except ValueError as exc:
                msg = t("scope.bad_bssid", lang, value=bssid) if str(exc) == "bssid" else t("scope.bad_ssid", lang)
                return self._json(400, {"error": msg})
            sc.save()
        return self._json(200, self.server.session.state(lang, lab_mode))


def make_server(port: int = 0, lab_mode: bool = False) -> ThreadingHTTPServer:
    """Create (but do not run) the loopback-only server; port 0 picks a free port."""
    server = ThreadingHTTPServer((HOST, port), Handler)
    server.daemon_threads = True
    server.session = Session(lab_mode)
    return server


def url_of(server: ThreadingHTTPServer) -> str:
    return "http://%s:%d/" % (HOST, server.server_address[1])
