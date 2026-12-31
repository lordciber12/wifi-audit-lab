"""Command line interface."""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import List, Optional

from . import __version__, lab, report, scope as scope_mod, system
from .i18n import CHECKLIST_IDS, LANGS, detect_lang, t
from .scope import Scope

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_NO_SCOPE, EXIT_NOTHING_IN_SCOPE, EXIT_REFUSED = 0, 1, 2, 3, 4, 5


def _common() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(add_help=False)
    p.add_argument("--lang", choices=LANGS, default=argparse.SUPPRESS, help="es or en (default from $LANG)")
    p.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="disable ANSI colors")
    return p


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    ap = argparse.ArgumentParser(
        prog="wifi-audit-lab", parents=[common],
        description="Defensive, read-only Wi-Fi audit for networks you own or may assess.")
    sub = ap.add_subparsers(dest="cmd", metavar="command")
    sub.required = True

    def add(name, help_):
        return sub.add_parser(name, parents=[common], help=help_, description=help_)

    p = add("scan", "list visible networks (neighbor names are masked)")
    p.add_argument("--iface")
    p.add_argument("--show-bssid", action="store_true", help="show full BSSIDs of in-scope networks")
    p.add_argument("--unmask-neighbors", action="store_true", help="show neighbor SSIDs as the OS reports them")
    p = add("audit", "audit in-scope networks (requires scope)")
    p.add_argument("--iface")
    p.add_argument("--json", action="store_true")
    p.add_argument("--show-bssid", action="store_true")
    p = add("channels", "channel occupancy and advice")
    p.add_argument("--iface")
    p = add("link", "check your own connection (quality, gateway, DNS)")
    p.add_argument("--iface")
    p.add_argument("--ping-gateway", action="store_true", help="opt-in: ping the default gateway (3 packets)")
    p.add_argument("--ping-target", help="override target; must be the gateway or an RFC1918 address")
    p = add("scope", "manage the authorization scope")
    ss = p.add_subparsers(dest="scope_cmd", metavar="action")
    ss.required = True
    for name in ("add", "remove"):
        q = ss.add_parser(name, parents=[common], help=name + " a network")
        q.add_argument("--ssid", required=True)
        q.add_argument("--bssid")
        if name == "add":
            q.add_argument("--attest", action="store_true",
                           help="state that you own this network or have explicit permission")
    ss.add_parser("list", parents=[common], help="show the scope")
    p = add("checklist", "interactive router checklist (saved locally)")
    p.add_argument("--list", action="store_true", help="show saved answers without prompting")
    p = add("lab", "run the pipeline on bundled sample data (no hardware)")
    p.add_argument("--json", action="store_true")
    p = add("report", "write a JSON or Markdown report")
    p.add_argument("--format", choices=("json", "md"), default="md")
    p.add_argument("--output", help="write to this file instead of stdout")
    p.add_argument("--lab", action="store_true", help="use bundled sample data")
    p.add_argument("--iface")
    p.add_argument("--show-bssid", action="store_true", help="do not redact BSSIDs")
    p = add("gui", "start the local dashboard (127.0.0.1 only)")
    p.add_argument("--port", type=int, default=8765, help="port on 127.0.0.1 (default 8765; 0 picks a free one)")
    p.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    p.add_argument("--lab", action="store_true", help="start in lab mode (bundled sample data)")
    add("version", "print the version")
    return ap


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


def _live(args, lang):
    res = system.scan(getattr(args, "iface", None))
    if not res.aps:
        _err(t("scan.failed", lang))
        return None
    return res


def cmd_scan(args, lang, color):
    res = _live(args, lang)
    if not res:
        return EXIT_ERROR
    print(t("scan.source", lang, source=res.source))
    print(report.render_scan(res.aps, Scope.load(), lang, color, args.show_bssid, args.unmask_neighbors), end="")
    return EXIT_OK


def _audit_inputs(args, lang):
    """Return (audit, exit_code); the scope gate is enforced here."""
    sc = Scope.load()
    if sc.empty:
        _err(t("scope.required", lang))
        return None, EXIT_NO_SCOPE
    res = _live(args, lang)
    if not res:
        return None, EXIT_ERROR
    link = system.link_info(res.iface)
    audit = report.build_audit(res.aps, sc, link, source=res.source,
                               redact=not getattr(args, "show_bssid", False))
    if not audit["networks"]:
        _err(t("audit.no_inscope", lang))
        return None, EXIT_NOTHING_IN_SCOPE
    return audit, EXIT_OK


def cmd_audit(args, lang, color):
    audit, code = _audit_inputs(args, lang)
    if audit is None:
        return code
    print(report.to_json(audit), end="") if args.json else print(report.render(audit, lang, color=color), end="")
    return EXIT_OK


def cmd_channels(args, lang, color):
    res = _live(args, lang)
    if not res:
        return EXIT_ERROR
    audit = report.build_audit(res.aps, Scope.load(), source=res.source)
    st = report.Style(color)
    print(st(t("h.channels", lang), "bold"))
    print("\n".join(report.channel_lines(audit, lang)))
    if audit["networks"]:
        print(st(t("h.advice", lang), "bold"))
        for n in audit["networks"]:
            if n["channel_advice"]:
                print("- %s (%s GHz): %s" % (n["ssid"] or t("lbl.hidden", lang), n["band"], n["channel_advice"]["text"][lang]))
    return EXIT_OK


def cmd_link(args, lang, color):
    link = system.link_info(args.iface)
    if args.ping_gateway or args.ping_target:
        target = args.ping_target or link.get("gateway")
        try:
            if not target:
                raise system.PingRefused("no gateway")
            link["ping"] = system.ping(target, link.get("gateway"))
        except system.PingRefused:
            _err(t("ping.refused", lang))
            return EXIT_REFUSED
        if link["ping"] is None:
            _err(t("ping.failed", lang))
    print(report.Style(color)(t("h.link", lang), "bold"))
    print("\n".join(report.render_link(report.build_audit([], Scope(), link)["link"], lang)))
    return EXIT_OK


def cmd_scope(args, lang, color):
    sc = Scope.load()
    if args.scope_cmd == "list":
        if sc.empty:
            print(t("scope.empty", lang))
        for e in sc.entries:
            name = e["ssid"] + (" [%s]" % e["bssid"] if e.get("bssid") else "")
            print(t("scope.entry", lang, name=name, when=e.get("attested_at", "?")))
        return EXIT_OK
    label = args.ssid + (" [%s]" % args.bssid if args.bssid else "")
    if args.scope_cmd == "add":
        if not args.attest:
            _err(t("scope.attest_needed", lang))
            return EXIT_USAGE
        try:
            entry = sc.add(args.ssid, args.bssid, attest=True)
        except ValueError as exc:
            _err(t("scope.bad_bssid", lang, value=args.bssid) if str(exc) == "bssid" else t("scope.bad_ssid", lang))
            return EXIT_USAGE
        sc.save()
        print(t("scope.added", lang, name=label, when=entry["attested_at"]))
        return EXIT_OK
    if sc.remove(args.ssid, args.bssid):
        sc.save()
        print(t("scope.removed", lang, name=label))
        return EXIT_OK
    _err(t("scope.not_found", lang, name=label))
    return EXIT_ERROR


def cmd_checklist(args, lang, color):
    path = scope_mod.home_dir() / "checklist.json"
    try:
        answers = json.loads(path.read_text(encoding="utf-8")).get("answers", {})
    except (OSError, ValueError, AttributeError):
        answers = {}
    if not args.list:
        print(t("checklist.intro", lang))
        for n, cid in enumerate(CHECKLIST_IDS, 1):
            print("\n%d/%d  %s" % (n, len(CHECKLIST_IDS), t("checklist." + cid, lang)))
            while True:
                try:
                    ans = input(t("checklist.prompt", lang)).strip().lower()[:1] or "s"
                except EOFError:
                    ans = None
                    break
                if ans in ("y", "n", "s"):
                    break
            if ans is None:
                break
            answers[cid] = ans
        scope_mod.write_private(path, {"updated": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
                                       "answers": answers})
        print(t("checklist.saved", lang, path=path))
    st = report.Style(color)
    pending = [c for c in CHECKLIST_IDS if answers.get(c) == "n"]
    for cid in CHECKLIST_IDS:
        status = answers.get(cid, "none")
        print("[%s] %s" % (st(t("checklist.status." + status, lang), {"y": "green", "n": "red"}.get(status, "dim")),
                           t("checklist." + cid, lang)))
    print(t("checklist.pending", lang) if pending else t("checklist.all_done", lang))
    for cid in pending:
        print("- " + t("checklist." + cid, lang))
    return EXIT_OK


def _lab_audit(show_bssid=False):
    aps, link = lab.lab_inputs()
    return report.build_audit(aps, lab.lab_scope(), link, lab=True, source="lab sample data", redact=not show_bssid)


def cmd_lab(args, lang, color):
    audit = _lab_audit()
    print(report.to_json(audit), end="") if args.json else print(report.render(audit, lang, color=color), end="")
    return EXIT_OK


def cmd_report(args, lang, color):
    if args.lab:
        audit = _lab_audit(args.show_bssid)
    else:
        audit, code = _audit_inputs(args, lang)
        if audit is None:
            return code
    text = report.to_json(audit) if args.format == "json" else report.render(audit, lang, md=True)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(t("report.written", lang, path=args.output))
    else:
        print(text, end="")
    return EXIT_OK


def cmd_gui(args, lang, color):
    from . import webui  # imported lazily: only this command needs the HTTP server
    if not 0 <= args.port <= 65535:
        _err(t("gui.bind_failed", lang, port=args.port, error="port"))
        return EXIT_USAGE
    try:
        server = webui.make_server(args.port, args.lab)
    except OSError as exc:
        _err(t("gui.bind_failed", lang, port=args.port, error=exc.strerror or exc))
        return EXIT_ERROR
    url = webui.url_of(server)
    print(t("gui.listening", lang, url=url))
    if not args.no_browser:
        import webbrowser
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    print(t("gui.stopped", lang))
    return EXIT_OK


def cmd_version(args, lang, color):
    print("wifi-audit-lab " + __version__)
    return EXIT_OK


COMMANDS = {"scan": cmd_scan, "audit": cmd_audit, "channels": cmd_channels, "link": cmd_link,
            "scope": cmd_scope, "checklist": cmd_checklist, "lab": cmd_lab, "report": cmd_report,
            "gui": cmd_gui, "version": cmd_version}


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = build_parser().parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    lang = getattr(args, "lang", None) or detect_lang()
    color = not getattr(args, "no_color", False) and "NO_COLOR" not in os.environ and sys.stdout.isatty()
    return COMMANDS[args.cmd](args, lang, color)
