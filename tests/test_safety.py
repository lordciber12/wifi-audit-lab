import ast
import re
import sys
import unittest
from unittest import mock

from helpers import ROOT, BaseCase, FakeSystem, no_network, run_cli
from wifi_audit_lab import system

# Source trees that must never mention offensive capabilities (docs and tests may, to say we do not).
SCAN_TARGETS = ["src", "install.sh", "Makefile", "pyproject.toml"]
FORBIDDEN = [
    "deauth", "aireplay", "airodump", "airmon", "aircrack", "monitor mode", "type monitor", "hashcat",
    "SOCK_RAW", "AF_PACKET", "sendp", "scapy", "show-secrets", "handshake", "pmkid", "reaver", "bully",
    "mdk4", "wifite", "bettercap", "kismet", "macchanger", "hostapd", "evil twin", "wpa_passphrase",
    "wpa_supplicant.conf", "system-connections",
]


def source_files():
    for target in SCAN_TARGETS:
        p = ROOT / target
        if p.is_file():
            yield p
        else:
            yield from (f for f in p.rglob("*") if f.is_file() and "__pycache__" not in f.parts)


class ForbiddenCapabilityScan(unittest.TestCase):
    def test_no_forbidden_terms_in_source(self):
        files = list(source_files())
        self.assertGreater(len(files), 10)
        for f in files:
            if f.suffix in (".pyc",):
                continue
            text = f.read_text(encoding="utf-8", errors="ignore").lower()
            for term in FORBIDDEN:
                self.assertNotIn(term.lower(), text, "%s contains %r" % (f.relative_to(ROOT), term))

    def test_only_stdlib_imports_and_no_network_modules(self):
        std = getattr(sys, "stdlib_module_names", None)
        banned = {"socket", "urllib", "http", "requests", "smtplib", "ftplib", "telnetlib", "ssl", "asyncio"}
        for f in (ROOT / "src").rglob("*.py"):
            for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    names = [node.module or ""]
                for full in names:
                    n = full.split(".")[0]
                    # the loopback-only dashboard server may use exactly these two stdlib modules
                    if f.name == "webui.py" and full in ("http.server", "urllib.parse"):
                        continue
                    self.assertNotIn(n, banned, f.name)
                    if std:
                        self.assertTrue(n in std or n == "wifi_audit_lab", "%s imports %s" % (f.name, n))

    def test_pyproject_has_no_dependencies(self):
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?m)^dependencies\s*=\s*\[\s*\"")
        self.assertIn("wifi-audit-lab", text)

    def test_no_funding_or_telemetry_artifacts(self):
        self.assertFalse((ROOT / ".github" / "FUNDING.yml").exists())


class Allowlist(unittest.TestCase):
    def test_allowed_commands(self):
        ok = [["nmcli", "-t", "-f", "IN-USE,SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,SECURITY", "device", "wifi", "list"],
              ["nmcli", "-t", "device", "show"], ["nmcli", "-t", "-f", "DEVICE,TYPE", "device"],
              ["iw", "dev", "wlan0", "scan"], ["iw", "dev", "wlan0", "link"], ["iwlist", "wlan0", "scan"],
              ["ip", "route"], ["ping", "-c", "3", "-W", "2", "192.168.1.1"]]
        for argv in ok:
            self.assertTrue(system.is_allowed(argv), argv)

    def test_refused_commands(self):
        bad = [[], ["nmcli", "-s", "device", "wifi", "list"], ["nmcli", "--show-secrets", "connection", "show"],
               ["nmcli", "-t", "-f", "802-11-wireless-security.psk", "connection", "show"],
               ["nmcli", "-t", "-f", "WIFI-PROPERTIES.PSK", "device", "show"],
               ["nmcli", "device", "wifi", "connect", "X"], ["nmcli", "connection", "modify", "x"],
               ["nmcli", "radio", "wifi", "off"],
               ["iw", "dev", "wlan0", "set", "type", "x"], ["iw", "dev", "wlan0", "interface", "add", "m"],
               ["iw", "dev", "wlan0", "scan", "trigger"], ["iw", "dev", "wl;rm", "scan"],
               ["iwlist", "wlan0", "key"], ["ip", "link", "set", "wlan0", "down"], ["ip", "route", "add", "x"],
               ["ping", "-c", "100", "-W", "2", "192.168.1.1"], ["ping", "-f", "192.168.1.1"],
               ["ping", "-c", "3", "-W", "2", "example.com"], ["ip", "neigh"], ["tcpdump", "-i", "wlan0"],
               ["sh", "-c", "iw dev wlan0 scan"], ["cat", "/etc/shadow"]]
        for argv in bad:
            self.assertFalse(system.is_allowed(argv), argv)

    def test_run_raises_instead_of_executing(self):
        with mock.patch("subprocess.run") as m:
            with self.assertRaises(PermissionError):
                system.run(["nmcli", "--show-secrets", "device"])
            m.assert_not_called()

    def test_missing_binary_or_failure_gives_none(self):
        with mock.patch("subprocess.run", side_effect=FileNotFoundError):
            self.assertIsNone(system.run(["ip", "route"]))


class NoSecrets(BaseCase):
    def test_no_command_ever_asks_for_secrets(self):
        self.add_scope("HomeNet-Demo")
        fake = FakeSystem()
        with no_network():
            for argv in (["scan"], ["audit"], ["channels"], ["link", "--ping-gateway"], ["report"]):
                run_cli(argv + ["--no-color"], fake)
        self.assertGreater(len(fake.calls), 8)
        for call in fake.calls:
            low = " ".join(call).lower()
            self.assertNotIn("secret", low)
            self.assertNotIn("psk", low.replace("ssid,bssid", ""))
            self.assertNotIn("password", low)
            self.assertNotIn("-s", call[1:])
            self.assertTrue(system.is_allowed(call), call)

    def test_reports_never_contain_key_material_fields(self):
        text = run_cli(["lab", "--json"])[1]
        self.assertIsNone(re.search(r'(?i)"(password|passphrase|psk|key|secret|wifi_password)"\s*:', text))


class NoNetwork(BaseCase):
    def test_every_non_ping_command_works_with_sockets_disabled(self):
        self.add_scope("HomeNet-Demo")
        fake = FakeSystem()
        with no_network():
            codes = [run_cli(argv, fake)[0] for argv in (
                ["scan"], ["audit"], ["audit", "--json"], ["channels"], ["link"], ["lab"], ["report", "--lab"],
                ["scope", "list"], ["version"], ["checklist", "--list"])]
        self.assertEqual(codes, [0] * len(codes))
        self.assertFalse(any(c[0] == "ping" for c in fake.calls))

    def test_ping_goes_through_system_ping_not_sockets(self):
        fake = FakeSystem()
        with no_network():
            rc = run_cli(["link", "--ping-gateway"], fake)[0]
        self.assertEqual(rc, 0)
        self.assertEqual([c[0] for c in fake.calls if c[0] == "ping"], ["ping"])


class PingGuard(unittest.TestCase):
    def test_accepts_gateway_and_rfc1918(self):
        for target in ("192.168.1.1", "192.168.50.7", "10.1.2.3", "172.16.0.9", "172.31.255.254"):
            self.assertEqual(system.validate_ping_target(target, "192.168.1.1"), target)
        self.assertEqual(system.validate_ping_target("203.0.113.1", "203.0.113.1"), "203.0.113.1")

    def test_refuses_everything_else(self):
        for target in ("8.8.8.8", "1.1.1.1", "172.32.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "224.0.0.1",
                       "example.com", "", "192.168.1.1; ls", "::1", "fe80::1", "2001:db8::1"):
            with self.assertRaises(system.PingRefused, msg=target):
                system.validate_ping_target(target, "192.168.1.1")

    def test_refuses_when_no_gateway_known_and_public(self):
        with self.assertRaises(system.PingRefused):
            system.validate_ping_target("8.8.8.8", None)

    def test_refused_target_never_reaches_subprocess(self):
        with mock.patch("subprocess.run") as m:
            with self.assertRaises(system.PingRefused):
                system.ping("8.8.8.8", "192.168.1.1")
            m.assert_not_called()

    def test_ping_result_parsing_and_fixed_count(self):
        fake = FakeSystem()
        with mock.patch("subprocess.run", fake):
            res = system.ping("192.168.1.1", "192.168.1.1")
        self.assertEqual(res, {"target": "192.168.1.1", "loss": 0.0, "avg_ms": 2.5})
        self.assertEqual(fake.calls, [["ping", "-c", "3", "-W", "2", "192.168.1.1"]])

    def test_total_loss_is_reported_not_error(self):
        fake = FakeSystem(ping_out="3 packets transmitted, 0 received, 100% packet loss, time 2050ms\n")
        with mock.patch("subprocess.run", lambda argv, **kw: __import__("subprocess").CompletedProcess(argv, 1, fake.ping_out, "")):
            res = system.ping("192.168.1.1", "192.168.1.1")
        self.assertEqual((res["loss"], res["avg_ms"]), (100.0, None))
