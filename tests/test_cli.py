import json

from helpers import BaseCase, FakeSystem, run_cli, no_network
from wifi_audit_lab import __version__, scope


class CliTests(BaseCase):
    def saved_checklist(self):
        with open(str(scope.home_dir() / "checklist.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_version_and_help(self):
        rc, out, _ = run_cli(["version"])
        self.assertEqual((rc, out.strip()), (0, "wifi-audit-lab " + __version__))
        self.assertEqual(run_cli(["--help"])[0], 0)

    def test_usage_errors_exit_2(self):
        self.assertEqual(run_cli([])[0], 2)
        self.assertEqual(run_cli(["bogus"])[0], 2)
        self.assertEqual(run_cli(["--lang", "xx", "lab"])[0], 2)
        self.assertEqual(run_cli(["scope", "add"])[0], 2)

    def test_gui_rejects_bad_port(self):
        self.assertEqual(run_cli(["gui", "--port", "99999", "--no-browser"])[0], 2)
        self.assertEqual(run_cli(["gui", "--port", "x"])[0], 2)

    def test_audit_without_scope_refused(self):
        fake = FakeSystem()
        rc, out, err = run_cli(["audit"], fake)
        self.assertEqual(rc, 3)
        self.assertIn("scope add", err)
        self.assertEqual(out, "")
        self.assertEqual(fake.calls, [])  # not even a scan was attempted

    def test_report_without_scope_refused(self):
        self.assertEqual(run_cli(["report"])[0], 3)

    def test_scan_without_scope_masks_everything(self):
        rc, out, _ = run_cli(["scan", "--lang", "en"])
        self.assertEqual(rc, 0)
        self.assertNotIn("HomeNet-Demo", out)
        self.assertNotIn("Cafe-Guest-Demo", out)
        self.assertIn("Neighbor #1", out)

    def test_scan_with_scope_names_only_own(self):
        self.add_scope("HomeNet-Demo")
        rc, out, _ = run_cli(["scan", "--lang", "en"])
        self.assertIn("HomeNet-Demo", out)
        self.assertNotIn("Cafe-Guest-Demo", out)
        self.assertNotIn("AA:BB:CC:00:00:01", out)
        self.assertIn("AA:BB:CC:XX:XX:XX", out)
        self.assertIn("AA:BB:CC:00:00:01", run_cli(["scan", "--show-bssid"])[1])

    def test_audit_in_scope_only(self):
        self.add_scope("HomeNet-Demo")
        rc, out, _ = run_cli(["audit", "--lang", "en"])
        self.assertEqual(rc, 0)
        self.assertIn("HomeNet-Demo", out)
        self.assertNotIn("Cafe-Guest-Demo", out)
        self.assertNotIn("Old Wep", out)
        self.assertIn("Neighbors", out)

    def test_audit_json(self):
        self.add_scope("Cafe-Guest-Demo")
        rc, out, _ = run_cli(["audit", "--json"])
        data = json.loads(out)
        self.assertEqual([n["ssid"] for n in data["networks"]], ["Cafe-Guest-Demo"])
        self.assertEqual(data["networks"][0]["findings"][0]["id"], "OPEN_NETWORK")

    def test_audit_scope_but_nothing_visible(self):
        self.add_scope("Not-Around")
        rc, out, err = run_cli(["audit"])
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")

    def test_scan_failure_exit_1(self):
        fake = FakeSystem(iw_fails=True, nmcli_fails=True, iwlist_fails=True)
        rc, out, err = run_cli(["scan"], fake)
        self.assertEqual((rc, out), (1, ""))
        self.assertIn("Could not read", err.replace("No se pudieron leer", "Could not read"))

    def test_nmcli_fallback_when_iw_needs_root(self):
        self.add_scope("HomeNet-Demo")
        fake = FakeSystem(iw_fails=True)
        rc, out, _ = run_cli(["scan"], fake)
        self.assertEqual(rc, 0)
        self.assertIn("nmcli", out)

    def test_iwlist_fallback(self):
        fake = FakeSystem(iw_fails=True, nmcli_fails=True)
        rc, out, _ = run_cli(["scan"], fake)
        self.assertEqual(rc, 0)
        self.assertIn("iwlist", out)
        self.assertTrue(any(c[0] == "iwlist" for c in fake.calls))

    def test_channels(self):
        self.add_scope("HomeNet-Demo")
        rc, out, _ = run_cli(["channels", "--lang", "en"])
        self.assertEqual(rc, 0)
        self.assertIn("2.4 GHz", out)
        self.assertIn("Channel advice", out)
        rc, out, _ = run_cli(["scope", "remove", "--ssid", "HomeNet-Demo"])
        rc, out, _ = run_cli(["channels", "--lang", "en"])
        self.assertNotIn("Channel advice", out)
        self.assertNotIn("HomeNet-Demo", out)

    def test_link(self):
        rc, out, _ = run_cli(["link", "--lang", "en"])
        self.assertEqual(rc, 0)
        self.assertIn("192.168.1.1", out)
        self.assertIn("9.9.9.9", out)
        self.assertIn("-48", out)

    def test_lab_works_offline_without_scope_or_hardware(self):
        fake = FakeSystem()
        with no_network():
            rc, out, _ = run_cli(["lab", "--lang", "en", "--no-color"], fake)
        self.assertEqual(rc, 0)
        self.assertIn("LAB MODE", out)
        self.assertEqual(fake.calls, [])
        self.assertFalse(scope.scope_path().exists())
        rc, out, _ = run_cli(["lab", "--json"], fake)
        self.assertEqual(json.loads(out)["mode"], "lab")
        self.assertIn("MODO LAB", run_cli(["lab", "--lang", "es"], fake)[1])

    def test_report_files(self):
        import os
        path = os.path.join(self.tmp, "r.md")
        rc, out, _ = run_cli(["report", "--lab", "--output", path, "--lang", "en"])
        self.assertEqual(rc, 0)
        with open(path, encoding="utf-8") as fh:
            self.assertIn("# WiFi Audit Lab", fh.read())
        rc, out, _ = run_cli(["report", "--lab", "--format", "json"])
        self.assertEqual(json.loads(out)["tool"], "wifi-audit-lab")
        self.add_scope("HomeNet-Demo")
        rc, out, _ = run_cli(["report", "--format", "md"])
        self.assertEqual(rc, 0)
        self.assertIn("HomeNet-Demo", out)

    def test_lang_from_env(self):
        from helpers import mock
        import os
        with mock.patch.dict(os.environ, {"LANG": "es_ES.UTF-8", "LC_ALL": ""}):
            self.assertIn("MODO LAB", run_cli(["lab"])[1])

    def test_checklist_interactive_and_saved(self):
        answers = ["y", "n", "s", "", "bad", "n"] + ["y"] * 7
        rc, out, _ = run_cli(["checklist", "--lang", "en"], inputs=answers)
        self.assertEqual(rc, 0)
        data = self.saved_checklist()
        self.assertEqual(data["answers"]["01"], "y")
        self.assertEqual(data["answers"]["02"], "n")
        self.assertEqual(data["answers"]["03"], "s")
        self.assertEqual(data["answers"]["04"], "s")
        self.assertEqual(data["answers"]["05"], "n")
        self.assertEqual(len(data["answers"]), 12)
        self.assertIn("Pending:", out)
        rc, out, _ = run_cli(["checklist", "--list", "--lang", "es"])
        self.assertIn("PENDIENTE", out)

    def test_checklist_eof_saves_partial(self):
        rc, _, _ = run_cli(["checklist"], inputs=["y", EOFError()])
        self.assertEqual(rc, 0)
        self.assertEqual(list(self.saved_checklist()["answers"]), ["01"])

    def test_link_ping_default_gateway(self):
        fake = FakeSystem()
        rc, out, _ = run_cli(["link", "--ping-gateway", "--lang", "en"], fake)
        self.assertEqual(rc, 0)
        self.assertIn("0.0% loss", out)
        ping = [c for c in fake.calls if c[0] == "ping"]
        self.assertEqual(ping, [["ping", "-c", "3", "-W", "2", "192.168.1.1"]])

    def test_link_ping_refuses_public_target(self):
        fake = FakeSystem()
        rc, out, err = run_cli(["link", "--ping-target", "8.8.8.8"], fake)
        self.assertEqual(rc, 5)
        self.assertIn("Refused", run_cli(["link", "--ping-target", "8.8.8.8", "--lang", "en"], fake)[2])
        self.assertFalse(any(c[0] == "ping" for c in fake.calls))

    def test_no_ping_unless_asked(self):
        fake = FakeSystem()
        run_cli(["link"], fake)
        run_cli(["scan"], fake)
        self.assertFalse(any(c[0] == "ping" for c in fake.calls))
