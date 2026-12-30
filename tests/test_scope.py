import json
import os
import stat

from helpers import BaseCase, make_ap, run_cli
from wifi_audit_lab import scope


class ScopeTests(BaseCase):
    def test_home_override(self):
        self.assertEqual(str(scope.scope_path()), os.path.join(self.tmp, "scope.json"))

    def test_add_requires_attestation(self):
        with self.assertRaises(PermissionError):
            scope.Scope().add("HomeNet-Demo")
        rc, _, err = run_cli(["scope", "add", "--ssid", "HomeNet-Demo"])
        self.assertEqual(rc, 2)
        self.assertIn("--attest", err)
        self.assertFalse(scope.scope_path().exists())

    def test_attestation_recorded_with_timestamp(self):
        self.add_scope("HomeNet-Demo")
        data = json.loads(scope.scope_path().read_text())
        e = data["entries"][0]
        self.assertEqual(e["attestation"], "I own this network or have explicit permission")
        self.assertRegex(e["attested_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d")
        self.assertEqual(stat.S_IMODE(os.stat(str(scope.scope_path())).st_mode), 0o600)

    def test_matching_rules(self):
        sc = scope.Scope()
        sc.add("HomeNet-Demo", attest=True)
        sc.add("Other", "aa:bb:cc:00:00:09", attest=True)
        self.assertTrue(sc.matches(make_ap(ssid="HomeNet-Demo")))
        self.assertFalse(sc.matches(make_ap(ssid="homenet-demo")))
        self.assertTrue(sc.matches(make_ap(ssid="", bssid="AA:BB:CC:00:00:09", hidden=True)))
        # an entry pinned to a BSSID does not match a look-alike SSID on another BSSID
        self.assertFalse(sc.matches(make_ap(ssid="Other", bssid="AA:BB:CC:00:00:77")))

    def test_split_orders_neighbors_by_signal(self):
        sc = scope.Scope()
        sc.add("Mine", attest=True)
        aps = [make_ap(ssid="a", bssid="AA:00:00:00:00:01", signal_dbm=-80.0),
               make_ap(ssid="Mine"), make_ap(ssid="b", bssid="AA:00:00:00:00:02", signal_dbm=-40.0)]
        mine, others = sc.split(aps)
        self.assertEqual([a.ssid for a in mine], ["Mine"])
        self.assertEqual([a.ssid for a in others], ["b", "a"])

    def test_list_remove_and_validation(self):
        self.add_scope("A", "B")
        rc, out, _ = run_cli(["scope", "list"])
        self.assertIn("A", out)
        self.assertEqual(run_cli(["scope", "remove", "--ssid", "A"])[0], 0)
        self.assertEqual(run_cli(["scope", "remove", "--ssid", "A"])[0], 1)
        self.assertEqual(run_cli(["scope", "add", "--ssid", "X", "--bssid", "nope", "--attest"])[0], 2)
        self.assertEqual(run_cli(["scope", "add", "--ssid", "x" * 33, "--attest"])[0], 2)

    def test_corrupt_file_is_empty_scope(self):
        scope.scope_path().write_text("{not json")
        self.assertTrue(scope.Scope.load().empty)
