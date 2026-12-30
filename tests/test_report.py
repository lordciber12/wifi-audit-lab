import json
import unittest
from datetime import datetime, timezone

from helpers import make_ap
from wifi_audit_lab import lab, report
from wifi_audit_lab.scope import Scope

NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)


def lab_audit(**kw):
    aps, link = lab.lab_inputs()
    return report.build_audit(aps, lab.lab_scope(), link, lab=True, now=NOW, **kw)


class ReportTests(unittest.TestCase):
    def test_structure_and_bilingual_findings(self):
        a = lab_audit()
        self.assertEqual((a["mode"], a["generated_at"]), ("lab", "2026-01-02T03:04:05+00:00"))
        self.assertEqual(len(a["networks"]), 3)
        f = a["networks"][0]["findings"][0]
        self.assertEqual(sorted(f["title"]), ["en", "es"])
        self.assertTrue(f["explain"]["es"] and f["fix"]["en"])
        self.assertEqual(sorted(a["advisory"]), ["en", "es"])

    def test_lab_expected_findings(self):
        by = {}
        for n in lab_audit()["networks"]:
            by.setdefault(n["ssid"], []).append(n)
        home24 = by["HomeNet-Demo"][0]
        self.assertEqual({f["id"] for f in home24["findings"]},
                         {"WPA2_NO_PMF", "WPS_ADVERTISED", "WIDE_24GHZ_CONGESTED"})
        self.assertEqual([f["id"] for f in by["Cafe-Guest-Demo"][0]["findings"]], ["OPEN_NETWORK"])
        self.assertEqual(by["Cafe-Guest-Demo"][0]["score"], 25)

    def test_bssid_redacted_by_default(self):
        text = report.to_json(lab_audit())
        self.assertIn("AA:00:00:XX:XX:XX", text)
        self.assertNotIn("aa:00:00:00:00:01", text.lower())
        self.assertIn("AA:00:00:00:00:01", report.to_json(lab_audit(redact=False)))

    def test_neighbors_only_aggregate_and_never_named(self):
        text = report.to_json(lab_audit())
        self.assertNotIn("Demo-Neighbor", text)
        self.assertNotIn("BB:00:00", text)
        n = json.loads(text)["neighbors"]
        self.assertTrue(n["masked"])
        self.assertEqual(n["count"], 8)

    def test_json_roundtrip(self):
        self.assertEqual(json.loads(report.to_json(lab_audit()))["tool"], "wifi-audit-lab")

    def test_markdown(self):
        md = report.render(lab_audit(), "en", md=True)
        self.assertTrue(md.startswith("# WiFi Audit Lab"))
        self.assertIn("## Your networks (in scope)", md)
        self.assertIn("**[CRITICAL]**", md)
        self.assertNotIn("\033[", md)
        self.assertIn("## Neighbors", md)

    def test_spanish_text_and_color(self):
        es = report.render(lab_audit(), "es", color=True)
        self.assertIn("Tus redes", es)
        self.assertIn("\033[", es)
        self.assertNotIn("\033[", report.render(lab_audit(), "es", color=False))

    def test_link_hides_ssid_when_out_of_scope(self):
        aps = [make_ap(ssid="Mine")]
        link = {"connected": True, "ssid": "Elsewhere", "bssid": "AA:BB:CC:DD:EE:FF", "signal_dbm": -60.0,
                "gateway": "192.168.1.1", "dns": ["9.9.9.9"]}
        sc = Scope()
        sc.add("Mine", attest=True)
        out = report.build_audit(aps, sc, link, now=NOW)["link"]
        self.assertNotIn("ssid", out)
        self.assertEqual(out["bssid"], "AA:BB:CC:XX:XX:XX")

    def test_scan_listing_masks_neighbors(self):
        aps, _ = lab.lab_inputs()
        text = report.render_scan(aps, lab.lab_scope(), "en")
        self.assertIn("Neighbor #1", text)
        self.assertIn("Neighbor #8", text)
        self.assertNotIn("Demo-Neighbor", text)
        self.assertIn("Demo-Neighbor-A", report.render_scan(aps, lab.lab_scope(), "en", unmask=True))
        self.assertNotIn("Home", report.render_scan(aps, Scope(), "en"))
