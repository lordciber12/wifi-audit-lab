import unittest

from helpers import make_ap
from wifi_audit_lab import rules


def ids(ap, others=()):
    return [f.id for f in rules.evaluate(ap, [ap] + list(others))]


class RuleTests(unittest.TestCase):
    def test_clean_wpa3(self):
        ap = make_ap(kind="wpa3", akm=["SAE"], pmf="required")
        self.assertEqual(ids(ap), [])
        self.assertEqual(rules.score([]), 100)

    def test_open(self):
        f = rules.evaluate(make_ap(kind="open", ciphers=[], akm=[], pmf="unknown"), [])
        self.assertEqual([(x.id, x.severity) for x in f], [("OPEN_NETWORK", "critical")])

    def test_wep(self):
        self.assertEqual(ids(make_ap(kind="wep", ciphers=[], akm=[])), ["WEP"])

    def test_tkip_by_kind_and_by_cipher(self):
        self.assertIn("WPA_TKIP", ids(make_ap(kind="wpa", ciphers=[])))
        self.assertIn("WPA_TKIP", ids(make_ap(ciphers=["TKIP", "CCMP"])))
        self.assertNotIn("WPA_TKIP", ids(make_ap()))

    def test_wpa2_without_pmf(self):
        self.assertIn("WPA2_NO_PMF", ids(make_ap(pmf="no")))
        self.assertNotIn("WPA2_NO_PMF", ids(make_ap(pmf="capable")))
        self.assertNotIn("WPA2_NO_PMF", ids(make_ap(pmf="unknown")))
        self.assertNotIn("WPA2_NO_PMF", ids(make_ap(pmf="no", akm=["802.1X"])))

    def test_transition(self):
        self.assertEqual(ids(make_ap(kind="transition", akm=["PSK", "SAE"])), ["WPA3_TRANSITION"])

    def test_wps_only_when_advertised(self):
        self.assertIn("WPS_ADVERTISED", ids(make_ap(wps=True)))
        self.assertNotIn("WPS_ADVERTISED", ids(make_ap(wps=None)))
        self.assertNotIn("WPS_ADVERTISED", ids(make_ap(wps=False)))

    def test_hidden_is_info(self):
        f = rules.evaluate(make_ap(ssid="", hidden=True), [])
        self.assertEqual([(x.id, x.severity) for x in f], [("HIDDEN_SSID", "info")])

    def test_default_ssid_patterns(self):
        for s in ("TP-LINK_A1B2", "MOVISTAR_1A2B", "WLAN_C3D4", "NETGEAR72", "Linksys00123", "dlink",
                  "FRITZ!Box 7590 AB", "Telekom-1234", "default", "ASUS_5G"):
            self.assertIn("DEFAULT_SSID", ids(make_ap(ssid=s)), s)
        for s in ("HomeNet-Demo", "Cafe-Guest-Demo", "Asustor-Lounge", "Skylight"):
            self.assertNotIn("DEFAULT_SSID", ids(make_ap(ssid=s)), s)

    def test_wide_24ghz_only_when_congested(self):
        me = make_ap(width=40)
        crowd = [make_ap(bssid="AA:00:00:00:00:2%d" % i, signal_dbm=-50.0) for i in range(4)]
        self.assertIn("WIDE_24GHZ_CONGESTED", ids(me, crowd))
        self.assertNotIn("WIDE_24GHZ_CONGESTED", ids(me))
        self.assertNotIn("WIDE_24GHZ_CONGESTED", ids(make_ap(width=20), crowd))
        self.assertNotIn("WIDE_24GHZ_CONGESTED", ids(make_ap(width=80, freq=5180, band="5", channel=36), crowd))

    def test_weak_signal(self):
        self.assertIn("WEAK_SIGNAL", ids(make_ap(signal_dbm=-82.0)))
        self.assertNotIn("WEAK_SIGNAL", ids(make_ap(signal_dbm=-70.0)))

    def test_every_rule_has_catalog_text_in_both_languages(self):
        from wifi_audit_lab.i18n import CATALOG
        for lang in CATALOG.values():
            for rid in rules.RULE_IDS:
                for part in ("title", "explain", "fix"):
                    self.assertTrue(lang["rule.%s.%s" % (rid, part)])

    def test_sorted_by_severity(self):
        f = rules.evaluate(make_ap(kind="wpa", wps=True, ssid="", hidden=True), [])
        order = [x.severity for x in f]
        self.assertEqual(order, sorted(order, key=rules.SEVERITIES.index))


class ScoreTests(unittest.TestCase):
    def test_scores(self):
        F = rules.Finding
        self.assertEqual(rules.score([F("a", "info")]), 100)
        self.assertEqual(rules.score([F("a", "low")]), 95)
        self.assertEqual(rules.score([F("a", "medium"), F("b", "medium")]), 70)
        self.assertEqual(rules.score([F("a", "high")]), 60)
        self.assertEqual(rules.score([F("a", "critical")]), 25)
        self.assertEqual(rules.score([F("a", "critical")] * 5), 0)

    def test_grade(self):
        self.assertEqual([rules.grade(x) for x in (100, 70, 50, 10)], ["good", "fair", "poor", "bad"])
