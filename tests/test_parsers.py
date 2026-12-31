import unittest

from helpers import fixture
from wifi_audit_lab import parsers


class IwScan(unittest.TestCase):
    def setUp(self):
        self.aps = {a.bssid[-2:]: a for a in parsers.parse_iw_scan(fixture("iw_scan_mixed.txt"))}

    def test_count(self):
        self.assertEqual(len(self.aps), 10)

    def test_wpa2_psk_with_wps_and_40mhz(self):
        a = self.aps["01"]
        self.assertEqual((a.ssid, a.freq, a.channel, a.band, a.width), ("HomeNet-Demo", 2437, 6, "2.4", 40))
        self.assertEqual((a.kind, a.akm, a.ciphers, a.pmf), ("wpa2", ["PSK"], ["CCMP"], "no"))
        self.assertTrue(a.wps)
        self.assertTrue(a.in_use)
        self.assertEqual(a.signal_dbm, -48.0)

    def test_transition_vht(self):
        a = self.aps["02"]
        self.assertEqual((a.kind, a.pmf, a.width, a.band, a.channel), ("transition", "capable", 80, "5", 36))
        self.assertIn("ac", a.standards)
        self.assertIn("ax", a.standards)
        self.assertFalse(a.wps)

    def test_open(self):
        a = self.aps["03"]
        self.assertEqual((a.kind, a.width, a.wps), ("open", 20, False))

    def test_wep_and_escaped_ssid(self):
        a = self.aps["04"]
        self.assertEqual(a.kind, "wep")
        self.assertEqual(a.ssid, "Old Wep\u00e9")

    def test_hidden_and_wpa1(self):
        a = self.aps["05"]
        self.assertTrue(a.hidden)
        self.assertEqual((a.ssid, a.kind, a.ciphers), ("", "wpa", ["TKIP"]))

    def test_mixed_tkip(self):
        a = self.aps["06"]
        self.assertEqual(a.kind, "wpa2")
        self.assertIn("TKIP", a.ciphers)

    def test_wpa3_and_6ghz(self):
        self.assertEqual((self.aps["07"].kind, self.aps["07"].pmf), ("wpa3", "required"))
        a = self.aps["08"]
        self.assertEqual((a.band, a.channel, a.width), ("6", 1, 160))

    def test_enterprise_and_owe(self):
        self.assertEqual(self.aps["09"].akm, ["802.1X"])
        self.assertEqual(self.aps["0A"].kind, "owe")

    def test_tab_indented_real_layout(self):
        text = "BSS aa:bb:cc:dd:ee:ff(on wlan0)\n\tfreq: 2412\n\tsignal: -40.00 dBm\n\tSSID: T\n" \
               "\tcapability: ESS Privacy (0x0011)\n\tRSN:\t * Version: 1\n\t\t * Group cipher: CCMP\n" \
               "\t\t * Pairwise ciphers: CCMP\n\t\t * Authentication suites: SAE\n" \
               "\t\t * Capabilities: MFP-required MFP-capable (0x00c0)\n"
        (a,) = parsers.parse_iw_scan(text)
        self.assertEqual((a.kind, a.pmf, a.channel), ("wpa3", "required", 1))

    def test_empty_and_garbage(self):
        self.assertEqual(parsers.parse_iw_scan(""), [])
        self.assertEqual(parsers.parse_iw_scan("command failed: Operation not permitted (-1)\n"), [])


class Nmcli(unittest.TestCase):
    def setUp(self):
        self.aps = parsers.parse_nmcli(fixture("nmcli_wifi_list.txt"))

    def test_split_terse_escapes(self):
        self.assertEqual(parsers.split_terse(r"a\:b:c\\d:"), ["a:b", "c\\d", ""])

    def test_rows(self):
        self.assertEqual(len(self.aps), 7)
        a = self.aps[0]
        self.assertEqual((a.bssid, a.channel, a.freq, a.quality, a.in_use), ("AA:BB:CC:00:00:01", 6, 2437, 92, True))
        self.assertAlmostEqual(a.signal_dbm, -54.0)

    def test_security_kinds(self):
        kinds = [a.kind for a in self.aps]
        self.assertEqual(kinds, ["wpa2", "transition", "open", "wpa2", "wep", "wpa3", "wpa2"])
        self.assertEqual(self.aps[6].akm, ["802.1X"])

    def test_ssid_with_escaped_colon_backslash_and_hidden(self):
        self.assertEqual(self.aps[3].ssid, "Lab:Net-Demo")
        self.assertEqual(self.aps[5].ssid, "Back\\slash-Demo")
        self.assertTrue(self.aps[4].hidden)

    def test_unescaped_colon_in_ssid_tolerated(self):
        line = "*:Foo:Bar:" + r"AA\:BB\:CC\:00\:00\:09" + ":Infra:1:2412 MHz:54 Mbit/s:50:WPA2"
        (a,) = parsers.parse_nmcli(line)
        self.assertEqual(a.ssid, "Foo:Bar")

    def test_unknowns_are_unknown(self):
        self.assertEqual(self.aps[0].pmf, "unknown")
        self.assertIsNone(self.aps[0].wps)


class Iwlist(unittest.TestCase):
    def test_parse(self):
        aps = parsers.parse_iwlist(fixture("iwlist_scan.txt"))
        self.assertEqual([a.kind for a in aps], ["wpa2", "open", "wpa", "wpa2"])
        self.assertEqual((aps[0].freq, aps[0].channel, aps[0].signal_dbm), (2437, 6, -40.0))
        self.assertEqual(aps[2].ciphers, ["TKIP", "CCMP"])
        self.assertTrue(aps[3].hidden)
        self.assertEqual(aps[1].quality, 57)


class Misc(unittest.TestCase):
    def test_iw_link(self):
        d = parsers.parse_iw_link(fixture("iw_link.txt"))
        self.assertEqual((d["connected"], d["ssid"], d["freq"], d["signal_dbm"]), (True, "HomeNet-Demo", 2437, -48.0))
        self.assertFalse(parsers.parse_iw_link(fixture("iw_link_disconnected.txt"))["connected"])

    def test_proc_route_resolv(self):
        p = parsers.parse_proc_wireless(fixture("proc_net_wireless.txt"))
        self.assertEqual(p["wlan0"]["level"], -52.0)
        self.assertEqual(parsers.parse_default_gateway(fixture("ip_route.txt")), "192.168.1.1")
        self.assertEqual(parsers.parse_resolv(fixture("resolv.conf")), ["192.168.1.1", "9.9.9.9"])
        self.assertIsNone(parsers.parse_default_gateway("10.0.0.0/8 dev eth0\n"))

    def test_nmcli_device_show(self):
        d = parsers.parse_nmcli_device_show("IP4.GATEWAY:10.0.0.1\nIP4.DNS[1]:10.0.0.1\nGENERAL.CONNECTION:x\n")
        self.assertEqual((d["gateway"], d["dns"], d["connection"]), ("10.0.0.1", ["10.0.0.1"], "x"))


if __name__ == "__main__":
    unittest.main()
