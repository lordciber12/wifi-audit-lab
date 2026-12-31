import unittest

from helpers import make_ap
from wifi_audit_lab import channels


class ChannelMath(unittest.TestCase):
    def test_center_freq(self):
        self.assertEqual(channels.center_freq("2.4", 1), 2412)
        self.assertEqual(channels.center_freq("2.4", 14), 2484)
        self.assertEqual(channels.center_freq("5", 36), 5180)
        self.assertEqual(channels.center_freq("6", 1), 5955)

    def test_overlap_20mhz(self):
        f = channels.center_freq
        self.assertEqual(channels.overlap_fraction(f("2.4", 1), 20, f("2.4", 1), 20), 1.0)
        self.assertAlmostEqual(channels.overlap_fraction(f("2.4", 1), 20, f("2.4", 2), 20), 0.75)
        self.assertEqual(channels.overlap_fraction(f("2.4", 1), 20, f("2.4", 6), 20), 0.0)
        self.assertEqual(channels.overlap_fraction(f("2.4", 1), 20, f("2.4", 11), 20), 0.0)

    def test_overlap_40mhz_wider(self):
        f = channels.center_freq
        self.assertEqual(channels.overlap_fraction(f("2.4", 1), 20, f("2.4", 3), 40), 1.0)
        self.assertGreater(channels.overlap_fraction(f("2.4", 6), 20, f("2.4", 1), 40), 0.0)
        self.assertEqual(channels.overlap_fraction(f("2.4", 11), 20, f("2.4", 1), 40), 0.0)

    def test_score_monotonic_and_bounded(self):
        scores = [channels.congestion_score(x) for x in (0, 0.5, 1, 3, 10, 100)]
        self.assertEqual(scores[0], 0)
        self.assertEqual(scores, sorted(scores))
        self.assertLessEqual(scores[-1], 100)

    def test_levels(self):
        self.assertEqual([channels.congestion_level(s) for s in (0, 30, 60, 90)],
                         ["low", "moderate", "high", "severe"])

    def test_occupancy_and_summary(self):
        aps = [make_ap(bssid="AA:00:00:00:00:0%d" % i) for i in range(3)]
        aps.append(make_ap(freq=5180, band="5", channel=36, bssid="AA:00:00:00:00:09"))
        occ = channels.occupancy(aps)
        self.assertEqual(occ["2.4"], {6: 3})
        self.assertEqual(occ["5"], {36: 1})
        self.assertEqual(sorted(channels.band_summary(aps)), ["2.4", "5"])

    def test_signal_weight_stronger_counts_more(self):
        self.assertGreater(channels.signal_weight(-45), channels.signal_weight(-85))

    def test_recommend_moves_off_crowded_channel(self):
        me = make_ap(bssid="AA:00:00:00:00:01", ssid="Mine")
        crowd = [make_ap(bssid="AA:00:00:00:00:1%d" % i, signal_dbm=-50.0) for i in range(4)]
        rec = channels.recommend(me, [me] + crowd)
        self.assertTrue(rec["change"])
        self.assertIn(rec["best_channel"], (1, 11))
        self.assertLess(rec["best_score"], rec["current_score"])

    def test_recommend_keeps_clean_channel(self):
        me = make_ap(bssid="AA:00:00:00:00:01", channel=11, freq=2462)
        rec = channels.recommend(me, [me, make_ap(bssid="AA:00:00:00:00:02", channel=1, freq=2412)])
        self.assertFalse(rec["change"])
        self.assertEqual(rec["best_channel"], 11)

    def test_self_is_excluded(self):
        me = make_ap()
        self.assertEqual(channels.ap_congestion(me, [me]), 0)

    def test_5ghz_and_6ghz_candidates(self):
        me5 = make_ap(freq=5180, band="5", channel=36, bssid="AA:00:00:00:00:05")
        self.assertIsNotNone(channels.recommend(me5, [me5]))
        me6 = make_ap(freq=5955, band="6", channel=1, bssid="AA:00:00:00:00:06")
        self.assertIsNotNone(channels.recommend(me6, [me6]))

    def test_signal_labels(self):
        self.assertEqual([channels.signal_label(x) for x in (-40, -55, -65, -75, -90, None)],
                         ["excellent", "good", "fair", "weak", "very_weak", "unknown"])
