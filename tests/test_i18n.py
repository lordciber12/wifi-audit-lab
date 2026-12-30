import helpers  # noqa: F401  (sets sys.path)
import re
import unittest

from wifi_audit_lab import i18n


class I18n(unittest.TestCase):
    def test_keys_identical(self):
        self.assertEqual(set(i18n.EN), set(i18n.ES))

    def test_no_empty_values(self):
        for lang, cat in i18n.CATALOG.items():
            for k, v in cat.items():
                self.assertTrue(isinstance(v, str) and v.strip(), "%s:%s" % (lang, k))

    def test_format_fields_match(self):
        for k in i18n.EN:
            self.assertEqual(sorted(re.findall(r"{(\w+)}", i18n.EN[k])),
                             sorted(re.findall(r"{(\w+)}", i18n.ES[k])), k)

    def test_checklist_catalog(self):
        self.assertGreaterEqual(len(i18n.CHECKLIST_IDS), 10)
        for cid in i18n.CHECKLIST_IDS:
            self.assertIn("checklist." + cid, i18n.EN)

    def test_detect_lang(self):
        self.assertEqual(i18n.detect_lang({"LANG": "es_ES.UTF-8"}), "es")
        self.assertEqual(i18n.detect_lang({"LANG": "en_US.UTF-8"}), "en")
        self.assertEqual(i18n.detect_lang({}), "en")
        self.assertEqual(i18n.detect_lang({"LC_ALL": "es_MX", "LANG": "en_US"}), "es")

    def test_t_formats(self):
        self.assertEqual(i18n.t("neighbor.name", "es", n=3), "Vecino #3")
        self.assertEqual(i18n.t("neighbor.name", "en", n=3), "Neighbor #3")
