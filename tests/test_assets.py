import configparser
import unittest
import xml.etree.ElementTree as ET

from helpers import ROOT

SVGS = ["assets/logo.svg", "assets/banner.svg", "docs/img/dashboard-mockup.svg", "docs/img/channels-mockup.svg"]
ZIP_URL = "https://github.com/lordciber12/wifi-audit-lab/archive/refs/heads/main.zip"
BANNED_README = ["funding", "paypal", "ko-fi", "sponsors", "todo", "tbd", "placeholder", "lorem ipsum", "fixme"]


def svg_text(path):
    root = ET.parse(str(ROOT / path)).getroot()
    return root, " ".join("".join(e.itertext()) for e in root.iter())


class SvgAssets(unittest.TestCase):
    def test_svgs_parse(self):
        for rel in SVGS:
            root, _ = svg_text(rel)
            self.assertTrue(root.tag.endswith("}svg"), rel)

    def test_banner_text(self):
        _, text = svg_text("assets/banner.svg")
        for s in ("WiFi Audit Lab", "Ethical WiFi audit for networks you own",
                  "Auditoría WiFi ética para tus propias redes"):
            self.assertIn(s, text)

    def test_mockups_are_labeled(self):
        for rel in SVGS[2:]:
            _, text = svg_text(rel)
            self.assertIn("Illustrative mockup", text, rel)

    def test_svgs_have_no_scripts_or_external_refs(self):
        for rel in SVGS:
            raw = (ROOT / rel).read_text(encoding="utf-8").lower()
            self.assertNotIn("<script", raw, rel)
            self.assertNotIn("href=", raw, rel)
            self.assertNotIn("http://www.w3.org/1999/xlink", raw, rel)


class DesktopEntry(unittest.TestCase):
    def test_required_keys(self):
        cp = configparser.ConfigParser(interpolation=None)
        cp.optionxform = str
        cp.read(str(ROOT / "wifi-audit-lab.desktop"), encoding="utf-8")
        entry = cp["Desktop Entry"]
        for key in ("Type", "Name", "Exec", "Icon", "Categories"):
            self.assertTrue(entry.get(key), key)
        self.assertEqual(entry["Type"], "Application")
        self.assertTrue(entry["Exec"].startswith("wifi-audit-lab"))
        self.assertEqual(entry["Icon"], "wifi-audit-lab")

    def test_install_script_is_user_level(self):
        text = (ROOT / "install.sh").read_text(encoding="utf-8")
        self.assertIn(".local/share", text)
        self.assertIn("wifi-audit-lab.desktop", text)
        self.assertNotIn("sudo ", text.replace("never uses sudo", "").replace("never needs root", ""))


class Readme(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "README.md").read_text(encoding="utf-8")

    def test_mentions_zip_and_install_paths(self):
        self.assertIn(ZIP_URL, self.text)
        self.assertIn("pipx install git+https://github.com/lordciber12/wifi-audit-lab", self.text)
        self.assertIn("./install.sh", self.text)

    def test_no_funding_or_placeholder_strings(self):
        low = self.text.lower()
        for term in BANNED_README:
            self.assertNotIn(term, low)

    def test_mockups_labeled_and_limits_linked(self):
        self.assertIn("not real screenshots", self.text)
        self.assertIn("docs/img/dashboard-mockup.svg", self.text)
        self.assertIn("docs/img/channels-mockup.svg", self.text)
        self.assertIn("docs/LIMITS.md", self.text)
        self.assertIn("docs/PRIOR_ART.md", self.text)
        self.assertIn("wifi-audit-lab gui", self.text)

    def test_badges_only_from_shields(self):
        for line in self.text.splitlines():
            if "<img" in line and "src=\"http" in line:
                self.assertIn("src=\"https://img.shields.io/", line)

    def test_no_funding_file(self):
        self.assertFalse((ROOT / ".github" / "FUNDING.yml").exists())
        self.assertFalse((ROOT / "FUNDING.yml").exists())


class WorkflowTemplate(unittest.TestCase):
    def test_template(self):
        text = (ROOT / "ci" / "github-workflows" / "tests.yml").read_text(encoding="utf-8")
        self.assertIn("copy this file to .github/workflows", text.lower())
        self.assertIn("python -m unittest discover -s tests", text)
        self.assertIn('"3.9"', text)
        self.assertIn('"3.12"', text)


if __name__ == "__main__":
    unittest.main()
