import http.client
import json
import re
import threading
from unittest import mock

from helpers import ROOT, BaseCase, FakeSystem, fixture
from wifi_audit_lab import i18n, parsers, scope, webui

DASH = ROOT / "src" / "wifi_audit_lab" / "data" / "dashboard.html"


class WebCase(BaseCase):
    lab_default = False

    def setUp(self):
        super().setUp()
        self.fake = FakeSystem()
        p = mock.patch("subprocess.run", self.fake)
        p.start()
        self.addCleanup(p.stop)
        self.server = webui.make_server(0, self.lab_default)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def call(self, method, path, body=None, host=None, token=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        hdrs = {"Host": host if host is not None else "127.0.0.1:%d" % self.port}
        if token is not None:
            hdrs["X-Session-Token"] = token
        hdrs.update(headers or {})
        data = json.dumps(body).encode() if body is not None else None
        if data:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=hdrs)
        res = conn.getresponse()
        raw = res.read().decode("utf-8")
        return res.status, raw, res


class BindAndHost(WebCase):
    def test_binds_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        self.assertTrue(webui.url_of(self.server).startswith("http://127.0.0.1:"))

    def test_host_header_allowlist(self):
        for host in ("evil.example:%d" % self.port, "127.0.0.1", "localhost", "127.0.0.1:%d" % (self.port + 1),
                     "localhost:%d.evil.example" % self.port, ""):
            for method, path in (("GET", "/"), ("GET", "/api/state?lab=1"), ("GET", "/api/report?lab=1"),
                                 ("POST", "/api/refresh"), ("POST", "/api/scope")):
                status, _, _ = self.call(method, path, body={} if method == "POST" else None, host=host,
                                         token=self.server.session.token)
                self.assertEqual(status, 403, (host, method, path))
        for host in ("127.0.0.1:%d" % self.port, "localhost:%d" % self.port):
            self.assertEqual(self.call("GET", "/api/state?lab=1", host=host)[0], 200)

    def test_no_cors_headers(self):
        for path in ("/", "/api/state?lab=1"):
            _, _, res = self.call("GET", path, headers={"Origin": "https://evil.example"})
            self.assertFalse([h for h, _ in res.getheaders() if h.lower().startswith("access-control-")])
        status, _, res = self.call("OPTIONS", "/api/scope", headers={"Origin": "https://evil.example"})
        self.assertGreaterEqual(status, 400)
        self.assertFalse([h for h, _ in res.getheaders() if h.lower().startswith("access-control-")])

    def test_unknown_path_404(self):
        self.assertEqual(self.call("GET", "/nope")[0], 404)


class PostAuth(WebCase):
    def test_post_needs_token(self):
        for path in ("/api/scope", "/api/refresh"):
            body = {"ssid": "HomeNet-Demo", "attest": True}
            for token in (None, "", "wrong", self.server.session.token + "x"):
                self.assertEqual(self.call("POST", path, body, token=token)[0], 403, (path, token))
        self.assertFalse(scope.scope_path().exists())
        self.assertEqual(self.fake.calls, [])

    def test_token_random_per_session_and_in_page(self):
        other = webui.make_server(0)
        self.addCleanup(other.server_close)
        self.assertNotEqual(other.session.token, self.server.session.token)
        self.assertGreaterEqual(len(self.server.session.token), 32)
        _, page, _ = self.call("GET", "/")
        self.assertIn(self.server.session.token, page)
        self.assertNotIn(webui.TOKEN_PLACEHOLDER, page)

    def test_scope_requires_attest_true(self):
        tok = self.server.session.token
        for body in ({"ssid": "HomeNet-Demo"}, {"ssid": "HomeNet-Demo", "attest": False},
                     {"ssid": "HomeNet-Demo", "attest": "true"}):
            self.assertEqual(self.call("POST", "/api/scope", body, token=tok)[0], 400)
        self.assertTrue(scope.Scope.load().empty)
        status, raw, _ = self.call("POST", "/api/scope", {"ssid": "HomeNet-Demo", "attest": True}, token=tok)
        self.assertEqual(status, 200)
        self.assertEqual([e["ssid"] for e in scope.Scope.load().entries], ["HomeNet-Demo"])
        self.assertEqual([n["ssid"] for n in json.loads(raw)["networks"]], ["HomeNet-Demo"] * len(json.loads(raw)["networks"]))
        self.assertEqual(self.call("POST", "/api/scope", {"ssid": "x", "bssid": "nope", "attest": True}, token=tok)[0], 400)
        self.assertEqual(self.call("POST", "/api/scope", {"ssid": "HomeNet-Demo", "action": "remove"}, token=tok)[0], 200)
        self.assertTrue(scope.Scope.load().empty)

    def test_scope_post_refused_in_lab_mode(self):
        status, _, _ = self.call("POST", "/api/scope?lab=1", {"ssid": "A", "attest": True}, token=self.server.session.token)
        self.assertEqual(status, 400)
        self.assertTrue(scope.Scope.load().empty)

    def test_refresh_rescans(self):
        self.add_scope("HomeNet-Demo")
        self.call("GET", "/api/state")
        n = len(self.fake.calls)
        self.call("GET", "/api/state")
        self.assertEqual(len(self.fake.calls), n)  # served from cache
        status, raw, _ = self.call("POST", "/api/refresh", {}, token=self.server.session.token)
        self.assertEqual(status, 200)
        self.assertGreater(len(self.fake.calls), n)
        self.assertIn("networks", json.loads(raw))

    def test_bad_body(self):
        tok = self.server.session.token
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("POST", "/api/scope", body=b"{not json", headers={
            "Host": "127.0.0.1:%d" % self.port, "X-Session-Token": tok})
        self.assertEqual(conn.getresponse().status, 400)


class Endpoints(WebCase):
    def test_root_is_html(self):
        status, raw, res = self.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertTrue(res.getheader("Content-Type").startswith("text/html"))
        self.assertIn("<svg", raw)
        self.assertIn("default-src 'none'", res.getheader("Content-Security-Policy"))

    def test_state_is_json_both_languages(self):
        for lang in ("es", "en"):
            status, raw, res = self.call("GET", "/api/state?lab=1&lang=" + lang)
            self.assertEqual(status, 200)
            self.assertTrue(res.getheader("Content-Type").startswith("application/json"))
            d = json.loads(raw)
            self.assertEqual((d["lang"], d["lab"]), (lang, True))
            self.assertEqual(d["i18n"]["h.link"], i18n.t("h.link", lang))
            for key in ("scope", "visible", "networks", "channels", "link", "neighbors"):
                self.assertIn(key, d)

    def test_lab_uses_no_hardware(self):
        d = json.loads(self.call("GET", "/api/state?lab=1")[1])
        self.assertEqual(self.fake.calls, [])
        self.assertEqual({n["ssid"] for n in d["networks"]}, set(__import__("wifi_audit_lab.lab", fromlist=["x"]).LAB_SSIDS))
        self.assertTrue(all(n["findings"] is not None and 0 <= n["score"] <= 100 for n in d["networks"]))
        self.assertTrue(d["link"]["connected"])

    def test_report_endpoints(self):
        status, raw, res = self.call("GET", "/api/report?format=json&lab=1")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["mode"], "lab")
        self.assertNotRegex(raw, r"AA:00:00:[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}(?<!XX)")
        self.assertIn("XX:XX:XX", raw)
        status, raw, res = self.call("GET", "/api/report?format=md&lab=1&lang=en")
        self.assertEqual(status, 200)
        self.assertTrue(res.getheader("Content-Type").startswith("text/markdown"))
        self.assertTrue(raw.startswith("# WiFi Audit Lab"))
        self.assertEqual(self.call("GET", "/api/report?format=pdf&lab=1")[0], 400)

    def test_report_follows_cli_gate(self):
        status, raw, _ = self.call("GET", "/api/report?format=json")
        self.assertEqual(status, 403)
        self.assertIn("error", json.loads(raw))
        self.add_scope("Not-Visible-Net")
        self.assertEqual(self.call("GET", "/api/report?format=json")[0], 409)


class Masking(WebCase):
    def neighbor_names(self, own):
        aps = parsers.parse_iw_scan(fixture("iw_scan_mixed.txt"))
        return aps, {a.ssid for a in aps if a.ssid and a.ssid not in own}

    def test_no_scope_means_no_verdicts_and_no_names(self):
        aps, names = self.neighbor_names(())
        self.assertTrue(names)
        status, raw, _ = self.call("GET", "/api/state?lang=en")
        d = json.loads(raw)
        self.assertEqual(d["networks"], [])
        self.assertTrue(d["scope"]["empty"])
        for name in names:
            self.assertNotIn(name, raw)
        self.assertEqual(len(d["visible"]), len(aps))
        self.assertTrue(all(not v["in_scope"] and v["name"].startswith("Neighbor #") for v in d["visible"]))

    def test_neighbors_masked_and_unaudited_with_scope(self):
        self.add_scope("HomeNet-Demo")
        aps, names = self.neighbor_names(("HomeNet-Demo",))
        for lang in ("en", "es"):
            raw = self.call("GET", "/api/state?lang=" + lang)[1]
            d = json.loads(raw)
            for name in names:
                self.assertNotIn(name, raw)
            self.assertEqual({n["ssid"] for n in d["networks"]}, {"HomeNet-Demo"})
            own = [v for v in d["visible"] if v["in_scope"]]
            neigh = [v for v in d["visible"] if not v["in_scope"]]
            self.assertTrue(own and neigh)
            self.assertEqual({v["name"] for v in own}, {"HomeNet-Demo"})
            for v in neigh:
                self.assertEqual(set(v), {"name", "in_scope", "band", "channel", "signal_dbm", "security", "in_use"})
            self.assertEqual(d["neighbors"]["count"], len(neigh))
            # neighbor BSSIDs never appear, in-scope ones are redacted
            for ap in aps:
                self.assertNotIn(ap.bssid.upper(), raw.upper())
            self.assertNotIn("neighbors_list", d)

    def test_lab_state_masks_unlisted_networks(self):
        raw = self.call("GET", "/api/state?lab=1&lang=en")[1]
        d = json.loads(raw)
        self.assertEqual([v["name"] for v in d["visible"] if not v["in_scope"]][:2], ["Neighbor #1", "Neighbor #2"])
        self.assertEqual(sum(1 for v in d["visible"] if v["in_scope"]), len(d["networks"]))


class Dashboard(BaseCase):
    def test_single_file_no_external_refs(self):
        text = DASH.read_text(encoding="utf-8")
        self.assertNotRegex(text, r"(?i)https?://")
        self.assertNotRegex(text, r"(?i)(src|href)\s*=\s*[\"']?(//|[a-z]+:)(?!image/svg\+xml;base64)")
        self.assertNotRegex(text, r"(?i)@import|url\(\s*[\"']?(https?:|//)|<link[^>]+stylesheet|<script[^>]+src=")
        self.assertIn('rel="icon" href="data:image/svg+xml;base64,', text)
        self.assertIn("<svg", text)
        self.assertEqual(text.count("__SESSION_TOKEN__"), 1)

    def test_ui_keys_used_by_page_exist_in_both_languages(self):
        text = DASH.read_text(encoding="utf-8")
        used = set(re.findall(r'T\("([\w.]+)"\)', text))
        self.assertIn("ui.add", used)
        for key in used:
            self.assertIn(key, i18n.EN, key)
            self.assertIn(key, i18n.ES, key)
        for key in ("ui.p.scope", "ui.attest", "gui.listening", "gui.bind_failed"):
            self.assertNotEqual(i18n.EN[key], i18n.ES[key])

    def test_ui_strings_parity(self):
        self.assertEqual({k for k in webui.ui_strings("en")}, {k for k in webui.ui_strings("es")})
        for prefix in ("ui.", "gui."):
            self.assertEqual({k for k in i18n.EN if k.startswith(prefix)}, {k for k in i18n.ES if k.startswith(prefix)})

    def test_package_data_ships_dashboard(self):
        self.assertIn("data/*.html", (ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertTrue(DASH.is_file())


class GuiCommand(BaseCase):
    def run_gui(self, args):
        from helpers import run_cli
        with mock.patch("http.server.HTTPServer.serve_forever", side_effect=KeyboardInterrupt), \
                mock.patch("webbrowser.open") as opened:
            rc, out, err = run_cli(["gui", "--port", "0"] + args)
        return rc, out, err, opened

    def test_gui_no_browser(self):
        rc, out, _, opened = self.run_gui(["--no-browser", "--lang", "en"])
        self.assertEqual(rc, 0)
        self.assertIn("http://127.0.0.1:", out)
        opened.assert_not_called()

    def test_gui_opens_browser_on_loopback_url(self):
        rc, out, _, opened = self.run_gui(["--lab", "--lang", "es"])
        self.assertEqual(rc, 0)
        self.assertIn("Panel en", out)
        self.assertTrue(opened.call_args[0][0].startswith("http://127.0.0.1:"))

    def test_gui_port_in_use_is_reported(self):
        from helpers import run_cli
        busy = webui.make_server(0)
        self.addCleanup(busy.server_close)
        rc, _, err = run_cli(["gui", "--no-browser", "--port", str(busy.server_address[1])])
        self.assertEqual(rc, 1)
        self.assertIn("127.0.0.1", err)
