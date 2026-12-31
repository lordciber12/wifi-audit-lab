# Changelog

## Unreleased

- Branding and packaging: logo, banner and two illustrative dashboard mockups (SVG), user-level desktop entry and icon installed by `install.sh`, README polish (download, screenshots, limits), CI workflow template in `ci/github-workflows/` (to copy by hand), and `tests/test_assets.py`.
- Local dashboard: `wifi-audit-lab gui [--port N] [--no-browser] [--lab]` serves a loopback-only JSON API and one self-contained ES/EN page (session token on writes, Host check, neighbors masked).

## 0.1.0 (Part A, core)

- Parsers for nmcli terse output, `iw dev <if> scan` / `link`, `iwlist`, `/proc/net/wireless`, `ip route` and `resolv.conf`.
- Authorization gate with attested scope file; neighbors masked and aggregate-only.
- Channel analysis: occupancy, 2.4 GHz overlap (20/40 MHz), congestion score, channel advice.
- Rule engine (10 rules, ES/EN) and 0-100 score per in-scope network.
- Own-connection checks and opt-in, restricted `--ping-gateway`.
- Lab mode on bundled fictional sample data.
- JSON and Markdown reports with BSSIDs redacted by default.
- CLI: scan, audit, channels, link, scope, checklist, lab, report, version; `--lang`, `--no-color`.
- ES/EN catalog, unittest suite with safety scans, `Makefile`, `install.sh`.
- Not yet included: web dashboard UI, HTML report, logo (next part).
