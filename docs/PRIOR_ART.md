# Prior art

Only statements we are confident about; no versions, dates or popularity figures.

## Offensive or monitor-mode tools (out of scope here)

- **aircrack-ng** (suite), **Wifite**, **Fern WiFi Cracker**, **Bettercap**: designed for attacking or testing wireless networks (monitor mode, injection, capture and cracking, interception). **Kismet** is a wireless detector and sniffer that normally relies on monitor mode. WiFi Audit Lab deliberately implements none of these capabilities and will not accept them (see CONTRIBUTING.md).

## Passive scanners and raw data sources

- **nmcli**, **iw**, **iwlist**: the OS tools whose read-only output we parse. They print raw data without interpretation, scope control or advice.
- **wavemon**: terminal monitor of signal and link statistics of your own connection.
- **LinSSID**: graphical Wi-Fi scanner for Linux showing nearby networks and channels.
- **NetSpot**, **Acrylic**: commercial Wi-Fi analysis and survey products, mainly for Windows and macOS.

## Host auditing

- **Lynis**: open-source security auditing for Unix-like hosts. It audits the host, not the Wi-Fi environment.

## Our niche

Defensive and authorization-gated: a configuration audit of the networks you declare as yours, with channel advice, explained remediation (ES/EN), a safe lab mode on fictional data, a manual router checklist, and zero third-party dependencies. It does not replace professional assessments.
