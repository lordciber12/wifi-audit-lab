# Contributing

Thanks for helping make Wi-Fi safer to audit.

## Hard rule

Pull requests that add attack capabilities will be rejected, whatever the intention or the flag name. That includes credential capture or sniffing, handshake capture, password cracking, deauthentication or any packet injection, monitor mode, exploitation, WPS attacks, rogue access points, MAC or identity spoofing, traffic interception, raw sockets and packet crafting. A test in `tests/test_safety.py` scans the source for these terms.

## Ground rules

- Python 3.9+ and the standard library only; no new dependencies, telemetry or network calls.
- Only read-only passive interfaces, and only through `system.run`, which uses an allowlist. Never request or read Wi-Fi secrets.
- Detailed findings only for in-scope networks; neighbors stay aggregate and masked.
- Every user-facing string goes in `src/wifi_audit_lab/i18n.py` in both Spanish and English.
- Tests are offline and mock subprocess. Add fixtures with fictional SSIDs only (for example `HomeNet-Demo`).
- Be honest about verification: say what ran in the sandbox and what was not tested on real hardware.

## Workflow

```
make check      # compileall + unit tests
make lab        # try the sample data
```

Describe what changed and which checks you ran in the pull request.
