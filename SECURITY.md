# Security policy

## Reporting a vulnerability

Please use GitHub: open a private report under **Security > Advisories > Report a vulnerability** on https://github.com/lordciber12/wifi-audit-lab. If private reporting is not available, open an Issue that describes the problem without exploit details, and a maintainer will follow up.

Relevant reports include: a way to bypass the authorization gate or the command allowlist, anything that reads or stores Wi-Fi secrets, unintended network access, or unsafe file permissions.

## Scope of the project

The tool is read-only and defensive. Reports asking for offensive features are not vulnerabilities; see CONTRIBUTING.md. Results are advisory and tests are sandbox-only; see docs/LIMITS.md.

## Supported versions

Only the latest state of the `main` branch is supported.
