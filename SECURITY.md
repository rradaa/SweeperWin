# Security Policy

## Local-Only Data Principle

SweeperWin is designed to operate locally on the user's Windows machine:

- Runs inside a self-contained Tauri v2 desktop shell with no local HTTP server or open TCP ports.
- Collects no telemetry, analytics, or crash reports.
- Stores settings, `.reg` backups, icon cache, and logs locally under `%APPDATA%\SweeperWin\`.
- Leftover cleanup requires a registry snapshot before registry deletion and defaults to the Recycle Bin for files. Dashboard cleanup and shredding can permanently remove data.
- The desktop app accepts a selection of item IDs from the latest leftover scan. Each preview expires after 15 minutes and can be used once. Locked leftovers are kept for a later scan.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| v0.01 (0.1.0) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability (for example, an unsafe path deletion bypass, privilege escalation issue, or updater verification flaw), **please do not open a public GitHub issue**.

Instead, report it privately via GitHub Security Advisories:

https://github.com/rradaa/SweeperWin/security/advisories/new

Please include:
- A clear description of the issue and its potential impact.
- Steps to reproduce (preferably using an isolated folder or `SWEEPER_DATA_DIR`).
- Your Windows version and SweeperWin version.

Reports are reviewed as promptly as possible, and a fix or mitigation will be coordinated before public disclosure.
