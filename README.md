# SweeperWin

[Türkçe](README.tr.md)

![SweeperWin Overview](docs/screenshots/sweeperwin-overview.jpg)

Local-first Windows uninstaller, automated deep leftover scanner, transactional registry cleaner, system cleanup suite, and secure file shredder built with Rust, Tauri v2, and Vanilla JavaScript.

## Release

- **Latest Version:** `v0.1.4` (Windows packages & CLI: `0.1.4`)
- **Platform:** Windows 10 / 11 (x64)
- **License:** [MIT License](LICENSE)

## Disclaimer

SweeperWin is provided as is, without warranty, under the [MIT License](LICENSE). Uninstalling software, editing the registry, cleaning files, or shredding data can remove personal settings, cause data loss, or affect Windows and other applications. Back up important files before use. Review the selected items and keep uncertain matches unchecked. A registry backup cannot restore deleted files.

## Features

- **Program Uninstaller**
  - Manages Win32 desktop applications, Windows Apps (UWP/MSIX), and browser extensions.
  - Checks for running processes before uninstalling and optionally creates a Windows System Restore Point.
  - Supports forced removal fallback with safety path checks when a vendor uninstaller is missing or broken.

- **Automated Post-Uninstall Leftover Scanner**
  - Automatically opens and starts scanning after a verified uninstall (configurable in Settings).
  - Three depth levels: **Safe**, **Balanced**, and **Deep**.
  - Scans installation folders, broken shortcuts, 32-bit and 64-bit registry views, loaded user hives, third-party services, and scheduled tasks.
  - Deep registry scanning runs on a background worker with live progress reporting and clean cancellation, using evidence-family scoring, bidirectional GUID/MSI component correlation, and lossless UTF-16 key/value identity.
  - Strictly separates **key-tree deletion** from **single-value deletion**, vetoes shared/foreign branches, and verifies key metadata (class name and security descriptor) inside Windows KTM transactions.
  - Deep file scans inspect updater caches, .NET settings, and logs in AppData, ProgramData, Program Files, Temp, VirtualStore, and user application settings directories (skipping Documents for name searches).
  - Crash dumps can be selected as a group. The cleanup summary reports counts by outcome without exposing dump filenames.
  - Assigns confidence levels and risk flags to each finding; registry items are never auto-selected by bulk recommend.

- **Hunter Mode**
  - Point-and-target utility to inspect and remove applications directly from their window or shortcut.

- **System Cleanup & Maintenance Tools**
  - **Junk File Cleaner** for temporary files, browser caches, Windows Update downloads, and crash dumps.
  - **Startup Manager** to inspect and toggle autorun entries.
  - **Large File Finder** and **Duplicate File Finder** with parallel hashing (`rayon`) and exclusion support.
  - **Context Menu Manager** and **Registry Maintenance** powered by native `winreg` calls.

- **Secure File Shredder**
  - Multi-pass overwrite using DoD 5220.22-M and CSPRNG patterns with per-file pass completion reporting.

- **Local Theme & Appearance Customization**
  - Four theme modes: **Dark**, **Light**, **Pure Black (AMOLED)**, and **System**.
  - Preset and custom accent colors with automatic contrast calculation.
  - Adjustable surface style (**Flat** / **Translucent**), list density (**Comfortable** / **Compact**), and reduced motion toggle.

## Security & Privacy Architecture

- **100% Local & Offline:** SweeperWin runs entirely inside a self-contained Tauri v2 desktop shell using direct IPC. It opens no local HTTP server or TCP ports and sends no telemetry.
- **Transactional Registry Backup & Recovery:** Before deleting any registry value or key tree, SweeperWin writes a verified backup (`.reg` / DPAPI-protected `.swregplan`) with an intent journal (`registry_journal.jsonl`). Deletions use Windows KTM transactions only—if backup, metadata verification, or KTM fails, no write occurs. Backups are reconciled against live state and block restores over reinstalled products.
- **Recycle Bin by Default:** File and folder deletions go to the Windows Recycle Bin by default. Permanent deletion is opt-in and shows an explicit confirmation warning.
- **Veto & System Protection Engine:** Blocks critical Windows system paths, protects Microsoft/OS components and shared branches, prevents cross-application install path collisions, and honors user-defined exclusions/whitelists.
- **Local Data Storage:** Settings, backups, icon cache, and logs are stored locally under `%APPDATA%\SweeperWin\`. Corrupt JSON state files are automatically backed up and reset to safe defaults.

## Windows SmartScreen Notice

SweeperWin is open-source and **unsigned** (no commercial EV code-signing certificate). On first launch, Windows Defender SmartScreen may display an *"Unrecognized app"* warning. You can proceed via **More info → Run anyway**, verify release files against the published `SHA256SUMS.txt`, or inspect and build the application directly from source using the steps below.

> **Administrator Privileges:** SweeperWin requests administrator privileges on Windows so it can clean protected system directories, manage `HKLM` uninstall entries, services, and scheduled tasks, and create restore points.

## Build from Source

### Prerequisites

- Windows 10 or Windows 11 (x64)
- [Rust](https://www.rust-lang.org/tools/install) (stable toolchain, 1.88+)
- [Node.js](https://nodejs.org/) 20 or newer
- Microsoft Edge WebView2 Runtime (preinstalled on Windows 11)

### Commands

```bash
# Install frontend dependencies
npm ci

# Build the frontend bundle into dist/
npm run build

# Run JS contract tests
node --test tests/leftoverGroups.test.js tests/registryContracts.test.js

# Run Rust unit and targeted integration tests
cargo test --manifest-path rust/Cargo.toml -p sweeper-core --lib
cargo test --manifest-path rust/Cargo.toml -p sweeper-core --test registry_windows
cargo test --manifest-path rust/Cargo.toml -p sweeper-cli

# Build release binaries (desktop & CLI)
cargo build --manifest-path rust/Cargo.toml --release
```

To generate Windows installers (`.exe` NSIS and `.msi`):

```bash
cd rust/crates/sweeper-desktop
npx @tauri-apps/cli@^2 build
```

Generated installers are written under `rust/target/release/bundle/`.

## License

Released under the [MIT License](LICENSE).
