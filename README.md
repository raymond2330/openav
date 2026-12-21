<p align="center"><img src="icons/128x128.png" width="96" alt="OpenAV logo"></p>

<h1 align="center">OpenAV</h1>

<p align="center">
A free, open-source antivirus written in Rust: hash and YARA signatures, heuristics,
machine learning, behavior monitoring, quarantine and repair — with community threat
intelligence shared through GitHub instead of paid cloud servers.
</p>

<p align="center">
<a href="https://github.com/raymond2330/openav/actions/workflows/ci.yml"><img src="https://github.com/raymond2330/openav/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT license"></a>
</p>

> **Status: early development (0.1).** OpenAV is useful as a second-opinion scanner and
> for learning, but it is **not yet a replacement for your main antivirus** — see
> [Limitations](#limitations). Keep Microsoft Defender (or your current product) enabled.

## Features

| Layer | What it does |
|-------|--------------|
| **Hash signatures** | SHA-256 lists of known malware (`signatures/hashes/*.csv`) |
| **YARA rules** | Pattern rules compiled with [YARA-X](https://github.com/VirusTotal/yara-x) (`rules/`) |
| **Heuristics** | Scores suspicious traits: packed executables, injection APIs, disguised file names (`invoice.pdf.exe`, right-to-left override), obfuscated or downloader scripts, ransomware preparation, auto-run Office macros |
| **Machine learning** | Runs ONNX models in pure Rust ([tract](https://github.com/sonos/tract)). Train your own from your samples, or plug in a pretrained model |
| **Real-time protection** | Scans new and changed files in watched folders (Downloads, Desktop, Documents, Startup by default) |
| **USB protection** | Scans USB drives the moment they are connected, warns about USB-worm tricks (hidden folders replaced by look-alike shortcuts, `autorun.inf` launchers), stops known malware started from a drive, and on Windows can switch on Windows' own block on running programs from USB drives |
| **Always on** | Starts with your computer, hidden in the system tray, and keeps protecting when the window is closed |
| **Behavior monitoring** | Watches new processes for attack patterns (shadow-copy deletion, Office spawning PowerShell, encoded commands, Defender tampering…) and optionally terminates them |
| **Ransomware guard** | Detects bursts of high-entropy file rewrites/renames in your protected folders |
| **Boost mode** | One toggle: scans use every CPU core at higher priority and skip files unchanged since a clean scan — a repeat scan of System32 drops from 4.4 s to 0.5 s; any signature update rescans everything |
| **Quarantine** | Neutralised, verified vault; restore with SHA-256 verification; *restore & allow* for false positives |
| **Repair** | Finds and removes malicious autostart entries (registry Run keys, Startup folders, Linux autostart/systemd, macOS LaunchAgents) and hosts-file hijacks — every change is backed up and undoable |
| **Community intelligence** | Signature updates from this repository (SHA-256-verified, atomic); one-click reports open a pre-filled GitHub issue (hash only — never your files) |

Desktop app (Windows, Linux, macOS) built with [Tauri](https://tauri.app), plus a full
command-line interface.

## Download

Get the latest version from **[GitHub Releases](https://github.com/raymond2330/openav/releases)**:

| Platform | Desktop app | Command line |
|----------|-------------|--------------|
| Windows 10/11 (x64) | `OpenAV_x.y.z_x64-setup.exe` | `openav-cli-…-x86_64-pc-windows-msvc.zip` |
| Linux (x64) | `.AppImage`, `.deb` or `.rpm` | `openav-cli-…-x86_64-unknown-linux-gnu.tar.gz` |
| macOS (Apple Silicon / Intel) | `.dmg` | `openav-cli-…-apple-darwin.tar.gz` |

Each release includes `SHA256SUMS-*.txt` files to verify your download.

> **Unsigned builds:** releases are not code-signed yet, so Windows SmartScreen and macOS
> Gatekeeper will warn on first launch. Verify the SHA-256 checksum before running.
> (Free code signing for open-source projects is available through the
> [SignPath Foundation](https://signpath.org) — a planned next step.)

## Quick start (command line)

```bash
openav self-test                 # verify detection, quarantine and restore work
openav update                    # download the latest community signatures
openav scan --quick              # scan common infection locations
openav scan C:\Users\me\Downloads
openav monitor                   # real-time + behavior protection in the foreground
openav quarantine list
openav quarantine restore <id> --allow   # false positive? restore and never flag again
openav repair scan               # check autostart entries and the hosts file
openav report 12                 # share detection #12 with the community
```

Full reference: [docs/usage.md](docs/usage.md).

## Build from source

Requirements: [Rust](https://rustup.rs) (stable) and a C++ compiler (Visual Studio Build
Tools on Windows, `build-essential` on Linux, Xcode tools on macOS).

```bash
git clone https://github.com/raymond2330/openav.git
cd openav
cargo build --release              # CLI: target/release/openav
cargo test                         # run the test suite
cargo build --release -p openav-gui   # desktop app (needs WebView libraries on Linux)
```

Pure-Rust build without the ML runtime and C++ module: `cargo build --release --no-default-features`.
Installers and details: [docs/building.md](docs/building.md).

## How community updates work (no servers needed)

```
 user's OpenAV ──report──▶ GitHub issue (hash + detection name) ──▶ maintainers verify
                                                                    │
 every OpenAV ◀──openav update── signatures/manifest.json ◀── merged pull request
```

1. Someone finds malware (or a false positive) and clicks **Report**: their browser opens a
   pre-filled issue. Nothing is uploaded automatically.
2. A contributor opens a pull request adding the hash or a YARA rule. CI validates it.
3. After merge, CI regenerates `signatures/manifest.json`. Every installation picks the
   change up with its next update, verifying each file's SHA-256.

Details: [docs/community-signatures.md](docs/community-signatures.md).

## Machine learning

No pretrained model ships yet — a good one needs a large, legally redistributable training
set the project does not have. Until then the ML layer is off and the other layers protect
you. You can:

* **train your own** model from your own samples (`openav ml extract` + `openav ml train`), or
* **plug in a pretrained ONNX model** (feature-vector or raw-byte input).

See [docs/ml-training.md](docs/ml-training.md).

## Limitations

Honest comparison with commercial products:

* **User-mode only.** Real-time protection reacts to file events *after* a file is written,
  and behavior monitoring polls the process list (~1 s). Commercial products use kernel
  drivers (Windows minifilters, ETW, Linux fanotify, macOS Endpoint Security) to block
  files *before* they open. This is on the [roadmap](docs/architecture.md#roadmap).
* **USB drives are scanned when connected, not held back.** Windows has no supported way
  for a user-mode program to keep a drive locked until it is checked; files on it can be
  opened during the scan (usually a second or two for a flash drive). The optional Windows
  block stops programs on USB drives from running at all.
* **Small signature database.** Detection quality grows with community contributions.
* **No pretrained ML model yet** (see above).
* **Not code-signed yet.**
* Has not been independently tested (AV-TEST, AV-Comparatives).

## Documentation

* [Usage](docs/usage.md) · [Building](docs/building.md) · [Architecture](docs/architecture.md)
* [Community signatures](docs/community-signatures.md) · [ML training](docs/ml-training.md)
* [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

## License

[MIT](LICENSE). Third-party components keep their own licenses (YARA-X: BSD-3-Clause,
Tauri: MIT/Apache-2.0, tract: MIT/Apache-2.0).
