# Building OpenAV

## Requirements

| | Windows | Linux (Debian/Ubuntu) | macOS |
|---|---|---|---|
| Rust | [rustup](https://rustup.rs) (stable; `rust-toolchain.toml` selects it) | same | same |
| C++ compiler | Visual Studio 2022 Build Tools, workload "Desktop development with C++" | `sudo apt install build-essential` | `xcode-select --install` |
| Desktop app only | WebView2 (preinstalled on Windows 10/11) | `sudo apt install libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf` | — |
| Installers only | Node.js 18+ (for `npx @tauri-apps/cli`) | same | same |
| ML training only | Python 3.9+ | same | same |

## Command-line tool

```bash
cargo build --release
./target/release/openav self-test
```

Run from the repository, the binary finds `rules/` and `signatures/` automatically. To
install elsewhere, keep `rules/`, `signatures/`, `models/` and `training/` next to the
binary (this is how the release archives are laid out), or set `OPENAV_RESOURCE_DIR`.

### Cargo features

| Feature | Default | Meaning |
|---------|---------|---------|
| `ml` | on | ONNX inference with tract (pure Rust, adds build time) |
| `native` | on | C++ byte-analysis module in `native/` (a pure-Rust fallback is used when off) |

```bash
cargo build --release --no-default-features          # pure Rust, no ML
cargo build --release --no-default-features -F ml    # ML without the C++ module
```

## Desktop app

```bash
cargo build --release -p openav-gui     # binary only: target/release/openav-gui
cd src-tauri && npx --yes @tauri-apps/cli@^2 build   # installers in target/release/bundle/
```

The frontend (`frontend/`) is plain HTML/CSS/JS with no build step or npm dependencies.
During development, `cargo run -p openav-gui` starts the app with the bundled frontend.

Installer outputs: Windows `nsis/*.exe`; Linux `.deb`, `.rpm`, `.AppImage`; macOS `.app`
and `.dmg`. Windows ships only the NSIS installer because its uninstaller also removes
OpenAV's start-with-computer entry; Tauri's MSI uninstaller does not.

## Tests and checks

```bash
cargo test --all-targets                       # unit + integration tests
cargo test --all-targets --no-default-features
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
python scripts/validate_signatures.py
cargo run -- rules validate rules
```

CI runs all of these on Windows, Linux and macOS for every pull request
(`.github/workflows/ci.yml`).

> **Your antivirus and the test suite:** tests never write real malware or the EICAR test
> file to disk (EICAR is built in memory), so other antivirus products should not interfere.
> Some security products may still block command lines that *mention* destructive commands
> (e.g. shadow-copy deletion) — that is expected behavior on their part.

## Releases (maintainers)

1. Update the version in `Cargo.toml` (`[workspace.package]`) and `src-tauri/tauri.conf.json`,
   and add a `CHANGELOG.md` entry.
2. `git tag v0.2.0 && git push origin v0.2.0`
3. `.github/workflows/release.yml` builds installers and CLI archives for Windows, Linux and
   macOS (Intel and Apple Silicon) and attaches them with SHA-256 checksums to a **draft**
   release.
4. Review the draft and publish it.
