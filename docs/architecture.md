# Architecture

## Overview

```
                 ┌───────────────┐   ┌────────────────────────────┐
                 │  CLI          │   │  Desktop app (Tauri)       │
                 │  src/main.rs  │   │  src-tauri/ + frontend/    │
                 └──────┬────────┘   └─────────────┬──────────────┘
                        └──────────┬───────────────┘
                                   ▼
                       openav library (src/lib.rs)
                       AppContext: paths, database, quarantine
   ┌──────────────┬───────────────┬───────────────┬───────────────┬──────────────┐
   │ scanner/     │ behavior/     │ core/         │ cloud/        │ utils/       │
   │ engine       │ process       │ database      │ github_api    │ config       │
   │ hash, YARA   │ monitor       │ quarantine    │ threat_intel  │ paths        │
   │ heuristics   │ ransomware    │ repair        │ (updates,     │ hashing      │
   │ ML, realtime │ guard         │ file analysis │  reports)     │ native (C++) │
   └──────────────┴───────────────┴───────────────┴───────────────┴──────────────┘
```

Both front-ends are thin: every feature lives in the library so the CLI, the app and the
tests exercise the same code.

## Source layout

| Path | Responsibility |
|------|----------------|
| `src/lib.rs` | `AppContext` — opens paths, database, quarantine; builds engines and responders |
| `src/scanner/engine.rs` | `ScanEngine`: runs the detection pipeline for one file |
| `src/scanner/hash_scanner.rs` | SHA-256 signature and allowlist CSV loading |
| `src/scanner/signature_scanner.rs` | YARA-X rule compilation (per-file namespaces) and matching |
| `src/scanner/heuristic_scanner.rs` | Score-based heuristics for PE files, scripts, names, macros |
| `src/scanner/indicators.rs` | API name lists used by heuristics |
| `src/scanner/features.rs` | Fixed-length feature vector for ML (`openav-features-v1`, 552 values) |
| `src/scanner/ml_scanner.rs` | ONNX model loading (tract) and manifests |
| `src/scanner/scan_job.rs` | Multi-threaded scans that start while folders are still being walked, progress, threat response (quarantine/report) |
| `src/utils/drives.rs` | Full-scan drive selection: drive types on Windows, mount table on Linux/macOS |
| `src/scanner/scan_cache.rs` | Boost mode: clean-file cache keyed by metadata + engine fingerprint |
| `src/utils/priority.rs` | Boost mode: scan-thread priority and power-throttling opt-out (Windows) |
| `src/scanner/realtime_monitor.rs` | File-system watcher with debouncing |
| `src/scanner/usb_guard.rs` | Detects newly connected drives (1 s poll), scans them, checks for USB-worm decoys |
| `src/utils/usb_policy.rs` | Windows "Deny execute" policy for removable disks (elevates through `reg.exe` and UAC) |
| `src/scanner/verdict.rs` | Severity, detection, verdict types |
| `src/behavior/process_monitor.rs` | New-process rules (command lines, parent/child), scan-on-execute of programs and the scripts script hosts run, blocking |
| `src/behavior/ransomware_guard.rs` | Mass-modification detection in protected folders |
| `src/core/file_analyzer.rs` | File type detection, entropy, PE structure (goblin) |
| `src/core/quarantiner.rs` | Quarantine vault |
| `src/core/repair.rs` | Autostart enumeration/removal/undo, hosts-file repair |
| `src/core/database.rs` | SQLite: scans, detections, quarantine, allowlist, behavior alerts |
| `src/cloud/github_api.rs` | HTTP client, release check, pre-filled issue URLs |
| `src/cloud/threat_intelligence.rs` | Manifest-based signature updates |
| `src/selftest.rs` | End-to-end self-test |
| `src/utils/native.rs` + `native/` | C++ byte analysis with a Rust reference implementation |
| `src-tauri/` | Desktop app commands and state |
| `src-tauri/src/background.rs` | Start with the computer, system tray, close-to-tray, single instance |
| `frontend/` | Desktop UI (no build step) |

## Detection pipeline

For each file (`ScanEngine::scan_bytes`):

1. **SHA-256** of the content.
2. **Allowlist** (bundled `signatures/allowlist.csv` + user allowlist in the database) → clean, stop.
3. **Hash signatures** → detection, stop (exact match needs no further analysis).
4. **YARA rules** (bundled, community, downloaded, personal).
5. **File analysis** (type, entropy, PE structure) feeding:
6. **Heuristics** — anomalies (packing, disguised names, obfuscation) and capabilities
   (injection APIs…). Capabilities alone are capped below the report threshold, so
   well-formed legitimate software that imports powerful APIs is not flagged.
7. **ML model** (if installed and applicable to the file type) → medium-severity detection
   above the model's threshold.
8. **Correlation** — heuristics (≥ medium) *and* ML agreeing → high severity.

The verdict is **malicious** if any detection is high/critical, otherwise **suspicious** if
there is any detection. `ThreatResponder` records it in the database and applies the
configured action (quarantine malicious, report suspicious by default).

### False-positive discipline

The heuristics were tuned against a clean Windows 11 installation (`System32`, `Program
Files`, ~126,000 files): no file is rated malicious and only genuinely packed installers
are rated suspicious. Every heuristic change should be re-checked the same way:

```bash
openav scan C:\Windows\System32 "C:\Program Files" --action report --json > fp.json
```

## Quarantine format

`<data>/quarantine/<id>.oavq` holds the file XOR-encoded with a fixed key (so it can't be
executed or detected as live malware by other scanners), `<id>.json` holds metadata, and
the database has a row. Restores are verified against the original SHA-256; if anything
fails, the operation is rolled back so the file is never lost.

## Signature update protocol

See [community-signatures.md](community-signatures.md). Summary: download
`signatures/manifest.json` → refuse if not newer → download each listed file → verify size
and SHA-256 → reject unsafe paths → compile YARA rules and parse CSVs in a staging folder →
atomically swap into `<data>/updates`. The bundled set is used whenever it is newer.

## Why C++?

The project is Rust-first. `native/` contains a small C++ module (entropy, histograms,
string statistics) that is the designated home for platform code that is best written
against C/C++ SDKs (see roadmap). It is optional (`native` feature), and tests verify it
produces exactly the same results as the Rust reference implementation.

## Roadmap

Ordered roughly by impact:

1. **Pre-execution blocking** — Windows minifilter driver (C/C++, requires an EV-signed
   driver via the Microsoft partner program), Linux `fanotify` permission events, macOS
   Endpoint Security. This is the biggest gap to commercial products.
2. **Protection service** — run the engine as a Windows service / systemd unit / launchd
   daemon so protection is active before anyone signs in and across sign-outs; the desktop
   app becomes a client of the service. Today the app starts when the user signs in.
3. **ETW-based behavior monitoring** on Windows (process, image-load, registry and network
   events instead of polling).
4. **A pretrained ML model** trained on a public dataset (e.g. EMBER/SOREL features) once
   licensing allows redistribution.
5. **Archive scanning** (zip, 7z, rar) and unpacking of common packers.
6. **Code signing** of releases (SignPath Foundation offers this free for OSS).
7. **AMSI provider** on Windows to scan scripts in memory.
