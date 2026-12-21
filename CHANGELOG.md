# Changelog

All notable changes are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

* USB protection: drives are scanned as soon as they are connected (`usb_scan_on_connect`),
  with desktop notifications and a USB section on the Protection page. Warns about USB-worm
  decoys (hidden folder replaced by a same-name shortcut, blank-named folders). New rules
  `rules/removable_media.yar` detect `autorun.inf` launchers and shortcuts that start
  scripts. Linux and macOS also watch the drive while connected.
* Windows: optional block on running programs from USB drives (Windows' own "Deny execute"
  policy), from the Protection page or `openav usb block on|off|status`; asks for
  administrator approval.
* The behavior monitor scans the script that `wscript`, `cscript`, `mshta`, `cmd` and
  PowerShell are asked to run, and stops processes running known malware even when
  behavior blocking is off (not when malicious files are set to *Report only*).
* Full scans choose drives by type: internal disks and USB drives always; network drives
  (`full_scan_network_drives`) and discs (`full_scan_optical_drives`) only when enabled.
  The scan summary lists scanned and skipped drives. Linux full scans now include USB
  drives mounted under `/run/media`, and leave out network, disc and autofs mounts.
* Scans start checking files immediately instead of listing every file first, with
  bounded memory on very large drives.
* Always-on desktop app: starts hidden in the system tray when the user signs in
  (`start_with_system`), keeps protecting when the window is closed (`run_in_background`),
  tray icon showing protection status, and a single running instance. Windows releases
  ship the NSIS installer only, whose uninstaller removes the startup entry.
* Boost mode (toggle on the Scan page, `--boost`, `boost_mode` setting): skips files
  unchanged since a clean scan with the same engine fingerprint, uses every CPU core with
  above-normal priority and no Windows power throttling. Database schema version 2 adds
  the `scan_cache` table (migrated automatically).

### Fixed

* Shortcuts named like documents (`video.mp4.lnk`, as Windows names its Recent items)
  were reported as double-extension masquerades. Now only shortcuts that start a program or
  script are.
* The "skipped" count no longer includes empty files; it counts only files over the size
  limit, as labelled.

## [0.1.0] - 2026-12-20

First public version.

### Added

* Detection pipeline: SHA-256 signatures, YARA-X rules, heuristics (PE, scripts, file
  names, Office macros), ONNX machine learning (tract), heuristic + ML correlation.
* Real-time file protection, process behavior monitoring (optional blocking) and a
  ransomware guard.
* Quarantine with verified restore and *restore & allow*.
* Repair: autostart entries (Windows, Linux, macOS) with undo, hosts-file repair.
* Community threat intelligence through GitHub: verified signature updates, pre-filled
  malware and false-positive reports, release update check.
* ML training pipeline: `openav ml extract` and `training/train.py` (verified ONNX export).
* Desktop app (Tauri) and CLI; self-test.
* CI on Windows/Linux/macOS, release workflow producing installers and CLI archives.
