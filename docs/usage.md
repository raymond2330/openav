# Usage

OpenAV has a desktop app and a command-line tool (`openav`). Both use the same engine,
settings, database and quarantine. Run `openav --help` or `openav <command> --help` for
all options.

Exit codes: `0` success / nothing found, `1` threats found or a check failed, `2` error.

## Scanning

```bash
openav scan <paths...>         # files and/or folders
openav scan --quick            # Downloads, Desktop, Documents, temp, Startup folders
openav scan --full             # every internal disk and USB drive (see below)
```

| Option | Meaning |
|--------|---------|
| `--action report\|quarantine` | What to do with malicious files (default from settings: quarantine) |
| `--no-ml`, `--no-heuristics` | Disable a detection layer for this scan |
| `--threads N` | Worker threads (default: one per CPU core) |
| `--boost` / `--no-boost` | Turn [Boost mode](#boost-mode) on or off for this scan |
| `--json` | Machine-readable result on stdout |

Scans start checking files immediately, while folders are still being searched, so a full
scan shows progress right away. The total (and a percentage) appears once every folder has
been searched.

### What a full scan covers

| Drive type | Scanned? |
|------------|----------|
| Internal disks | Always |
| USB drives, external disks, memory cards | Always, when connected (empty card readers are skipped) |
| Network drives (mapped shares, NAS, NFS/SMB mounts) | Only with `full_scan_network_drives` — they can be very large, are shared with other computers, and a disconnected one can stall the scan |
| CDs, DVDs, Blu-ray | Only with `full_scan_optical_drives` (and only with a disc inserted) |

Turn the optional ones on in **Settings → Full scan** or with
`openav config set full_scan_network_drives true`. Every full scan lists the drives it
scanned and the ones it left out, with the reason. On Linux and macOS the scan starts at
`/` and leaves out network and disc mounts the same way (read from the mount table), plus
pseudo filesystems such as `/proc`; USB drives under `/media`, `/run/media` and `/Volumes`
are scanned.

The summary also counts files that were **not** fully checked:

* **over the size limit** (`max_file_size_mb`, default 100 MB) — raise it to include them;
* **unreadable** — files in use by Windows (such as `pagefile.sys`) or folders your account
  may not open (other users' profiles, `System Volume Information`).

Files inside archives (zip, 7z, rar) are not unpacked yet; see the
[roadmap](architecture.md#roadmap).

### Boost mode

Toggle it on the **Scan** page of the app (or `boost_mode` in settings, or `--boost`).
Boost mode:

* **skips files that haven't changed** since they were last scanned clean (same path, size,
  modification and creation time). Every scan, boosted or not, records its clean results;
* **rescans everything after any signature, rule, allowlist, model or setting change**
  (the cache is tied to a fingerprint of the whole detection engine);
* **uses every CPU core** regardless of the thread setting, at above-normal priority and
  without Windows 11 power throttling, so scans stay fast when other programs are busy or
  the window is in the background. Real-time protection keeps normal priority.

Measured on a Ryzen 7 6800HS (System32, 18,818 files): normal scan 26 s from disk / 4.4 s
from memory; Boost scan with nothing changed **0.5 s**.

Turn Boost off (or use `--no-boost`) for a full check of every file. A program that already
has write access could rewrite a file and restore its timestamps; real-time protection scans
such writes as they happen, and a non-Boost scan always reads every file.

**Why not the GPU?** Measurements showed first scans spend ~87% of their time reading from
disk, the CPU stages are already parallel across all cores, and hashing/YARA matching are
branch-heavy per-file work that GPUs handle poorly. A GPU would only help large deep-learning
models, which OpenAV does not ship yet.

### Verdicts

* **Malicious** — a hash signature, a high/critical YARA rule, a critical heuristic, or a
  confident ML prediction confirmed by heuristics. Default action: **quarantine**.
* **Suspicious** — weaker evidence (low/medium rules, heuristic score). Default action:
  **report only**. Check the file before deleting it.

## Real-time protection

The desktop app turns protection on as soon as it starts (setting *Turn on real-time
protection when OpenAV starts*).

### Running in the background

Like other antivirus software, the desktop app keeps protecting after you close its window:

* **Starts with your computer.** When you sign in to your computer, OpenAV starts hidden in
  the system tray with protection on. It registers itself per user (Windows: a value named
  `OpenAV` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`; Linux: an XDG
  autostart entry; macOS: a LaunchAgent), so no administrator rights are needed. Turn this
  off in **Settings → Startup and background** or in Task Manager's *Startup apps*; OpenAV
  respects either choice. Uninstalling removes the entry.
* **Closing the window doesn't stop protection.** The window hides to the tray. Click the
  tray icon (or open OpenAV again) to bring it back; right-click it and pick **Quit OpenAV**
  to stop protection and exit. Turn off *Keep protecting when the window is closed* if you
  want the close button to quit.
* **One copy at a time.** Opening OpenAV while it is already running shows the running copy.

OpenAV starts when you sign in, not before. Protection before anyone signs in needs a
system service, which is on the [roadmap](architecture.md#roadmap). Development builds
(`cargo run -p openav-gui`) never register themselves to start with the computer.

### USB drives

When a USB drive (or SD card, or a new internal drive) is connected, OpenAV scans all of it
straight away and shows the result in a desktop notification and on the **Protection &
Repair** page. Threats found on the drive are handled like any other detection (malicious
files are quarantined by default). Drives that are already connected when OpenAV starts are
not rescanned; run a full scan for those. Network drives and discs are never scanned
automatically.

Besides scanning files, OpenAV checks the drive for the tricks USB worms use:

* **Hidden folder + look-alike shortcut** — the worm hides your real folder and puts a
  shortcut with the same name in its place; opening the shortcut runs the worm and then
  shows the real folder so nothing looks wrong. OpenAV warns about this and names the
  shortcut. Your files are still there, in the hidden folder.
* **Blank-named folders** next to a shortcut, the same trick with an invisible name.
* **`autorun.inf`** that starts a program, and **shortcuts that start scripts** through
  `wscript`, `cscript`, `mshta` or `cmd /c start` (detected by `rules/removable_media.yar`).

If something on the drive gets started anyway, the behavior monitor scans the program and,
for `wscript`, `cscript`, `mshta`, `cmd` and PowerShell, the script it was asked to run.
Known malware is stopped immediately, unless you set malicious files to *Report only*.

On Linux and macOS OpenAV also watches the drive for new files while it stays connected.
On Windows it doesn't, because watching a drive stops Windows from ejecting it safely.

**Block programs on USB drives (Windows).** OpenAV cannot hold a drive back until the scan
finishes: Windows offers no supported way for a normal program to do that. Windows itself
can, though. **Protection & Repair → USB drives → Block programs on USB drives** turns on
Windows' *Removable Disks: Deny execute access* policy, so programs (`.exe`) on USB drives
cannot start at all. It needs administrator approval (Windows asks), applies to drives
connected afterwards, and does not stop scripts — OpenAV's scan and behavior monitor cover
those. From the command line: `openav usb block on`, `openav usb block off`,
`openav usb block status`. Microsoft documents this policy for Pro, Enterprise and
Education; whether Windows Home enforces it is being tested.

From the command line:

```bash
openav monitor                 # folders from settings + behavior monitor + ransomware guard + USB drives
openav monitor D:\Shared       # watch specific folders
openav monitor --block         # terminate processes that trigger high-severity behavior rules
openav monitor --no-usb        # don't scan USB drives when they are connected
```

## Quarantine

```bash
openav quarantine list
openav quarantine add <file>                    # quarantine manually
openav quarantine restore <id>                  # back to the original location
openav quarantine restore <id> --to <path>      # somewhere else
openav quarantine restore <id> --allow          # restore and allowlist (false positive)
openav quarantine delete <id>                   # delete permanently
```

Quarantined files are encoded so they cannot run or be opened accidentally, and restores
are verified against the original SHA-256.

## False positives

```bash
openav allow <file-or-sha256> --note "why"   # never detect this file on this machine
openav disallow <sha256>
openav report <detection-id> --false-positive   # tell the community so it gets fixed for everyone
```

## Repair

```bash
openav repair scan             # list autostart entries; flags malicious/suspicious/orphaned ones
openav repair remove <id>      # remove an entry (file entries are quarantined)
openav repair backups          # list removal backups
openav repair undo <backup-id> # put an entry back
openav repair hosts [--fix]    # find (and comment out) hosts-file redirects of security sites
```

Fixing the hosts file and removing machine-wide entries need administrator/root rights.

## Signatures and rules

```bash
openav update                  # download community signatures (verified, atomic)
openav rules list              # active rule folders
openav rules validate [dir]    # check that rules compile
openav rules add my-rule.yar   # add a personal rule
openav rules remove my-rule.yar
openav add-hash <sha256> --name Trojan.Example --severity high   # personal hash signature
```

## Community

```bash
openav report <detection-id>          # opens a pre-filled "Malware report" issue
openav report --file suspicious.exe   # report a file OpenAV did not detect
openav report <id> --print-only       # just print the URL
openav check-update                   # is a newer OpenAV release available?
```

Reports contain only the SHA-256, file name, detection name, OpenAV version and OS.
You review everything in your browser before submitting.

## Machine learning

```bash
openav ml info
openav ml extract <dir> --label malicious|benign --out data.csv
openav ml train --data data.csv
openav ml predict <file>
```

See [ml-training.md](ml-training.md).

## History and status

```bash
openav info            # engine status, signature counts, data locations
openav self-test       # end-to-end check of detection, quarantine and restore
openav history         # recent scans
openav detections      # recent detections (IDs are used by `report`)
openav alerts          # behavior-monitor alerts
```

## Settings

```bash
openav config show
openav config set action_on_suspicious quarantine
openav config set realtime_paths '["D:\\Downloads", "D:\\Shared"]'
openav config reset
openav config path
```

| Setting | Default | Meaning |
|---------|---------|---------|
| `heuristics_enabled` | `true` | Heuristic layer |
| `ml_enabled` | `true` | ML layer (only active when a model is installed) |
| `ml_model_path` | `null` | Use this model instead of auto-discovery |
| `ml_threshold` | `null` | Override the model's threshold (0–1) |
| `max_file_size_mb` | `100` | Larger files are skipped |
| `scan_threads` | `0` | 0 = one per CPU core |
| `boost_mode` | `false` | [Boost mode](#boost-mode) for on-demand scans |
| `action_on_malicious` | `quarantine` | `quarantine` or `report` |
| `action_on_suspicious` | `report` | `quarantine` or `report` |
| `exclusions` | `[]` | Paths never scanned |
| `full_scan_network_drives` | `false` | Full scans include network drives ([details](#what-a-full-scan-covers)) |
| `full_scan_optical_drives` | `false` | Full scans include CDs/DVDs/Blu-ray |
| `realtime_paths` | `[]` | Watched folders (empty = Downloads, Desktop, Documents, Startup) |
| `realtime_on_startup` | `true` | Desktop app turns protection on when it starts |
| `start_with_system` | `true` | Desktop app starts hidden in the tray when you sign in ([details](#running-in-the-background)) |
| `run_in_background` | `true` | Closing the window keeps protection running in the tray |
| `behavior_monitoring` | `true` | Process behavior monitor |
| `behavior_block` | `false` | Terminate processes on high/critical behavior alerts (known malware is stopped regardless, unless `action_on_malicious` is `report`) |
| `ransomware_guard` | `true` | Watch Documents/Desktop/Pictures for mass encryption |
| `usb_scan_on_connect` | `true` | Scan USB drives as soon as they are connected ([details](#usb-drives)) |
| `community_repo` | `raymond2330/openav` | GitHub repository for updates and reports |
| `community_branch` | `main` | Branch for signature updates |

## Data locations

| | Windows | Linux | macOS |
|---|---|---|---|
| Data folder | `%LOCALAPPDATA%\OpenAV` | `~/.local/share/OpenAV` | `~/Library/Application Support/OpenAV` |

Inside: `settings.json`, `openav.db` (history), `quarantine/`, `updates/` (downloaded
signatures), `user/rules`, `user/signatures`, `user/models`, `logs/`, `repair-backups/`.

* `OPENAV_DATA_DIR=<path>` overrides the data folder.
* **Portable mode:** create an empty `portable.txt` next to the executable; data is then
  kept in a `data` folder beside it.
* `OPENAV_RESOURCE_DIR=<path>` points to the folder containing `rules/` and `signatures/`.
