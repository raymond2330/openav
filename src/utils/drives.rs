//! Which drives a full scan covers.
//!
//! * **Windows:** every drive letter, classified with `GetDriveTypeW`. Local disks and USB
//!   drives are scanned. Network drives and CD/DVD/Blu-ray discs are scanned only when the
//!   user enables them: network drives can be huge, are shared with other computers and
//!   hang the scan when disconnected; discs are read-only and slow. Removable drives and
//!   disc drives with no media inserted are skipped without an error.
//! * **Linux and macOS:** the filesystem root. Network and disc mounts (read from the mount
//!   table) are excluded unless enabled, and pseudo filesystems such as `/proc` or autofs
//!   are always excluded.
//!
//! Classification is kept separate from the OS queries so it can be unit-tested everywhere.

use serde::Serialize;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveKind {
    /// Internal disk (or RAM disk).
    Local,
    /// USB stick, external disk, memory card.
    Removable,
    /// Mapped network share or network filesystem.
    Network,
    /// CD, DVD or Blu-ray.
    Optical,
    /// Not a real filesystem (`/proc`, autofs, ...); never scanned.
    Virtual,
    Unknown,
}

impl DriveKind {
    pub fn describe(self) -> &'static str {
        match self {
            DriveKind::Local => "local disk",
            DriveKind::Removable => "removable drive",
            DriveKind::Network => "network drive",
            DriveKind::Optical => "CD/DVD drive",
            DriveKind::Virtual => "virtual filesystem",
            DriveKind::Unknown => "unknown drive type",
        }
    }
}

/// A drive (Windows) or mounted filesystem (Linux/macOS) found on this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedDrive {
    pub path: PathBuf,
    pub kind: DriveKind,
    /// False for an empty card reader or disc drive (Windows only; always true elsewhere).
    pub has_media: bool,
}

/// A drive that a full scan includes or leaves out, for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DriveEntry {
    pub path: String,
    pub kind: DriveKind,
    /// Why it was left out (`None` for included drives).
    pub reason: Option<String>,
}

/// What a full scan covers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct FullScanPlan {
    /// Folders to walk.
    pub targets: Vec<PathBuf>,
    /// Folders under the targets that must not be entered (Linux/macOS mounts left out).
    pub excluded: Vec<PathBuf>,
    pub included: Vec<DriveEntry>,
    pub skipped: Vec<DriveEntry>,
}

/// Which optional drive types a full scan includes (from settings).
#[derive(Debug, Clone, Copy, Default)]
pub struct DriveOptions {
    pub network: bool,
    pub optical: bool,
}

/// Plans a full scan of this computer.
pub fn plan_full_scan(options: DriveOptions) -> FullScanPlan {
    if cfg!(windows) {
        plan_windows(&detect_drives(), options)
    } else {
        plan_unix(&detect_drives(), options)
    }
}

/// Windows: each drive letter is its own scan target.
pub fn plan_windows(drives: &[DetectedDrive], options: DriveOptions) -> FullScanPlan {
    let mut plan = FullScanPlan::default();
    for drive in drives {
        let path = drive.path.display().to_string();
        match skip_reason(drive, options) {
            None => {
                plan.targets.push(drive.path.clone());
                plan.included.push(DriveEntry {
                    path,
                    kind: drive.kind,
                    reason: None,
                });
            }
            Some(reason) => plan.skipped.push(DriveEntry {
                path,
                kind: drive.kind,
                reason: Some(reason.to_string()),
            }),
        }
    }
    plan
}

/// Linux/macOS: one walk from `/`; mounts that are left out become exclusions.
/// Mount points under the usual removable-media folders are listed as included drives so
/// the user can see that their USB drives were covered.
pub fn plan_unix(mounts: &[DetectedDrive], options: DriveOptions) -> FullScanPlan {
    let mut plan = FullScanPlan {
        targets: vec![PathBuf::from("/")],
        included: vec![DriveEntry {
            path: "/".to_string(),
            kind: DriveKind::Local,
            reason: None,
        }],
        ..FullScanPlan::default()
    };
    for mount in mounts {
        if mount.path == std::path::Path::new("/") {
            continue;
        }
        let path = mount.path.display().to_string();
        match skip_reason(mount, options) {
            Some(reason) => {
                plan.excluded.push(mount.path.clone());
                // Pseudo filesystems are an implementation detail, not a "drive".
                if mount.kind != DriveKind::Virtual {
                    plan.skipped.push(DriveEntry {
                        path,
                        kind: mount.kind,
                        reason: Some(reason.to_string()),
                    });
                }
            }
            None if is_user_media_mount(&path) => plan.included.push(DriveEntry {
                path,
                kind: mount.kind,
                reason: None,
            }),
            None => {}
        }
    }
    plan
}

fn skip_reason(drive: &DetectedDrive, options: DriveOptions) -> Option<&'static str> {
    match drive.kind {
        DriveKind::Network if !options.network => {
            Some("network drives are not scanned (turn on in Settings)")
        }
        DriveKind::Optical if !options.optical => {
            Some("CD/DVD drives are not scanned (turn on in Settings)")
        }
        DriveKind::Virtual => Some("not a real filesystem"),
        DriveKind::Unknown => Some("drive type could not be determined"),
        _ if !drive.has_media => Some("no disk inserted"),
        _ => None,
    }
}

fn is_user_media_mount(path: &str) -> bool {
    ["/media/", "/run/media/", "/mnt/", "/Volumes/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

// ---------------------------------------------------------------------------------------
// Connected drives (USB protection)
// ---------------------------------------------------------------------------------------

/// Drives that USB protection scans when they appear: on Windows every local or removable
/// drive letter with media (a USB hard disk reports itself as a local disk), elsewhere real
/// filesystems mounted under the removable-media folders. Network drives and discs are
/// never included.
pub fn connectable_drives() -> Vec<DetectedDrive> {
    select_connectable(&detect_drives(), cfg!(windows))
}

/// See [`connectable_drives`]; separate so it can be tested on every platform.
pub fn select_connectable(drives: &[DetectedDrive], windows: bool) -> Vec<DetectedDrive> {
    drives
        .iter()
        .filter(|drive| drive.has_media)
        .filter(|drive| {
            if windows {
                matches!(drive.kind, DriveKind::Local | DriveKind::Removable)
            } else {
                drive.kind == DriveKind::Local
                    && is_user_media_mount(&drive.path.display().to_string())
            }
        })
        .cloned()
        .collect()
}

/// A cheap value that changes when drives may have been connected or removed, so polling
/// can skip the full query when nothing changed. `None` means "always query": on Windows
/// and Linux the full query is already cheap; on macOS it runs `mount`, so the much cheaper
/// listing of /Volumes is checked first.
pub fn drive_list_fingerprint() -> Option<String> {
    if !cfg!(target_os = "macos") {
        return None;
    }
    let mut names: Vec<String> = std::fs::read_dir("/Volumes")
        .ok()?
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    Some(names.join("\n"))
}

// ---------------------------------------------------------------------------------------
// Mount-table parsing (Linux /proc/self/mounts, macOS `mount` output)
// ---------------------------------------------------------------------------------------

/// Classifies a filesystem type from a mount table.
pub fn classify_filesystem(fs_type: &str) -> DriveKind {
    const NETWORK: &[&str] = &[
        "nfs",
        "nfs4",
        "cifs",
        "smb3",
        "smbfs",
        "afpfs",
        "webdav",
        "ncpfs",
        "afs",
        "ceph",
        "glusterfs",
        "lustre",
        "gpfs",
        "9p",
        "davfs",
        "fuse.sshfs",
        "sshfs",
        "fuse.rclone",
        "fuse.davfs2",
        "fuse.glusterfs",
        "fuse.cephfs",
    ];
    const OPTICAL: &[&str] = &["iso9660", "udf", "cd9660", "cddafs"];
    const VIRTUAL: &[&str] = &[
        "proc",
        "sysfs",
        "devtmpfs",
        "devpts",
        "devfs",
        "cgroup",
        "cgroup2",
        "tracefs",
        "debugfs",
        "securityfs",
        "pstore",
        "bpf",
        "fusectl",
        "configfs",
        "mqueue",
        "hugetlbfs",
        // Walking an autofs mount point triggers mounts (possibly of network shares).
        "autofs",
        "binfmt_misc",
        "efivarfs",
        "rpc_pipefs",
        "nsfs",
        "selinuxfs",
    ];
    let fs_type = fs_type.to_ascii_lowercase();
    if NETWORK.contains(&fs_type.as_str()) {
        DriveKind::Network
    } else if OPTICAL.contains(&fs_type.as_str()) {
        DriveKind::Optical
    } else if VIRTUAL.contains(&fs_type.as_str()) {
        DriveKind::Virtual
    } else {
        DriveKind::Local
    }
}

/// Parses `/proc/self/mounts`. When several filesystems are mounted on the same folder,
/// the last one is the one that is visible, so it wins (for example a real filesystem
/// mounted on top of an autofs trigger).
pub fn parse_linux_mounts(text: &str) -> Vec<DetectedDrive> {
    let entries = text.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let _device = fields.next()?;
        let mount_point = unescape_mount_path(fields.next()?);
        let fs_type = fields.next()?;
        Some((mount_point, fs_type.to_string()))
    });
    last_mount_per_path(entries)
}

/// Parses macOS `mount` output: `<device> on <mount point> (<fs type>, <options>)`.
pub fn parse_macos_mounts(text: &str) -> Vec<DetectedDrive> {
    let entries = text.lines().filter_map(|line| {
        let (_device, rest) = line.split_once(" on ")?;
        let (mount_point, details) = rest.rsplit_once(" (")?;
        let fs_type = details.split([',', ')']).next()?.trim();
        Some((mount_point.to_string(), fs_type.to_string()))
    });
    last_mount_per_path(entries)
}

fn last_mount_per_path(entries: impl Iterator<Item = (String, String)>) -> Vec<DetectedDrive> {
    let mut drives: Vec<DetectedDrive> = Vec::new();
    for (mount_point, fs_type) in entries {
        let path = PathBuf::from(mount_point);
        drives.retain(|drive| drive.path != path);
        drives.push(DetectedDrive {
            path,
            kind: classify_filesystem(&fs_type),
            has_media: true,
        });
    }
    drives
}

/// `/proc/self/mounts` escapes spaces, tabs, newlines and backslashes as octal (`\040`).
fn unescape_mount_path(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|digits| bytes[i] == b'\\' && digits.iter().all(|d| (b'0'..=b'7').contains(d)));
        match octal {
            Some(digits) => {
                let value = digits
                    .iter()
                    .fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
                out.push(value as u8);
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------------------
// OS queries
// ---------------------------------------------------------------------------------------

#[cfg(windows)]
fn detect_drives() -> Vec<DetectedDrive> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetThreadErrorMode, SEM_FAILCRITICALERRORS,
    };
    use windows_sys::Win32::System::WindowsProgramming::{
        DRIVE_CDROM, DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOTE, DRIVE_REMOVABLE,
    };

    // SAFETY: GetLogicalDrives takes no arguments and returns a bitmask (bit 0 = A:).
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for index in 0..26u32 {
        if mask & (1 << index) == 0 {
            continue;
        }
        let letter = char::from(b'A' + index as u8);
        let root = format!("{letter}:\\");
        let wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();

        // SAFETY: `wide` is a NUL-terminated UTF-16 string that outlives the call.
        // GetDriveTypeW only reads the drive mapping; it does not touch the network.
        let kind = match unsafe { GetDriveTypeW(wide.as_ptr()) } {
            DRIVE_FIXED | DRIVE_RAMDISK => DriveKind::Local,
            DRIVE_REMOVABLE => DriveKind::Removable,
            DRIVE_REMOTE => DriveKind::Network,
            DRIVE_CDROM => DriveKind::Optical,
            _ => DriveKind::Unknown,
        };

        // Only removable and disc drives can be empty. Network drives are not probed:
        // asking a disconnected share for its volume information can block for a long time.
        let has_media = match kind {
            DriveKind::Removable | DriveKind::Optical => {
                let mut previous_mode = 0;
                // SAFETY: SEM_FAILCRITICALERRORS stops Windows from showing an
                // "insert a disk" dialog for empty drives; the previous mode is restored
                // below. GetVolumeInformationW accepts null for every output buffer.
                unsafe {
                    SetThreadErrorMode(SEM_FAILCRITICALERRORS, &mut previous_mode);
                    let ok = GetVolumeInformationW(
                        wide.as_ptr(),
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        0,
                    );
                    SetThreadErrorMode(previous_mode, std::ptr::null_mut());
                    ok != 0
                }
            }
            _ => true,
        };

        drives.push(DetectedDrive {
            path: PathBuf::from(root),
            kind,
            has_media,
        });
    }
    drives
}

#[cfg(target_os = "linux")]
fn detect_drives() -> Vec<DetectedDrive> {
    match std::fs::read_to_string("/proc/self/mounts") {
        Ok(text) => parse_linux_mounts(&text),
        Err(err) => {
            tracing::warn!("cannot read the mount table: {err}");
            Vec::new()
        }
    }
}

#[cfg(target_os = "macos")]
fn detect_drives() -> Vec<DetectedDrive> {
    match std::process::Command::new("/sbin/mount").output() {
        Ok(output) if output.status.success() => {
            parse_macos_mounts(&String::from_utf8_lossy(&output.stdout))
        }
        Ok(output) => {
            tracing::warn!("`mount` failed with {}", output.status);
            Vec::new()
        }
        Err(err) => {
            tracing::warn!("cannot run `mount`: {err}");
            Vec::new()
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn detect_drives() -> Vec<DetectedDrive> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drive(path: &str, kind: DriveKind, has_media: bool) -> DetectedDrive {
        DetectedDrive {
            path: PathBuf::from(path),
            kind,
            has_media,
        }
    }

    #[test]
    fn windows_plan_scans_local_and_usb_but_not_network_or_discs_by_default() {
        let drives = [
            drive("C:\\", DriveKind::Local, true),
            drive("D:\\", DriveKind::Local, true),
            drive("E:\\", DriveKind::Removable, true),
            drive("F:\\", DriveKind::Removable, false),
            drive("G:\\", DriveKind::Optical, true),
            drive("Z:\\", DriveKind::Network, true),
        ];
        let plan = plan_windows(&drives, DriveOptions::default());
        let targets: Vec<_> = plan
            .targets
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(targets, ["C:\\", "D:\\", "E:\\"]);
        let skipped: Vec<_> = plan.skipped.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(skipped, ["F:\\", "G:\\", "Z:\\"]);
        assert_eq!(plan.skipped[0].reason.as_deref(), Some("no disk inserted"));
    }

    #[test]
    fn windows_plan_includes_network_and_discs_when_enabled() {
        let drives = [
            drive("C:\\", DriveKind::Local, true),
            drive("G:\\", DriveKind::Optical, true),
            drive("H:\\", DriveKind::Optical, false),
            drive("Z:\\", DriveKind::Network, true),
        ];
        let options = DriveOptions {
            network: true,
            optical: true,
        };
        let plan = plan_windows(&drives, options);
        assert_eq!(plan.targets.len(), 3);
        // An empty disc drive is still skipped, even when discs are enabled.
        assert_eq!(plan.skipped.len(), 1);
        assert_eq!(plan.skipped[0].path, "H:\\");
    }

    #[test]
    fn linux_mount_table_is_parsed_and_last_mount_wins() {
        let table = "\
sysfs /sys sysfs rw 0 0
proc /proc proc rw 0 0
/dev/nvme0n1p2 / ext4 rw 0 0
systemd-1 /boot/efi autofs rw 0 0
/dev/nvme0n1p1 /boot/efi vfat rw 0 0
nas:/export /mnt/nas nfs4 rw 0 0
//server/share /mnt/my\\040share cifs rw 0 0
/dev/sr0 /run/media/me/DVD iso9660 ro 0 0
/dev/sdb1 /run/media/me/USB exfat rw 0 0
systemd-1 /net autofs rw 0 0
";
        let mounts = parse_linux_mounts(table);
        let find = |path: &str| {
            mounts
                .iter()
                .find(|m| m.path == std::path::Path::new(path))
                .unwrap()
        };
        assert_eq!(find("/boot/efi").kind, DriveKind::Local);
        assert_eq!(find("/mnt/nas").kind, DriveKind::Network);
        assert_eq!(find("/mnt/my share").kind, DriveKind::Network);
        assert_eq!(find("/run/media/me/DVD").kind, DriveKind::Optical);
        assert_eq!(find("/net").kind, DriveKind::Virtual);

        let plan = plan_unix(&mounts, DriveOptions::default());
        assert_eq!(plan.targets, [PathBuf::from("/")]);
        for excluded in [
            "/sys",
            "/proc",
            "/mnt/nas",
            "/mnt/my share",
            "/run/media/me/DVD",
            "/net",
        ] {
            assert!(
                plan.excluded.contains(&PathBuf::from(excluded)),
                "{excluded} should be excluded"
            );
        }
        assert!(!plan.excluded.contains(&PathBuf::from("/boot/efi")));
        let included: Vec<_> = plan.included.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(included, ["/", "/run/media/me/USB"]);
        // Pseudo filesystems are excluded silently, real drives are reported.
        let skipped: Vec<_> = plan.skipped.iter().map(|d| d.path.as_str()).collect();
        assert_eq!(skipped, ["/mnt/nas", "/mnt/my share", "/run/media/me/DVD"]);
    }

    #[test]
    fn macos_mount_output_is_parsed() {
        let output = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
devfs on /dev (devfs, local, nobrowse)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)
//me@nas._smb._tcp.local/Media on /Volumes/Media (smbfs, nodev, nosuid, mounted by me)
/dev/disk4s1 on /Volumes/My USB (exfat, local, nodev, nosuid, noowners)
/dev/disk5 on /Volumes/Audio CD (cddafs, local, nodev, nosuid, read-only)
";
        let mounts = parse_macos_mounts(output);
        let find = |path: &str| {
            mounts
                .iter()
                .find(|m| m.path == std::path::Path::new(path))
                .unwrap()
        };
        assert_eq!(find("/dev").kind, DriveKind::Virtual);
        assert_eq!(find("/Volumes/Media").kind, DriveKind::Network);
        assert_eq!(find("/Volumes/My USB").kind, DriveKind::Local);
        assert_eq!(find("/Volumes/Audio CD").kind, DriveKind::Optical);

        let plan = plan_unix(
            &mounts,
            DriveOptions {
                network: true,
                optical: false,
            },
        );
        assert!(!plan.excluded.contains(&PathBuf::from("/Volumes/Media")));
        assert!(plan.excluded.contains(&PathBuf::from("/Volumes/Audio CD")));
    }

    #[test]
    fn octal_escapes_are_decoded() {
        assert_eq!(unescape_mount_path("/mnt/a\\040b\\011c"), "/mnt/a b\tc");
        assert_eq!(
            unescape_mount_path("/mnt/back\\134slash"),
            "/mnt/back\\slash"
        );
        assert_eq!(unescape_mount_path("/mnt/plain\\x"), "/mnt/plain\\x");
    }

    #[test]
    fn connectable_drives_exclude_network_discs_and_system_mounts() {
        let windows = [
            drive("C:\\", DriveKind::Local, true),
            drive("E:\\", DriveKind::Removable, true),
            drive("F:\\", DriveKind::Removable, false),
            drive("G:\\", DriveKind::Optical, true),
            drive("Z:\\", DriveKind::Network, true),
        ];
        let paths: Vec<_> = select_connectable(&windows, true)
            .into_iter()
            .map(|d| d.path.display().to_string())
            .collect();
        assert_eq!(paths, ["C:\\", "E:\\"]);

        let unix = [
            drive("/", DriveKind::Local, true),
            drive("/boot/efi", DriveKind::Local, true),
            drive("/run/media/me/USB", DriveKind::Local, true),
            drive("/media/me/DVD", DriveKind::Optical, true),
            drive("/mnt/nas", DriveKind::Network, true),
            drive("/Volumes/STICK", DriveKind::Local, true),
        ];
        let paths: Vec<_> = select_connectable(&unix, false)
            .into_iter()
            .map(|d| d.path.display().to_string())
            .collect();
        assert_eq!(paths, ["/run/media/me/USB", "/Volumes/STICK"]);
    }

    /// Runs the real OS query; it must not panic and must find at least one drive here.
    #[test]
    fn detects_drives_on_this_computer() {
        let plan = plan_full_scan(DriveOptions::default());
        assert!(!plan.targets.is_empty(), "no drives found: {plan:?}");
    }
}
