//! Repair: undo what malware leaves behind after the file itself is gone.
//!
//! * **Persistence** — autostart entries (Windows Run keys and Startup folders,
//!   Linux XDG autostart and systemd user units, macOS LaunchAgents/Daemons) are
//!   enumerated, their targets scanned, and malicious/orphaned ones can be removed.
//!   Every removal is backed up and can be undone (`openav repair undo <id>`).
//!   Files are removed by quarantining them, so nothing is lost.
//! * **Hosts file** — entries that redirect security/update domains are flagged and
//!   can be commented out (with a backup copy).
//!
//! Restoring files that a virus *modified* (true disinfection) needs per-family
//! logic and is not attempted; such files are quarantined instead.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::quarantiner::QuarantineVault;
use crate::scanner::engine::{ScanEngine, ScanWorker};
use crate::scanner::verdict::Verdict;
use crate::utils::hashing::sha256_hex;

// ---------------------------------------------------------------------------
// Persistence entries
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PersistenceLocation {
    RegistryValue {
        hive: String,
        key: String,
        value_name: String,
    },
    File {
        path: PathBuf,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct PersistenceEntry {
    /// Stable identifier derived from the location (usable across runs).
    pub id: String,
    pub location: PersistenceLocation,
    /// Human-readable place, e.g. `HKCU\Software\...\Run` or a folder path.
    pub source: String,
    pub name: String,
    pub command: String,
    /// Program the entry launches, when it can be determined.
    pub target: Option<PathBuf>,
}

impl PersistenceEntry {
    fn new(
        location: PersistenceLocation,
        source: String,
        name: String,
        command: String,
        target: Option<PathBuf>,
    ) -> Self {
        let key = serde_json::to_string(&location).unwrap_or_default();
        Self {
            id: sha256_hex(key.as_bytes())[..12].to_string(),
            location,
            source,
            name,
            command,
            target,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    Clean,
    /// The launched program no longer exists (often left behind after cleanup).
    Orphaned,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize)]
pub struct PersistenceFinding {
    pub entry: PersistenceEntry,
    pub status: FindingStatus,
    pub reasons: Vec<String>,
    pub detection: Option<String>,
}

/// Command fragments that legitimate autostart entries almost never contain.
const SUSPICIOUS_COMMAND_PATTERNS: &[(&str, &str)] = &[
    (" -enc", "encoded PowerShell command"),
    ("-encodedcommand", "encoded PowerShell command"),
    ("frombase64string", "decodes base64 at startup"),
    ("downloadstring", "downloads code at startup"),
    ("invoke-webrequest", "downloads content at startup"),
    ("-windowstyle hidden", "runs a hidden window"),
    ("-w hidden", "runs a hidden window"),
    ("mshta", "runs HTML application (mshta)"),
    ("javascript:", "runs inline JavaScript"),
    ("/i:http", "loads a remote scriptlet (regsvr32)"),
    ("http://", "references a URL"),
    ("https://", "references a URL"),
];

const SCRIPT_HOSTS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "cmd.exe",
];

const LAUNCHABLE_EXTENSIONS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".com", ".scr", ".ps1", ".vbs", ".js", ".dll", ".lnk",
];

/// Lists autostart entries for the current platform.
pub fn enumerate_persistence() -> Vec<PersistenceEntry> {
    let mut entries = Vec::new();
    collect_platform_entries(&mut entries);
    entries
}

/// Scans each entry's target and evaluates its command line.
pub fn assess(entries: Vec<PersistenceEntry>, engine: &ScanEngine) -> Vec<PersistenceFinding> {
    let mut worker = engine.worker();
    entries
        .into_iter()
        .map(|entry| assess_entry(entry, &mut worker))
        .collect()
}

fn assess_entry(entry: PersistenceEntry, worker: &mut ScanWorker<'_>) -> PersistenceFinding {
    let mut status = FindingStatus::Clean;
    let mut reasons = Vec::new();
    let mut detection = None;

    let command = entry.command.to_ascii_lowercase();
    for (pattern, reason) in SUSPICIOUS_COMMAND_PATTERNS {
        if command.contains(pattern) && !reasons.iter().any(|r| r == reason) {
            reasons.push(reason.to_string());
            status = status.max(FindingStatus::Suspicious);
        }
    }

    if let Some(target) = &entry.target {
        let host = target
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if SCRIPT_HOSTS.contains(&host.as_str()) {
            reasons.push(format!("launches through {host}"));
        }

        if target.is_file() {
            if is_temporary_location(target) {
                reasons.push("runs from a temporary folder".to_string());
                status = status.max(FindingStatus::Suspicious);
            }
            let report = worker.scan_file(target);
            match report.verdict {
                Verdict::Malicious => {
                    status = FindingStatus::Malicious;
                    detection = Some(report.detection_name());
                }
                Verdict::Suspicious => {
                    status = status.max(FindingStatus::Suspicious);
                    reasons.push(format!("target flagged as {}", report.detection_name()));
                    detection = Some(report.detection_name());
                }
                Verdict::Clean => {}
            }
        } else if target.is_absolute() {
            reasons.push("target file no longer exists".to_string());
            status = status.max(FindingStatus::Orphaned);
        }
    }

    PersistenceFinding {
        entry,
        status,
        reasons,
        detection,
    }
}

fn is_temporary_location(path: &Path) -> bool {
    let text = path
        .to_string_lossy()
        .to_ascii_lowercase()
        .replace('\\', "/");
    [
        "/appdata/local/temp/",
        "/windows/temp/",
        "/users/public/",
        "/tmp/",
        "/dev/shm/",
        "/var/tmp/",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

/// Best-effort extraction of the program a command line launches.
pub fn extract_target(command: &str) -> Option<PathBuf> {
    let expanded = expand_env_vars(command.trim());
    let command = expanded.trim();
    if command.is_empty() {
        return None;
    }
    if let Some(rest) = command.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(PathBuf::from(&rest[..end]));
    }
    // Unquoted paths may contain spaces: cut after the first launchable extension.
    // ASCII lowercasing keeps byte offsets identical, so indices map back onto `command`.
    let lower = command.to_ascii_lowercase();
    for extension in LAUNCHABLE_EXTENSIONS {
        if let Some(position) = lower.find(extension) {
            let end = position + extension.len();
            let rest = &lower[end..];
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with(',') {
                return Some(PathBuf::from(&command[..end]));
            }
        }
    }
    command.split_whitespace().next().map(PathBuf::from)
}

/// Expands `%VAR%` (Windows) and a leading `~/` (Unix).
fn expand_env_vars(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            output.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let name = &after[..end];
        match std::env::var(name) {
            Ok(value) if !name.is_empty() => output.push_str(&value),
            _ => {
                output.push('%');
                output.push_str(name);
                output.push('%');
            }
        }
        rest = &after[end + 1..];
    }
    output.push_str(rest);

    if let Some(stripped) = output.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(stripped).display().to_string();
        }
    }
    output
}

// ---------------------------------------------------------------------------
// Platform-specific enumeration
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn collect_platform_entries(entries: &mut Vec<PersistenceEntry>) {
    registry::collect_run_keys(entries);

    let mut folders: Vec<PathBuf> = crate::utils::config::windows_startup_folder()
        .into_iter()
        .collect();
    if let Some(program_data) = std::env::var_os("ProgramData") {
        folders.push(
            PathBuf::from(program_data)
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs")
                .join("StartUp"),
        );
    }
    for folder in folders {
        for path in files_in(&folder, None) {
            let name = file_name(&path);
            if name.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            entries.push(PersistenceEntry::new(
                PersistenceLocation::File { path: path.clone() },
                folder.display().to_string(),
                name,
                path.display().to_string(),
                Some(path),
            ));
        }
    }
}

#[cfg(target_os = "linux")]
fn collect_platform_entries(entries: &mut Vec<PersistenceEntry>) {
    let mut autostart_dirs = vec![PathBuf::from("/etc/xdg/autostart")];
    let mut systemd_dirs = Vec::new();
    if let Some(config) = dirs::config_dir() {
        autostart_dirs.insert(0, config.join("autostart"));
        systemd_dirs.push(config.join("systemd").join("user"));
    }
    for dir in autostart_dirs {
        for path in files_in(&dir, Some("desktop")) {
            push_key_value_entry(entries, &dir, &path, "Exec");
        }
    }
    for dir in systemd_dirs {
        for path in files_in(&dir, Some("service")) {
            push_key_value_entry(entries, &dir, &path, "ExecStart");
        }
    }
}

#[cfg(target_os = "macos")]
fn collect_platform_entries(entries: &mut Vec<PersistenceEntry>) {
    let mut dirs_to_check = vec![
        PathBuf::from("/Library/LaunchAgents"),
        PathBuf::from("/Library/LaunchDaemons"),
    ];
    if let Some(home) = dirs::home_dir() {
        dirs_to_check.insert(0, home.join("Library").join("LaunchAgents"));
    }
    for dir in dirs_to_check {
        for path in files_in(&dir, Some("plist")) {
            let content = fs::read_to_string(&path).unwrap_or_default();
            let command = plist_program(&content).unwrap_or_default();
            let target = (!command.is_empty()).then(|| PathBuf::from(&command));
            entries.push(PersistenceEntry::new(
                PersistenceLocation::File { path: path.clone() },
                dir.display().to_string(),
                file_name(&path),
                command,
                target,
            ));
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn collect_platform_entries(_entries: &mut Vec<PersistenceEntry>) {}

/// Regular files in `dir` (non-recursive), optionally filtered by extension.
#[cfg_attr(
    not(any(windows, target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
fn files_in(dir: &Path, extension: Option<&str>) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|path| path.is_file())
        .filter(|path| match extension {
            Some(ext) => path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case(ext)),
            None => true,
        })
        .collect();
    files.sort();
    files
}

#[cfg_attr(
    not(any(windows, target_os = "linux", target_os = "macos")),
    allow(dead_code)
)]
fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn push_key_value_entry(entries: &mut Vec<PersistenceEntry>, dir: &Path, path: &Path, key: &str) {
    let content = fs::read_to_string(path).unwrap_or_default();
    let prefix = format!("{key}=");
    let command = content
        .lines()
        .find_map(|line| line.trim().strip_prefix(prefix.as_str()))
        .unwrap_or_default()
        .to_string();
    let target = extract_target(&command);
    entries.push(PersistenceEntry::new(
        PersistenceLocation::File {
            path: path.to_path_buf(),
        },
        dir.display().to_string(),
        file_name(path),
        command,
        target,
    ));
}

/// Extracts the program from an XML plist (`Program`, or the first `ProgramArguments` string).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn plist_program(content: &str) -> Option<String> {
    for key in ["<key>Program</key>", "<key>ProgramArguments</key>"] {
        if let Some(position) = content.find(key) {
            let after = &content[position + key.len()..];
            let start = after.find("<string>")? + "<string>".len();
            let end = after[start..].find("</string>")?;
            return Some(after[start..start + end].trim().to_string());
        }
    }
    None
}

#[cfg(windows)]
mod registry {
    use super::{PersistenceEntry, PersistenceLocation};
    use anyhow::{bail, Context, Result};
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE};
    use winreg::RegKey;

    const RUN_KEYS: &[(&str, &str)] = &[
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (
            "HKLM",
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        ),
    ];

    fn hive(name: &str) -> Result<RegKey> {
        match name {
            "HKCU" => Ok(RegKey::predef(HKEY_CURRENT_USER)),
            "HKLM" => Ok(RegKey::predef(HKEY_LOCAL_MACHINE)),
            other => bail!("unsupported registry hive {other}"),
        }
    }

    pub fn collect_run_keys(entries: &mut Vec<PersistenceEntry>) {
        for (hive_name, key_path) in RUN_KEYS {
            let Ok(root) = hive(hive_name) else { continue };
            let Ok(key) = root.open_subkey_with_flags(key_path, KEY_READ) else {
                continue;
            };
            for (value_name, _) in key.enum_values().filter_map(|value| value.ok()) {
                let Ok(command) = key.get_value::<String, _>(&value_name) else {
                    continue;
                };
                let target = super::extract_target(&command);
                entries.push(PersistenceEntry::new(
                    PersistenceLocation::RegistryValue {
                        hive: hive_name.to_string(),
                        key: key_path.to_string(),
                        value_name: value_name.clone(),
                    },
                    format!(r"{hive_name}\{key_path}"),
                    value_name,
                    command,
                    target,
                ));
            }
        }
    }

    pub fn read_value(hive_name: &str, key_path: &str, value_name: &str) -> Result<String> {
        let key = hive(hive_name)?
            .open_subkey_with_flags(key_path, KEY_READ)
            .with_context(|| format!(r"cannot open {hive_name}\{key_path}"))?;
        Ok(key.get_value::<String, _>(value_name)?)
    }

    pub fn delete_value(hive_name: &str, key_path: &str, value_name: &str) -> Result<()> {
        let key = hive(hive_name)?
            .open_subkey_with_flags(key_path, KEY_SET_VALUE)
            .with_context(|| {
                format!(
                    r"cannot modify {hive_name}\{key_path} (administrator rights may be required)"
                )
            })?;
        key.delete_value(value_name)?;
        Ok(())
    }

    pub fn write_value(
        hive_name: &str,
        key_path: &str,
        value_name: &str,
        data: &str,
    ) -> Result<()> {
        let key = hive(hive_name)?
            .open_subkey_with_flags(key_path, KEY_SET_VALUE)
            .with_context(|| format!(r"cannot modify {hive_name}\{key_path}"))?;
        key.set_value(value_name, &data.to_string())?;
        Ok(())
    }
}

#[cfg(windows)]
use registry::{
    delete_value as registry_delete, read_value as registry_read, write_value as registry_write,
};

#[cfg(not(windows))]
fn registry_read(_hive: &str, _key: &str, _value: &str) -> Result<String> {
    bail!("registry repair is only available on Windows")
}
#[cfg(not(windows))]
fn registry_delete(_hive: &str, _key: &str, _value: &str) -> Result<()> {
    bail!("registry repair is only available on Windows")
}
#[cfg(not(windows))]
fn registry_write(_hive: &str, _key: &str, _value: &str, _data: &str) -> Result<()> {
    bail!("registry repair is only available on Windows")
}

// ---------------------------------------------------------------------------
// Removal with undo
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairBackup {
    pub id: String,
    pub created_at: String,
    pub description: String,
    pub location: PersistenceLocation,
    /// Original registry value data (registry entries).
    pub registry_data: Option<String>,
    /// Quarantine item holding the removed file (file entries).
    pub quarantine_id: Option<String>,
}

/// Removes an autostart entry. A backup record is written *before* anything is changed.
pub fn remove_entry(
    entry: &PersistenceEntry,
    backup_dir: &Path,
    vault: &QuarantineVault,
) -> Result<RepairBackup> {
    fs::create_dir_all(backup_dir)?;
    let mut backup = RepairBackup {
        id: Utc::now().format("%Y%m%d%H%M%S%3f").to_string(),
        created_at: Utc::now().to_rfc3339(),
        description: format!("{} -> {}", entry.source, entry.name),
        location: entry.location.clone(),
        registry_data: None,
        quarantine_id: None,
    };

    match &entry.location {
        PersistenceLocation::RegistryValue {
            hive,
            key,
            value_name,
        } => {
            backup.registry_data = Some(registry_read(hive, key, value_name)?);
            write_backup_record(backup_dir, &backup)?;
            registry_delete(hive, key, value_name)?;
        }
        PersistenceLocation::File { path } => {
            let item = vault.quarantine(path, &format!("Persistence entry: {}", entry.name))?;
            backup.quarantine_id = Some(item.id);
            write_backup_record(backup_dir, &backup)?;
        }
    }
    tracing::info!(
        "removed persistence entry {} (backup {})",
        backup.description,
        backup.id
    );
    Ok(backup)
}

/// Reverts a removal made by [`remove_entry`].
pub fn undo_removal(backup_id: &str, backup_dir: &Path, vault: &QuarantineVault) -> Result<()> {
    if backup_id.is_empty() || !backup_id.chars().all(|c| c.is_ascii_digit()) {
        bail!("invalid backup id: {backup_id}");
    }
    let record_path = backup_dir.join(format!("{backup_id}.json"));
    let backup: RepairBackup = serde_json::from_str(
        &fs::read_to_string(&record_path)
            .with_context(|| format!("no repair backup with id {backup_id}"))?,
    )?;

    match (
        &backup.location,
        &backup.registry_data,
        &backup.quarantine_id,
    ) {
        (
            PersistenceLocation::RegistryValue {
                hive,
                key,
                value_name,
            },
            Some(data),
            _,
        ) => registry_write(hive, key, value_name, data)?,
        (PersistenceLocation::File { .. }, _, Some(quarantine_id)) => {
            vault.restore(quarantine_id, None, false)?;
        }
        _ => bail!("backup {backup_id} is incomplete and cannot be undone"),
    }
    fs::remove_file(&record_path)?;
    Ok(())
}

pub fn list_backups(backup_dir: &Path) -> Vec<RepairBackup> {
    let Ok(entries) = fs::read_dir(backup_dir) else {
        return Vec::new();
    };
    let mut backups: Vec<RepairBackup> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.path().extension().is_some_and(|e| e == "json"))
        .filter_map(|entry| fs::read_to_string(entry.path()).ok())
        .filter_map(|text| serde_json::from_str(&text).ok())
        .collect();
    backups.sort_by(|a, b| b.id.cmp(&a.id));
    backups
}

fn write_backup_record(backup_dir: &Path, backup: &RepairBackup) -> Result<()> {
    let path = backup_dir.join(format!("{}.json", backup.id));
    fs::write(&path, serde_json::to_vec_pretty(backup)?)
        .with_context(|| format!("failed to write repair backup {}", path.display()))
}

// ---------------------------------------------------------------------------
// Hosts file
// ---------------------------------------------------------------------------

/// Domains malware redirects to block security updates or phish users.
const PROTECTED_DOMAINS: &[&str] = &[
    "windowsupdate.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "wdcp.microsoft.com",
    "wdcpalt.microsoft.com",
    "definitionupdates.microsoft.com",
    "smartscreen.microsoft.com",
    "github.com",
    "githubusercontent.com",
    "virustotal.com",
    "abuse.ch",
    "clamav.net",
    "malwarebytes.com",
    "kaspersky.com",
    "eset.com",
    "bitdefender.com",
    "avast.com",
    "avg.com",
    "sophos.com",
    "mcafee.com",
    "norton.com",
    "f-secure.com",
    "trendmicro.com",
    "google.com",
    "bing.com",
];

#[derive(Debug, Clone, Serialize)]
pub struct HostsFinding {
    pub line_number: usize,
    pub line: String,
    pub address: String,
    pub domain: String,
}

pub fn hosts_file_path() -> PathBuf {
    if cfg!(windows) {
        let root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        root.join("System32")
            .join("drivers")
            .join("etc")
            .join("hosts")
    } else {
        PathBuf::from("/etc/hosts")
    }
}

fn is_protected_domain(domain: &str) -> bool {
    PROTECTED_DOMAINS
        .iter()
        .any(|protected| domain == *protected || domain.ends_with(&format!(".{protected}")))
}

/// Finds hosts entries that redirect protected domains.
pub fn find_hosts_tampering(content: &str) -> Vec<HostsFinding> {
    let mut findings = Vec::new();
    for (index, raw_line) in content.split('\n').enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        let mut fields = line.split_whitespace();
        let Some(address) = fields.next() else {
            continue;
        };
        for domain in fields {
            let domain = domain.to_ascii_lowercase();
            if is_protected_domain(&domain) {
                findings.push(HostsFinding {
                    line_number: index + 1,
                    line: raw_line.trim_end().to_string(),
                    address: address.to_string(),
                    domain,
                });
            }
        }
    }
    findings
}

pub fn check_hosts_file() -> Result<Vec<HostsFinding>> {
    let path = hosts_file_path();
    let content =
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(find_hosts_tampering(&content))
}

/// Comments out tampered lines after saving a backup copy. Returns the number of lines disabled.
pub fn repair_hosts_file(backup_dir: &Path) -> Result<usize> {
    let path = hosts_file_path();
    let content =
        fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))?;
    let findings = find_hosts_tampering(&content);
    if findings.is_empty() {
        return Ok(0);
    }

    fs::create_dir_all(backup_dir)?;
    let backup = backup_dir.join(format!("hosts-{}.bak", Utc::now().format("%Y%m%d%H%M%S")));
    fs::write(&backup, &content)?;

    let flagged: Vec<usize> = findings.iter().map(|f| f.line_number).collect();
    let repaired: Vec<String> = content
        .split('\n')
        .enumerate()
        .map(|(index, line)| {
            if flagged.contains(&(index + 1)) {
                format!("# disabled by OpenAV: {line}")
            } else {
                line.to_string()
            }
        })
        .collect();
    fs::write(&path, repaired.join("\n")).with_context(|| {
        format!(
            "cannot write {} (administrator/root rights are required); backup saved at {}",
            path.display(),
            backup.display()
        )
    })?;

    let mut lines = flagged;
    lines.dedup();
    Ok(lines.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_targets_from_commands() {
        assert_eq!(
            extract_target(r#""C:\Program Files\App\app.exe" --minimized"#),
            Some(PathBuf::from(r"C:\Program Files\App\app.exe"))
        );
        assert_eq!(
            extract_target(r"C:\Program Files\App\app.exe /background"),
            Some(PathBuf::from(r"C:\Program Files\App\app.exe"))
        );
        assert_eq!(
            extract_target("/usr/bin/syncthing serve"),
            Some(PathBuf::from("/usr/bin/syncthing"))
        );
        assert_eq!(extract_target("   "), None);
    }

    #[test]
    fn flags_hosts_redirects_of_security_domains() {
        let content =
            "127.0.0.1 localhost\n0.0.0.0 www.virustotal.com # blocked\n10.0.0.5 intranet.local\n";
        let findings = find_hosts_tampering(content);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line_number, 2);
        assert_eq!(findings[0].domain, "www.virustotal.com");
    }

    #[test]
    fn extracts_plist_program() {
        let plist =
            "<dict><key>ProgramArguments</key><array><string>/tmp/x</string></array></dict>";
        assert_eq!(plist_program(plist).as_deref(), Some("/tmp/x"));
    }
}
