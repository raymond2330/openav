//! Process behavior monitor.
//!
//! Polls the process list once per [`POLL_INTERVAL`]. Each newly seen process is:
//! 1. checked against command-line rules (ransomware preparation, defense evasion, ...)
//! 2. checked against parent/child rules (Office applications spawning shells)
//! 3. flagged if it runs from a temporary folder
//! 4. on-execute scanned with the full scan engine (results cached per file), together
//!    with the script it runs when it is a script host (`wscript x.vbs`, `cmd /c x.bat`,
//!    `powershell -File x.ps1`), which is how USB worms usually start
//!
//! Termination is controlled by [`BlockPolicy`]: a process whose program or script the
//! engine identifies as malicious is stopped unless the user chose "report only" for
//! malicious files; processes matching high/critical behavior rules are stopped only with
//! behavior blocking on (behavior rules alone are more prone to false positives).

use anyhow::Result;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

use super::{AlertCallback, BehaviorAlert};
use crate::core::database::Database;
use crate::scanner::engine::ScanEngine;
use crate::scanner::verdict::{Severity, Verdict};

pub const POLL_INTERVAL: Duration = Duration::from_millis(1000);

/// Processes that must never be terminated, whatever they do.
const PROTECTED_PROCESSES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "explorer.exe",
    "init",
    "systemd",
    "launchd",
    "kernel_task",
];

const OFFICE_APPS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "mspub.exe",
    "onenote.exe",
    "visio.exe",
];

const SHELLS_AND_LOLBINS: &[&str] = &[
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msbuild.exe",
];

/// Programs that run a script file given on their command line.
const SCRIPT_HOSTS: &[&str] = &[
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
];

const SCRIPT_EXTENSIONS: &[&str] = &[
    "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "ps1", "bat", "cmd",
];

/// Rules that mean the engine identified the program or script as malware (see
/// [`BlockPolicy::known_threats`]).
const CONFIRMED_THREAT_RULES: &[&str] = &["malicious-executable", "malicious-script"];

/// A process as seen by the rules (names lowercase).
#[derive(Debug, Clone)]
pub struct ProcessSnapshot {
    pub pid: u32,
    pub parent_pid: Option<u32>,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub command_line: String,
    /// Command-line arguments, including the program itself as the first one.
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHit {
    pub rule: &'static str,
    pub severity: Severity,
    pub description: String,
}

struct CommandRule {
    id: &'static str,
    severity: Severity,
    description: &'static str,
    /// Matches if all fragments of any group appear in the lowercase command line.
    groups: &'static [&'static [&'static str]],
}

const COMMAND_RULES: &[CommandRule] = &[
    CommandRule {
        id: "shadow-copy-deletion",
        severity: Severity::Critical,
        description: "deletes Volume Shadow Copies (typical ransomware preparation)",
        groups: &[
            &["vssadmin", "delete", "shadows"],
            &["wmic", "shadowcopy", "delete"],
            &["win32_shadowcopy", "delete"],
        ],
    },
    CommandRule {
        id: "recovery-disabled",
        severity: Severity::High,
        description: "disables Windows recovery or deletes the backup catalog",
        groups: &[
            &["bcdedit", "recoveryenabled", "no"],
            &["bcdedit", "bootstatuspolicy", "ignoreallfailures"],
            &["wbadmin", "delete", "catalog"],
        ],
    },
    CommandRule {
        id: "defender-tampering",
        severity: Severity::High,
        description: "disables or weakens Microsoft Defender",
        groups: &[
            &["set-mppreference", "disablerealtimemonitoring"],
            &["set-mppreference", "disableioavprotection"],
            &["add-mppreference", "exclusionpath"],
        ],
    },
    CommandRule {
        id: "event-log-clearing",
        severity: Severity::High,
        description: "clears Windows event logs to hide activity",
        groups: &[&["wevtutil", " cl "], &["clear-eventlog"]],
    },
    CommandRule {
        id: "remote-script-execution",
        severity: Severity::High,
        description: "uses a system binary to run remote code",
        groups: &[
            &["mshta", "http"],
            &["regsvr32", "/i:http"],
            &["rundll32", "javascript:"],
            &["certutil", "-urlcache"],
        ],
    },
    CommandRule {
        id: "firewall-disabled",
        severity: Severity::Medium,
        description: "turns off the Windows firewall",
        groups: &[
            &["netsh", "advfirewall", "state off"],
            &["netsh", "firewall", "disable"],
        ],
    },
    CommandRule {
        id: "encoded-powershell",
        severity: Severity::Medium,
        description: "runs an encoded PowerShell command",
        groups: &[
            &["powershell", " -enc"],
            &["powershell", "-encodedcommand"],
            &["pwsh", " -enc"],
        ],
    },
    CommandRule {
        id: "download-cradle",
        severity: Severity::Medium,
        description: "downloads and runs code in one command",
        groups: &[
            &["downloadstring", "iex"],
            &["downloadstring", "invoke-expression"],
            &["invoke-webrequest", "iex"],
            &["bitsadmin", "/transfer"],
            &["curl ", "| sh"],
            &["wget ", "| sh"],
        ],
    },
];

/// Applies the static behavior rules to one process (pure function, unit-tested).
pub fn evaluate(process: &ProcessSnapshot, parent: Option<&ProcessSnapshot>) -> Vec<RuleHit> {
    let mut hits = Vec::new();
    let command = format!(" {} ", process.command_line.to_lowercase());

    for rule in COMMAND_RULES {
        let matched = rule
            .groups
            .iter()
            .any(|group| group.iter().all(|fragment| command.contains(fragment)));
        if matched {
            hits.push(RuleHit {
                rule: rule.id,
                severity: rule.severity,
                description: rule.description.to_string(),
            });
        }
    }

    if let Some(parent) = parent {
        if OFFICE_APPS.contains(&parent.name.as_str())
            && SHELLS_AND_LOLBINS.contains(&process.name.as_str())
        {
            hits.push(RuleHit {
                rule: "office-spawned-shell",
                severity: Severity::High,
                description: format!(
                    "{} started {} (typical of malicious macros)",
                    parent.name, process.name
                ),
            });
        }
    }

    if let Some(exe) = &process.exe {
        if is_temporary_location(exe) {
            hits.push(RuleHit {
                rule: "execution-from-temp",
                severity: Severity::Low,
                description: "program runs from a temporary folder".to_string(),
            });
        }
    }
    hits
}

/// Script files a script host was asked to run, resolved against its working folder.
/// `cmd /c start x.vbs&start explorer Photos` yields `x.vbs`. Only candidates: callers
/// check that the files exist.
pub fn script_targets(process: &ProcessSnapshot) -> Vec<PathBuf> {
    if !SCRIPT_HOSTS.contains(&process.name.as_str()) {
        return Vec::new();
    }
    let mut targets: Vec<PathBuf> = Vec::new();
    for arg in process.args.iter().skip(1) {
        for token in arg.split(['&', '|']) {
            let token = token.trim().trim_matches(['"', '\'', '(', ')']);
            let has_script_extension = Path::new(token)
                .extension()
                .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
                .is_some_and(|ext| SCRIPT_EXTENSIONS.contains(&ext.as_str()));
            if !has_script_extension || token.contains("://") {
                continue;
            }
            let path = PathBuf::from(token);
            let resolved = match &process.cwd {
                Some(cwd) if path.is_relative() => cwd.join(path),
                _ => path,
            };
            if !targets.contains(&resolved) {
                targets.push(resolved);
            }
        }
    }
    targets
}

fn is_temporary_location(path: &Path) -> bool {
    let text = path.to_string_lossy().to_lowercase().replace('\\', "/");
    [
        "/appdata/local/temp/",
        "/windows/temp/",
        "/tmp/",
        "/dev/shm/",
        "/var/tmp/",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

/// Which processes the monitor terminates instead of only reporting.
#[derive(Debug, Clone, Copy)]
pub struct BlockPolicy {
    /// Processes running a program or script the engine identifies as malicious.
    pub known_threats: bool,
    /// Processes matching a high or critical behavior rule.
    pub behavior: bool,
}

pub struct ProcessMonitor {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl ProcessMonitor {
    /// Starts monitoring in a background thread. `engine` enables on-execute scanning.
    pub fn start(
        engine: Option<Arc<ScanEngine>>,
        db: Option<Arc<Database>>,
        block: BlockPolicy,
        on_alert: AlertCallback,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = thread::Builder::new()
            .name("openav-behavior".to_string())
            .spawn(move || {
                let mut state = MonitorState {
                    engine,
                    db,
                    block,
                    on_alert,
                    scan_cache: HashMap::new(),
                };
                state.run(&stop_flag);
            })?;
        Ok(Self {
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for ProcessMonitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct MonitorState {
    engine: Option<Arc<ScanEngine>>,
    db: Option<Arc<Database>>,
    block: BlockPolicy,
    on_alert: AlertCallback,
    /// Executable -> (modified time, verdict, detection name), so each binary is scanned once.
    scan_cache: HashMap<PathBuf, (Option<SystemTime>, Verdict, String)>,
}

impl MonitorState {
    fn run(&mut self, stop: &AtomicBool) {
        let mut system = System::new();
        let refresh = ProcessRefreshKind::everything()
            .without_cpu()
            .without_disk_usage()
            .without_environ();
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

        // Processes running before protection started are the baseline (scanned on demand instead).
        let mut seen: HashSet<u32> = system.processes().keys().map(|pid| pid.as_u32()).collect();
        let own_pid = std::process::id();

        while !stop.load(Ordering::Relaxed) {
            sleep_unless_stopped(POLL_INTERVAL, stop);
            system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);

            let snapshots: HashMap<u32, ProcessSnapshot> = system
                .processes()
                .values()
                .map(|process| {
                    let snapshot = snapshot_of(process);
                    (snapshot.pid, snapshot)
                })
                .collect();

            for (pid, process) in &snapshots {
                if !seen.insert(*pid) || *pid == own_pid {
                    continue;
                }
                let parent = process.parent_pid.and_then(|ppid| snapshots.get(&ppid));
                let mut hits = evaluate(process, parent);
                hits.extend(self.scan_launched_files(process));
                for hit in hits {
                    self.raise(&system, process, hit);
                }
            }
            seen.retain(|pid| snapshots.contains_key(pid));
        }
    }

    /// On-execute scan of the program and, for script hosts, of the script it runs.
    fn scan_launched_files(&mut self, process: &ProcessSnapshot) -> Vec<RuleHit> {
        let mut hits = Vec::new();
        if let Some(exe) = process.exe.clone() {
            hits.extend(self.scan_one(&exe, false));
        }
        for script in script_targets(process) {
            if script.is_file() {
                hits.extend(self.scan_one(&script, true));
            }
        }
        hits
    }

    fn scan_one(&mut self, path: &Path, is_script: bool) -> Option<RuleHit> {
        let engine = self.engine.as_ref()?;
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();

        let cached = self
            .scan_cache
            .get(path)
            .filter(|(time, _, _)| *time == modified);
        let (verdict, name) = match cached {
            Some((_, verdict, name)) => (*verdict, name.clone()),
            None => {
                let report = engine.scan_file(path);
                let entry = (report.verdict, report.detection_name());
                self.scan_cache
                    .insert(path.to_path_buf(), (modified, entry.0, entry.1.clone()));
                entry
            }
        };

        let what = if is_script { "script" } else { "program" };
        match verdict {
            Verdict::Malicious => Some(RuleHit {
                rule: if is_script {
                    "malicious-script"
                } else {
                    "malicious-executable"
                },
                severity: Severity::Critical,
                description: format!("ran a known threat ({what} {}): {name}", path.display()),
            }),
            Verdict::Suspicious => Some(RuleHit {
                rule: if is_script {
                    "suspicious-script"
                } else {
                    "suspicious-executable"
                },
                severity: Severity::Medium,
                description: format!("ran a suspicious {what} ({}): {name}", path.display()),
            }),
            Verdict::Clean => None,
        }
    }

    fn raise(&self, system: &System, process: &ProcessSnapshot, hit: RuleHit) {
        let stop_process = if CONFIRMED_THREAT_RULES.contains(&hit.rule) {
            self.block.known_threats
        } else {
            self.block.behavior && hit.severity >= Severity::High
        };
        let action = if stop_process {
            terminate(system, process)
        } else {
            "alerted".to_string()
        };
        let alert = BehaviorAlert {
            pid: Some(process.pid),
            process_name: process.name.clone(),
            exe: process.exe.as_ref().map(|p| p.display().to_string()),
            command_line: process.command_line.clone(),
            rule: hit.rule.to_string(),
            severity: hit.severity,
            description: hit.description,
            action,
            detected_at: Utc::now().to_rfc3339(),
        };
        tracing::warn!(
            "behavior alert [{}] {} (pid {}): {}",
            alert.rule,
            alert.process_name,
            process.pid,
            alert.description
        );
        if let Some(db) = &self.db {
            if let Err(err) = db.record_behavior_alert(&alert) {
                tracing::warn!("failed to record behavior alert: {err:#}");
            }
        }
        (self.on_alert)(&alert);
    }
}

fn terminate(system: &System, process: &ProcessSnapshot) -> String {
    if PROTECTED_PROCESSES.contains(&process.name.as_str()) {
        return "alerted (protected system process)".to_string();
    }
    match system.process(Pid::from_u32(process.pid)) {
        Some(handle) if handle.kill() => "terminated".to_string(),
        Some(_) => "termination failed (insufficient rights?)".to_string(),
        None => "process already exited".to_string(),
    }
}

fn snapshot_of(process: &sysinfo::Process) -> ProcessSnapshot {
    let args: Vec<String> = process
        .cmd()
        .iter()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    ProcessSnapshot {
        pid: process.pid().as_u32(),
        parent_pid: process.parent().map(|pid| pid.as_u32()),
        name: process.name().to_string_lossy().to_lowercase(),
        exe: process.exe().map(Path::to_path_buf),
        command_line: args.join(" "),
        args,
        cwd: process.cwd().map(Path::to_path_buf),
    }
}

fn sleep_unless_stopped(duration: Duration, stop: &AtomicBool) {
    let step = Duration::from_millis(100);
    let mut slept = Duration::ZERO;
    while slept < duration && !stop.load(Ordering::Relaxed) {
        thread::sleep(step);
        slept += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(name: &str, command_line: &str) -> ProcessSnapshot {
        ProcessSnapshot {
            pid: 100,
            parent_pid: Some(1),
            name: name.to_string(),
            exe: None,
            command_line: command_line.to_string(),
            args: command_line.split(' ').map(str::to_string).collect(),
            cwd: None,
        }
    }

    #[test]
    fn finds_scripts_started_by_script_hosts() {
        let mut worm = process(
            "cmd.exe",
            "cmd.exe /c start helper.vbs&start explorer Photos&exit",
        );
        worm.cwd = Some(PathBuf::from("E:\\"));
        assert_eq!(
            script_targets(&worm),
            [PathBuf::from("E:\\").join("helper.vbs")]
        );

        let mut wscript = process("wscript.exe", "wscript.exe //B \"E:\\run.js\"");
        wscript.args = vec!["wscript.exe".into(), "//B".into(), "E:\\run.js".into()];
        assert_eq!(script_targets(&wscript), [PathBuf::from("E:\\run.js")]);

        let powershell = process(
            "powershell.exe",
            "powershell.exe -File C:\\tools\\setup.ps1",
        );
        assert_eq!(
            script_targets(&powershell),
            [PathBuf::from("C:\\tools\\setup.ps1")]
        );
    }

    #[test]
    fn ignores_non_script_hosts_and_urls() {
        assert!(script_targets(&process("notepad.exe", "notepad.exe notes.vbs")).is_empty());
        assert!(
            script_targets(&process("mshta.exe", "mshta.exe http://example.com/a.hta")).is_empty()
        );
        assert!(script_targets(&process("cmd.exe", "cmd.exe /c dir")).is_empty());
    }

    #[test]
    fn detects_shadow_copy_deletion() {
        // Split so this source file does not itself match the shadow-copy YARA rule.
        let command_line = ["vssadmin.exe Delete Shadows", " /All /Quiet"].concat();
        let hits = evaluate(&process("vssadmin.exe", &command_line), None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "shadow-copy-deletion");
        assert_eq!(hits[0].severity, Severity::Critical);
    }

    #[test]
    fn detects_office_spawning_powershell() {
        let parent = process("winword.exe", "WINWORD.EXE /n report.docm");
        let hits = evaluate(
            &process("powershell.exe", "powershell.exe -nop"),
            Some(&parent),
        );
        assert!(hits.iter().any(|h| h.rule == "office-spawned-shell"));
    }

    #[test]
    fn ordinary_commands_are_clean() {
        let hits = evaluate(&process("notepad.exe", "notepad.exe C:\\notes.txt"), None);
        assert!(hits.is_empty());
        let hits = evaluate(&process("vssadmin.exe", "vssadmin list shadows"), None);
        assert!(hits.is_empty());
    }
}
