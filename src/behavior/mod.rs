//! Behavioral monitoring: watches what programs *do*, catching threats that look
//! harmless on disk.
//!
//! * [`process_monitor`] — new processes are checked against command-line and
//!   parent/child rules (e.g. Word spawning PowerShell, shadow-copy deletion), and
//!   their executables are scanned on launch. Optionally terminates offenders.
//! * [`ransomware_guard`] — detects bursts of high-entropy file rewrites or mass
//!   renames in protected folders.
//!
//! Both run in user mode by polling/watching. Kernel-level telemetry (ETW on
//! Windows, eBPF/fanotify on Linux, Endpoint Security on macOS) would see every
//! event including very short-lived processes; that is on the roadmap.

pub mod process_monitor;
pub mod ransomware_guard;

use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::scanner::verdict::Severity;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorAlert {
    pub pid: Option<u32>,
    pub process_name: String,
    pub exe: Option<String>,
    pub command_line: String,
    /// Stable rule identifier, e.g. `shadow-copy-deletion`.
    pub rule: String,
    pub severity: Severity,
    pub description: String,
    /// "alerted", "terminated", "termination failed", ...
    pub action: String,
    pub detected_at: String,
}

pub type AlertCallback = Arc<dyn Fn(&BehaviorAlert) + Send + Sync>;
