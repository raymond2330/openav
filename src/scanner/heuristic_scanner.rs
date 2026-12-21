//! Static heuristics: score-based detection of suspicious traits that signatures miss
//! (packing, injection imports, masquerading names, obfuscated scripts, ...).
//!
//! Each indicator adds points; the total decides whether and how severely to report:
//! * `< 40`  — clean
//! * `40-74` — low severity  (suspicious, report only)
//! * `>= 75` — medium severity (suspicious, report only)
//! * `>= 100` *and* at least one critical indicator — high severity (malicious)
//!
//! Heuristics alone only reach "malicious" through critical indicators (for example a
//! script deleting shadow copies), so packed-but-legitimate software is reported, not
//! quarantined.
//!
//! Indicators come in two kinds:
//! * **anomalies** — things well-built software rarely does (packed sections, entry point
//!   outside code, disguised file names, obfuscated scripts);
//! * **capabilities** — imported APIs that malware *and* legitimate software use
//!   (browsers, debuggers, anti-cheat and game launchers import the remote-memory APIs).
//!
//! Capabilities alone are capped below the report threshold; they only add up fully once
//! the file also shows meaningful anomalies. This keeps signed, well-formed programs such
//! as web browsers from being flagged just for what they import.

use memchr::memmem;

use crate::core::file_analyzer::{
    FileAnalysis, FileKind, PeSummary, DOCUMENT_EXTENSIONS, EXECUTABLE_EXTENSIONS,
};
use crate::scanner::indicators::{
    count_present, has_any, is_packer_section, ANTI_DEBUG_APIS, CRYPTO_APIS, FILE_ENUMERATION_APIS,
    HOLLOWING_UNMAP_APIS, KEYBOARD_HOOK_APIS, KEY_STATE_APIS, REMOTE_ALLOC_APIS, REMOTE_EXEC_APIS,
    REMOTE_WRITE_APIS,
};
use crate::scanner::verdict::{Detection, DetectionEngine, Severity};

pub const REPORT_THRESHOLD: u32 = 40;
const MEDIUM_THRESHOLD: u32 = 75;
const HIGH_THRESHOLD: u32 = 100;
const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
const HIGH_ENTROPY: f64 = 7.2;
/// Most points capability indicators can contribute when the file shows no real anomaly.
/// Together with any anomaly score below [`ANOMALY_UNLOCK`] this stays under
/// [`REPORT_THRESHOLD`] (19 + 20 < 40).
const CAPABILITY_ONLY_CAP: u32 = 20;
/// Anomaly points needed before capability indicators count in full. A single weak
/// anomaly (writable+executable section, entry point in the last section) does not qualify; packing
/// signs (high-entropy code, entry point outside code) do.
const ANOMALY_UNLOCK: u32 = 20;
/// Fragments of one script-rule group must all occur within this many bytes of each
/// other ("in the same command"), so unrelated tokens in large bundles do not combine.
const SCRIPT_PROXIMITY: usize = 512;
/// Base64 runs at least this long are reported (data: URIs excluded).
const LONG_BASE64_RUN: usize = 1000;

#[derive(Default)]
struct Evidence {
    anomaly_score: u32,
    capability_score: u32,
    reasons: Vec<String>,
    /// Category of the strongest single indicator (used in the detection name).
    top_category: Option<(&'static str, u32)>,
    critical: bool,
}

impl Evidence {
    /// Records an anomaly: something well-built legitimate software rarely does.
    fn add(&mut self, points: u32, category: &'static str, reason: impl Into<String>) {
        self.anomaly_score += points;
        self.record(points, category, reason.into());
    }

    fn add_critical(&mut self, points: u32, category: &'static str, reason: impl Into<String>) {
        self.critical = true;
        self.add(points, category, reason);
    }

    /// Records a capability: an API combination malware uses but legitimate software may too.
    fn add_capability(&mut self, points: u32, category: &'static str, reason: impl Into<String>) {
        self.capability_score += points;
        self.record(points, category, reason.into());
    }

    fn record(&mut self, points: u32, category: &'static str, reason: String) {
        self.reasons.push(format!("{reason} (+{points})"));
        if self.top_category.is_none_or(|(_, best)| points > best) {
            self.top_category = Some((category, points));
        }
    }

    fn capabilities_unlocked(&self) -> bool {
        self.anomaly_score >= ANOMALY_UNLOCK
    }

    fn total(&self) -> u32 {
        let capability = if self.capabilities_unlocked() {
            self.capability_score
        } else {
            self.capability_score.min(CAPABILITY_ONLY_CAP)
        };
        self.anomaly_score + capability
    }
}

/// Evaluates all heuristics; returns a detection when the score reaches the report threshold.
pub fn evaluate(analysis: &FileAnalysis, data: &[u8]) -> Option<Detection> {
    let mut evidence = Evidence::default();

    check_file_name(analysis, data, &mut evidence);
    if let Some(pe) = &analysis.pe {
        check_pe(pe, analysis, &mut evidence);
    }
    match analysis.kind {
        FileKind::Script => check_script(data, &mut evidence),
        FileKind::OfficeOle => check_office_macros(data, &mut evidence),
        _ => {}
    }

    let score = evidence.total();
    if score < REPORT_THRESHOLD {
        return None;
    }
    let severity = if score >= HIGH_THRESHOLD && evidence.critical {
        Severity::High
    } else if score >= MEDIUM_THRESHOLD {
        Severity::Medium
    } else {
        Severity::Low
    };
    let category = evidence.top_category.map_or("Generic", |(c, _)| c);
    Some(Detection {
        engine: DetectionEngine::Heuristic,
        name: format!("Heuristic.{}.{}", kind_label(analysis.kind), category),
        severity,
        details: format!("score {score}: {}", evidence.reasons.join("; ")),
    })
}

fn kind_label(kind: FileKind) -> &'static str {
    match kind {
        FileKind::Pe => "PE",
        FileKind::Elf => "ELF",
        FileKind::MachO => "MachO",
        FileKind::Script => "Script",
        FileKind::OfficeOle => "Office",
        FileKind::Pdf => "PDF",
        _ => "Generic",
    }
}

fn check_file_name(analysis: &FileAnalysis, data: &[u8], evidence: &mut Evidence) {
    let name = &analysis.file_name;

    // U+202E RIGHT-TO-LEFT OVERRIDE makes "photo\u{202E}gpj.exe" display as "photoexe.jpg".
    if name.contains('\u{202E}') {
        evidence.add_critical(
            60,
            "Masquerade",
            "file name uses right-to-left override to hide its extension",
        );
    }

    let lower = name.to_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1].trim();
        let previous = parts[parts.len() - 2].trim();
        // Windows itself names shortcuts to documents "report.pdf.lnk" (Recent items), so a
        // shortcut only counts when it starts a program instead of opening the document.
        let disguised = EXECUTABLE_EXTENSIONS.contains(&last)
            && DOCUMENT_EXTENSIONS.contains(&previous)
            && (last != "lnk" || shortcut_starts_program(data));
        if disguised {
            evidence.add(
                45,
                "Masquerade",
                format!("double extension .{previous}.{last}"),
            );
        }
    }

    if analysis.kind == FileKind::Pe {
        if let Some(ext) = analysis.extension.as_deref() {
            if DOCUMENT_EXTENSIONS.contains(&ext) {
                evidence.add(
                    50,
                    "Masquerade",
                    format!("Windows executable disguised as .{ext}"),
                );
            }
        }
    }
}

/// Programs a malicious shortcut typically starts. Their names appear in the shortcut's
/// target or arguments. (No ".js": it would also match ".json" documents.)
const SHORTCUT_LAUNCHERS: &[&str] = &[
    "cmd.exe",
    "powershell",
    "pwsh",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil",
    "bitsadmin",
    "conhost",
    "%comspec%",
    ".exe",
    ".scr",
    ".bat",
    ".vbs",
    ".vbe",
    ".jse",
    ".wsf",
];

/// Whether a Windows shortcut (.lnk) starts a program or script rather than opening a file.
/// Shortcuts store paths as ASCII or UTF-16; dropping zero bytes reads both alike.
fn shortcut_starts_program(data: &[u8]) -> bool {
    const MAX_SHORTCUT_SIZE: usize = 256 * 1024;
    if data.len() > MAX_SHORTCUT_SIZE {
        return true; // not an ordinary shortcut; keep the double-extension warning
    }
    let text: Vec<u8> = data
        .iter()
        .filter(|&&byte| byte != 0)
        .map(u8::to_ascii_lowercase)
        .collect();
    SHORTCUT_LAUNCHERS.iter().any(|launcher| {
        text.windows(launcher.len())
            .any(|window| window == launcher.as_bytes())
    })
}

fn check_pe(pe: &PeSummary, analysis: &FileAnalysis, evidence: &mut Evidence) {
    if let Some(section) = pe.sections.iter().find(|s| is_packer_section(&s.name)) {
        evidence.add(
            20,
            "Packer",
            format!("packer section name {}", section.name),
        );
    }
    if let Some(section) = pe
        .sections
        .iter()
        .find(|s| s.executable && s.raw_size > 1024 && s.entropy > HIGH_ENTROPY)
    {
        evidence.add(
            20,
            "Packer",
            format!(
                "executable section {} has high entropy ({:.2})",
                section.name, section.entropy
            ),
        );
    }
    if pe.sections.iter().any(|s| s.executable && s.writable) {
        evidence.add(15, "Packer", "section is both writable and executable");
    }

    // .NET assemblies are started by the CLR; IL-only images legitimately have entry point 0.
    match pe.entry_section {
        _ if pe.is_dotnet => {}
        None if !pe.is_dll => evidence.add(25, "Packer", "entry point lies outside every section"),
        Some(_) if !pe.entry_in_executable_section() => {
            evidence.add(20, "Packer", "entry point is in a non-executable section")
        }
        Some(_) if pe.entry_in_last_section() && pe.sections.len() > 2 => {
            evidence.add(10, "Packer", "entry point is in the last section")
        }
        _ => {}
    }

    if !pe.is_dotnet && !pe.is_dll && pe.imports.len() < 5 {
        evidence.add(
            15,
            "Packer",
            format!("only {} imported functions", pe.imports.len()),
        );
    }

    let imports = &pe.imports;
    if has_any(imports, REMOTE_ALLOC_APIS)
        && has_any(imports, REMOTE_WRITE_APIS)
        && has_any(imports, REMOTE_EXEC_APIS)
    {
        evidence.add_capability(
            35,
            "Injector",
            "imports the remote allocate/write/execute injection trio",
        );
    }
    if has_any(imports, HOLLOWING_UNMAP_APIS)
        && imports.contains("setthreadcontext")
        && imports.contains("resumethread")
    {
        evidence.add_capability(35, "Injector", "imports process-hollowing APIs");
    }
    if has_any(imports, KEYBOARD_HOOK_APIS) && has_any(imports, KEY_STATE_APIS) {
        evidence.add_capability(25, "Spyware", "installs keyboard hooks and reads key state");
    }
    if count_present(imports, ANTI_DEBUG_APIS) >= 2 {
        evidence.add_capability(10, "Evasion", "uses several anti-debugging APIs");
    }
    if count_present(imports, CRYPTO_APIS) >= 2 && has_any(imports, FILE_ENUMERATION_APIS) {
        evidence.add_capability(
            15,
            "Ransomware",
            "combines file enumeration with encryption APIs",
        );
    }

    // No compile-timestamp check: reproducible builds (MSVC /Brepro, used for Windows
    // itself) store a hash there, so "future" or zero timestamps are normal.

    let overlay_ratio = pe.overlay_size as f64 / analysis.size.max(1) as f64;
    if overlay_ratio > 0.5 && analysis.size > 100 * 1024 && !pe.has_signature {
        evidence.add(
            10,
            "Dropper",
            "most of the file is an unsigned appended payload",
        );
    }
}

struct ScriptRule {
    points: u32,
    category: &'static str,
    critical: bool,
    reason: &'static str,
    /// The rule matches if every fragment of any one group occurs within
    /// [`SCRIPT_PROXIMITY`] bytes of the group's first fragment (lowercase).
    groups: &'static [&'static [&'static str]],
}

const SCRIPT_RULES: &[ScriptRule] = &[
    ScriptRule {
        points: 60,
        category: "Ransomware",
        critical: true,
        reason: "deletes shadow copies / backups or disables recovery",
        groups: &[
            &["vssadmin", "delete", "shadows"],
            &["wmic", "shadowcopy", "delete"],
            &["win32_shadowcopy", ".delete"],
            &["bcdedit", "recoveryenabled", "no"],
            &["wbadmin", "delete", "catalog"],
        ],
    },
    ScriptRule {
        points: 45,
        category: "DefenseEvasion",
        critical: true,
        reason: "disables or weakens Microsoft Defender",
        groups: &[
            &["set-mppreference", "disablerealtimemonitoring"],
            &["set-mppreference", "disableioavprotection"],
            &["add-mppreference", "exclusionpath"],
        ],
    },
    ScriptRule {
        points: 40,
        category: "DefenseEvasion",
        critical: true,
        reason: "clears Windows event logs",
        // Require an actual invocation; module manifests merely list "Clear-EventLog".
        groups: &[&["wevtutil", " cl "], &["clear-eventlog", "-logname"]],
    },
    ScriptRule {
        points: 40,
        category: "Execution",
        critical: true,
        reason: "abuses a system binary to download or run remote code",
        groups: &[
            &["certutil", "-urlcache"],
            &["certutil", "-decode"],
            &["mshta", "http"],
            &["regsvr32", "/i:http"],
            &["rundll32", "javascript:"],
        ],
    },
    ScriptRule {
        points: 50,
        category: "Webshell",
        critical: true,
        reason: "executes code taken from web request parameters",
        groups: &[
            &["eval(", "base64_decode("],
            &["eval(", "$_post"],
            &["eval(", "$_request"],
            &["assert(", "$_post"],
            &["system(", "$_get"],
            &["shell_exec(", "$_"],
        ],
    },
    ScriptRule {
        points: 35,
        category: "Obfuscation",
        critical: false,
        reason: "decodes and executes hidden code",
        groups: &[
            &["frombase64string", "iex"],
            &["frombase64string", "invoke-expression"],
            &["eval(", "atob("],
            &["eval(", "unescape("],
            &["eval(", "fromcharcode"],
        ],
    },
    ScriptRule {
        points: 30,
        category: "Obfuscation",
        critical: false,
        reason: "runs an encoded PowerShell command",
        groups: &[
            &["powershell", " -enc"],
            &["powershell", "-encodedcommand"],
            &["powershell", " -ec "],
            &["pwsh", " -enc"],
        ],
    },
    ScriptRule {
        points: 25,
        category: "Downloader",
        critical: false,
        reason: "downloads content from the internet",
        // .NET WebClient calls; a bare "downloadFile" is a common JavaScript function name.
        groups: &[
            &["net.webclient", ".downloadstring("],
            &["net.webclient", ".downloadfile("],
            &["net.webclient", ".downloaddata("],
            &["start-bitstransfer", "-source"],
            &["invoke-webrequest", "start-process"],
            &["msxml2.xmlhttp", "adodb.stream"],
            &["winhttp.winhttprequest", "adodb.stream"],
            &["curl ", "| sh"],
            &["curl ", "| bash"],
            &["wget ", "| sh"],
        ],
    },
    ScriptRule {
        points: 20,
        category: "Persistence",
        critical: false,
        reason: "installs itself to run automatically",
        groups: &[
            &["currentversion\\run"],
            &["schtasks", "/create"],
            &["new-scheduledtask"],
            &["register-scheduledtask"],
        ],
    },
    ScriptRule {
        points: 15,
        category: "Execution",
        critical: false,
        reason: "launches programs through a script host shell object",
        groups: &[
            &["wscript.shell", ".run"],
            &["wscript.shell", ".exec"],
            &["shell.application", "shellexecute"],
        ],
    },
    ScriptRule {
        points: 10,
        category: "Stealth",
        critical: false,
        reason: "hides its window",
        groups: &[
            &["-windowstyle hidden"],
            &["-w hidden"],
            &["-window hidden"],
        ],
    },
    ScriptRule {
        points: 10,
        category: "DefenseEvasion",
        critical: false,
        reason: "bypasses the PowerShell execution policy",
        groups: &[
            &["-executionpolicy bypass"],
            &["-ep bypass"],
            &["-exec bypass"],
        ],
    },
];

fn check_script(data: &[u8], evidence: &mut Evidence) {
    let text = decode_text(&data[..data.len().min(MAX_TEXT_BYTES)]).to_lowercase();
    let bytes = text.as_bytes();
    for rule in SCRIPT_RULES {
        let matched = rule
            .groups
            .iter()
            .any(|group| group_matches_nearby(bytes, group));
        if !matched {
            continue;
        }
        if rule.critical {
            evidence.add_critical(rule.points, rule.category, rule.reason);
        } else {
            evidence.add(rule.points, rule.category, rule.reason);
        }
    }

    let longest = longest_base64_run(bytes);
    if longest >= LONG_BASE64_RUN {
        evidence.add(
            15,
            "Obfuscation",
            format!("contains a {longest}-character base64 blob"),
        );
    }
}

fn check_office_macros(data: &[u8], evidence: &mut Evidence) {
    // VBA source is compressed inside OLE files, but module and procedure names
    // usually remain visible. This catches common auto-executing macro documents.
    let sample = &data[..data.len().min(8 * 1024 * 1024)];
    let has_vba =
        memmem::find(sample, b"VBA").is_some() || memmem::find(sample, b"_VBA_PROJECT").is_some();
    if !has_vba {
        return;
    }
    let text = String::from_utf8_lossy(sample).to_lowercase();
    let auto_exec = [
        "autoopen",
        "auto_open",
        "document_open",
        "workbook_open",
        "autoexec",
    ];
    let dangerous = [
        "wscript.shell",
        "createobject",
        "urldownloadtofile",
        "powershell",
        "adodb.stream",
        "shell(",
    ];
    if auto_exec.iter().any(|name| text.contains(name)) {
        evidence.add(25, "Macro", "document contains auto-executing VBA macros");
        if dangerous.iter().any(|name| text.contains(name)) {
            evidence.add(25, "Macro", "macro can launch programs or download files");
        }
    }
}

/// Decodes UTF-16LE (PowerShell often saves this way, with a BOM) or lossy UTF-8.
fn decode_text(data: &[u8]) -> String {
    if data.starts_with(&[0xFF, 0xFE]) {
        let (pairs, _odd_trailing_byte) = data[2..].as_chunks::<2>();
        let units: Vec<u16> = pairs.iter().map(|pair| u16::from_le_bytes(*pair)).collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(data).into_owned()
}

/// True if all fragments of `group` occur within [`SCRIPT_PROXIMITY`] bytes of some
/// occurrence of the first fragment.
fn group_matches_nearby(text: &[u8], group: &[&str]) -> bool {
    let Some((first, rest)) = group.split_first() else {
        return false;
    };
    // Bound the work on pathological inputs with thousands of occurrences.
    const MAX_ANCHORS: usize = 2000;
    memmem::find_iter(text, first.as_bytes())
        .take(MAX_ANCHORS)
        .any(|anchor| {
            let start = anchor.saturating_sub(SCRIPT_PROXIMITY);
            let end = (anchor + first.len() + SCRIPT_PROXIMITY).min(text.len());
            let window = &text[start..end];
            rest.iter()
                .all(|fragment| memmem::find(window, fragment.as_bytes()).is_some())
        })
}

/// Length of the longest base64-looking run, ignoring `data:...;base64,` URIs
/// (embedded images and fonts are normal in HTML/JS and say nothing about intent).
fn longest_base64_run(data: &[u8]) -> usize {
    const DATA_URI_MARKER: &[u8] = b";base64,";
    let is_base64 = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=');
    let mut longest = 0;
    let mut index = 0;
    while index < data.len() {
        if !is_base64(data[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < data.len() && is_base64(data[index]) {
            index += 1;
        }
        let is_data_uri = data[..start].ends_with(DATA_URI_MARKER);
        if !is_data_uri {
            longest = longest.max(index - start);
        }
    }
    longest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::file_analyzer::analyze;

    #[test]
    fn ransomware_preparation_script_is_malicious() {
        // Split so this source file does not itself match the shadow-copy YARA rule.
        let script = [
            b"@echo off\r\nvssadmin delete shadows".as_slice(),
            b" /all /quiet\r\nbcdedit /set {default} recoveryenabled no\r\npowershell -windowstyle hidden -enc SQBFAFgA\r\n",
        ]
        .concat();
        let analysis = analyze("cleanup.bat", &script);
        let detection = evaluate(&analysis, &script).expect("should be detected");
        assert_eq!(detection.severity, Severity::High);
        assert!(detection.name.contains("Ransomware"), "{}", detection.name);
    }

    #[test]
    fn ordinary_script_is_clean() {
        let script = b"Get-ChildItem -Path C:\\Logs | Remove-Item -Recurse\n";
        let analysis = analyze("cleanup.ps1", script);
        assert!(evaluate(&analysis, script).is_none());
    }

    #[test]
    fn double_extension_is_reported() {
        let analysis = analyze("invoice.pdf.exe", b"hello");
        let detection = evaluate(&analysis, b"hello").expect("should be detected");
        assert!(detection.name.contains("Masquerade"));
        assert!(detection.severity < Severity::High);
    }

    /// Shortcut bytes as Windows stores them: header, ASCII target, UTF-16 arguments.
    fn shortcut(target: &str, arguments: &str) -> Vec<u8> {
        let mut data = vec![0x4C, 0, 0, 0, 0x01, 0x14, 0x02, 0];
        data.extend_from_slice(target.as_bytes());
        for unit in arguments.encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        data
    }

    /// Regression: Windows names its Recent-items shortcuts "video.mp4.lnk".
    #[test]
    fn shortcut_to_a_document_is_not_a_double_extension() {
        let data = shortcut(r"C:\Users\me\Videos\holiday.mp4", "");
        let analysis = analyze("holiday.mp4.lnk", &data);
        assert!(evaluate(&analysis, &data).is_none());
    }

    #[test]
    fn shortcut_disguised_as_a_document_is_reported() {
        let data = shortcut(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "-w hidden -c iex",
        );
        let analysis = analyze("invoice.pdf.lnk", &data);
        let detection = evaluate(&analysis, &data).expect("should be detected");
        assert!(detection.name.contains("Masquerade"), "{}", detection.name);
    }

    /// Regression: Microsoft Edge (signed, well-formed) imports the remote-memory APIs and
    /// several anti-debug APIs; capabilities alone must not reach the report threshold.
    #[test]
    fn capabilities_alone_stay_below_report_threshold() {
        let mut evidence = Evidence::default();
        evidence.add_capability(35, "Injector", "injection trio");
        evidence.add_capability(10, "Evasion", "anti-debug");
        evidence.add_capability(25, "Spyware", "keyboard hook");
        assert!(evidence.total() < REPORT_THRESHOLD);

        // A weak anomaly does not unlock capabilities either.
        evidence.add(15, "Packer", "section is both writable and executable");
        assert!(evidence.total() < REPORT_THRESHOLD);
    }

    #[test]
    fn capabilities_count_fully_with_real_anomalies() {
        let mut evidence = Evidence::default();
        evidence.add_capability(35, "Injector", "injection trio");
        evidence.add(20, "Packer", "high-entropy executable section");
        evidence.add(15, "Packer", "writable and executable section");
        assert_eq!(evidence.total(), 70);
        assert!(evidence.total() >= REPORT_THRESHOLD);
    }

    /// Regression: minified web bundles contain "eval(" and "atob(" megabytes apart.
    #[test]
    fn script_fragments_must_be_near_each_other() {
        let mut bundle = b"function a(){return eval(x)}".to_vec();
        bundle.extend(std::iter::repeat_n(b' ', 5000));
        bundle.extend_from_slice(b"var b = atob(y);");
        assert!(!group_matches_nearby(&bundle, &["eval(", "atob("]));
        assert!(group_matches_nearby(
            b"eval(atob('aGk='))",
            &["eval(", "atob("]
        ));
    }

    #[test]
    fn data_uri_base64_is_ignored() {
        let payload = "A".repeat(5000);
        let data_uri = format!("img.src = 'data:image/png;base64,{payload}';");
        assert!(longest_base64_run(data_uri.as_bytes()) < 20); // only short words remain
        let blob = format!("var p = '{payload}';");
        assert_eq!(longest_base64_run(blob.as_bytes()), 5000);
    }

    /// Regression: Windows.Data.Pdf.dll is a normal library name, not a disguised document.
    #[test]
    fn library_names_with_document_words_are_not_masquerade() {
        let analysis = analyze("Windows.Data.Pdf.dll", b"hello");
        assert!(evaluate(&analysis, b"hello").is_none());
    }

    /// Regression: Microsoft.PowerShell.Management.psd1 lists cmdlet names.
    #[test]
    fn module_manifest_listing_cmdlets_is_clean() {
        let manifest =
            b"@{ CmdletsToExport = @('Clear-EventLog', 'Get-EventLog', 'Write-EventLog') }";
        let analysis = analyze("Microsoft.PowerShell.Management.psd1", manifest);
        assert!(evaluate(&analysis, manifest).is_none());
    }

    #[test]
    fn utf16_powershell_is_decoded() {
        let text = "powershell -enc AAAA; iex ([System.Convert]::FromBase64String('x'))";
        let mut data = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }
        let analysis = analyze("a.ps1", &data);
        assert!(evaluate(&analysis, &data).is_some());
    }
}
