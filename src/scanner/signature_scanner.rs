//! YARA signature scanning (via YARA-X, a pure-Rust YARA implementation).
//!
//! Every `*.yar` / `*.yara` file under the rule directories is compiled into its own
//! namespace. A file that fails to compile is skipped (and reported) instead of
//! disabling all rules.
//!
//! Rule metadata understood by OpenAV:
//! * `severity`    — `low` | `medium` | `high` | `critical` (default `medium`);
//!   high/critical make the file *malicious* and trigger the automatic action.
//! * `threat_name` — name shown to users (default: the rule identifier).
//! * `description` — short explanation.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;

use crate::scanner::verdict::{Detection, DetectionEngine, Severity};

/// Per-file YARA timeout; pathological files must not stall a scan.
const SCAN_TIMEOUT: Duration = Duration::from_secs(10);

pub struct YaraScanner {
    rules: yara_x::Rules,
    rule_count: usize,
    rejected: Vec<RejectedRuleFile>,
}

#[derive(Debug, Clone)]
pub struct RejectedRuleFile {
    pub path: PathBuf,
    pub error: String,
}

/// Outcome of validating a rule tree (used by `openav rules validate` and the updater).
#[derive(Debug, Default)]
pub struct ValidationReport {
    pub valid_files: usize,
    pub rule_count: usize,
    pub rejected: Vec<RejectedRuleFile>,
}

impl YaraScanner {
    /// Compiles all rule files found in `dirs` (missing directories are ignored).
    pub fn load(dirs: &[PathBuf]) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        let mut rejected = Vec::new();

        for (index, path) in rule_files(dirs).into_iter().enumerate() {
            let source = match fs::read_to_string(&path) {
                Ok(source) => source,
                Err(err) => {
                    rejected.push(RejectedRuleFile {
                        path,
                        error: err.to_string(),
                    });
                    continue;
                }
            };
            // Compile alone first so one broken file cannot poison the shared compiler.
            if let Err(error) = check_source(&source) {
                tracing::warn!("skipping YARA file {}: {error}", path.display());
                rejected.push(RejectedRuleFile { path, error });
                continue;
            }
            compiler.new_namespace(&namespace_for(&path, index));
            if let Err(err) = compiler.add_source(source.as_str()) {
                rejected.push(RejectedRuleFile {
                    path,
                    error: err.to_string(),
                });
            }
        }

        let rules = compiler.build();
        let rule_count = rules.iter().count();
        Ok(Self {
            rules,
            rule_count,
            rejected,
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }

    pub fn rejected_files(&self) -> &[RejectedRuleFile] {
        &self.rejected
    }

    /// Creates a scanner bound to these rules. Scanners are cheap to reuse but not
    /// shareable between threads, so each worker thread creates its own.
    pub fn new_scanner(&self) -> yara_x::Scanner<'_> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        scanner.set_timeout(SCAN_TIMEOUT);
        scanner
    }
}

/// Scans `data` and converts matching rules into detections.
pub fn scan_bytes(scanner: &mut yara_x::Scanner<'_>, data: &[u8]) -> Result<Vec<Detection>> {
    let results = scanner.scan(data).context("YARA scan failed")?;
    let detections = results
        .matching_rules()
        .map(|rule| {
            let mut threat_name = None;
            let mut description = None;
            let mut severity = Severity::Medium;
            for (key, value) in rule.metadata() {
                if let yara_x::MetaValue::String(text) = value {
                    match key {
                        "threat_name" => threat_name = Some(text.to_string()),
                        "description" => description = Some(text.to_string()),
                        "severity" => severity = Severity::parse(text).unwrap_or(severity),
                        _ => {}
                    }
                }
            }
            let rule_id = format!("{}:{}", rule.namespace(), rule.identifier());
            Detection {
                engine: DetectionEngine::Yara,
                name: threat_name.unwrap_or_else(|| rule.identifier().to_string()),
                severity,
                details: match description {
                    Some(text) => format!("{text} (rule {rule_id})"),
                    None => format!("rule {rule_id}"),
                },
            }
        })
        .collect();
    Ok(detections)
}

/// Compiles a rule source on its own; returns the compiler error text on failure.
pub fn check_source(source: &str) -> std::result::Result<usize, String> {
    let mut compiler = yara_x::Compiler::new();
    compiler.add_source(source).map_err(|e| e.to_string())?;
    Ok(compiler.build().iter().count())
}

/// Validates every rule file under `dirs`.
pub fn validate_dirs(dirs: &[PathBuf]) -> ValidationReport {
    let mut report = ValidationReport::default();
    for path in rule_files(dirs) {
        let result = fs::read_to_string(&path)
            .map_err(|e| e.to_string())
            .and_then(|source| check_source(&source));
        match result {
            Ok(count) => {
                report.valid_files += 1;
                report.rule_count += count;
            }
            Err(error) => report.rejected.push(RejectedRuleFile { path, error }),
        }
    }
    report
}

/// All `*.yar` / `*.yara` files under `dirs`, sorted per directory.
pub(crate) fn rule_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for dir in dirs.iter().filter(|d| d.is_dir()) {
        let mut found: Vec<PathBuf> = WalkDir::new(dir)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .filter(|p| {
                p.extension().is_some_and(|e| {
                    e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara")
                })
            })
            .collect();
        found.sort();
        files.extend(found);
    }
    files
}

/// Namespace from the file stem (identifier-safe) plus an index to keep it unique.
fn namespace_for(path: &Path, index: usize) -> String {
    let stem: String = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    format!("f{index}_{stem}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RULE: &str = r#"
rule Unit_Test_Rule {
    meta:
        threat_name = "Test.Unit"
        severity = "critical"
        description = "unit test"
    strings:
        $a = "openav-unit-test-marker"
    condition:
        $a
}
"#;

    #[test]
    fn compiles_and_matches_with_metadata() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("good.yar"), RULE).unwrap();
        fs::write(dir.path().join("broken.yar"), "rule {").unwrap();

        let yara = YaraScanner::load(&[dir.path().to_path_buf()]).unwrap();
        assert_eq!(yara.rule_count(), 1);
        assert_eq!(yara.rejected_files().len(), 1);

        let mut scanner = yara.new_scanner();
        let hits = scan_bytes(&mut scanner, b"xx openav-unit-test-marker xx").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "Test.Unit");
        assert_eq!(hits[0].severity, Severity::Critical);
        assert!(scan_bytes(&mut scanner, b"clean").unwrap().is_empty());
    }
}
