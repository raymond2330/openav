//! Hash signatures: exact SHA-256 matches of known malware, plus the allowlist of
//! known-good files (false-positive overrides).
//!
//! CSV format (one file per source, lines starting with `#` are comments):
//! ```text
//! sha256,name,severity,source,added
//! 275a02...fd0f,EICAR-Test-File,high,eicar.org,2026-12-20
//! ```
//! Allowlist format: `sha256,note`.

use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

use crate::scanner::verdict::Severity;
use crate::utils::hashing::is_sha256_hex;

#[derive(Debug, Clone)]
pub struct HashEntry {
    pub name: String,
    pub severity: Severity,
    pub source: String,
}

/// Result of loading signature files.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LoadStats {
    pub loaded: usize,
    pub invalid_lines: usize,
}

#[derive(Debug, Default)]
pub struct HashSignatureDb {
    entries: HashMap<String, HashEntry>,
}

impl HashSignatureDb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn lookup(&self, sha256: &str) -> Option<&HashEntry> {
        self.entries.get(&sha256.to_ascii_lowercase())
    }

    pub fn insert(&mut self, sha256: &str, entry: HashEntry) {
        self.entries.insert(sha256.to_ascii_lowercase(), entry);
    }

    /// Loads every `*.csv` file under `dir` (missing directories are ignored).
    pub fn load_dir(&mut self, dir: &Path) -> Result<LoadStats> {
        let mut total = LoadStats::default();
        if !dir.is_dir() {
            return Ok(total);
        }
        for entry in WalkDir::new(dir)
            .max_depth(3)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();
            let is_csv = path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("csv"));
            if !entry.file_type().is_file() || !is_csv {
                continue;
            }
            let content = fs::read_to_string(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let stats = self.load_csv(&content);
            if stats.invalid_lines > 0 {
                tracing::warn!(
                    "{}: skipped {} invalid lines",
                    path.display(),
                    stats.invalid_lines
                );
            }
            total.loaded += stats.loaded;
            total.invalid_lines += stats.invalid_lines;
        }
        Ok(total)
    }

    pub fn load_csv(&mut self, content: &str) -> LoadStats {
        let mut stats = LoadStats::default();
        for line in data_lines(content) {
            let fields: Vec<&str> = line.split(',').map(str::trim).collect();
            let parsed = match fields.as_slice() {
                [sha256, name, rest @ ..] if is_sha256_hex(sha256) && !name.is_empty() => {
                    let severity = rest
                        .first()
                        .and_then(|s| Severity::parse(s))
                        .unwrap_or(Severity::High);
                    let source = rest.get(1).copied().unwrap_or("").to_string();
                    Some((
                        sha256.to_string(),
                        HashEntry {
                            name: name.to_string(),
                            severity,
                            source,
                        },
                    ))
                }
                _ => None,
            };
            match parsed {
                Some((sha256, entry)) => {
                    self.insert(&sha256, entry);
                    stats.loaded += 1;
                }
                None => stats.invalid_lines += 1,
            }
        }
        stats
    }
}

/// Reads an allowlist CSV (`sha256,note`). Missing files give an empty set.
pub fn load_allowlist(path: &Path) -> Result<HashSet<String>> {
    if !path.is_file() {
        return Ok(HashSet::new());
    }
    let content =
        fs::read_to_string(path).with_context(|| format!("failed to read {}", path.display()))?;
    Ok(data_lines(&content)
        .filter_map(|line| line.split(',').next())
        .map(str::trim)
        .filter(|sha| is_sha256_hex(sha))
        .map(str::to_ascii_lowercase)
        .collect())
}

/// Non-empty, non-comment lines, without the header row.
fn data_lines(content: &str) -> impl Iterator<Item = &str> {
    content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| !line.to_ascii_lowercase().starts_with("sha256,"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_csv_and_counts_invalid_lines() {
        let csv = format!(
            "# comment\nsha256,name,severity,source,added\n{},Test.A,critical,unit,2026-01-01\nnot-a-hash,Bad\n{},Test.B\n",
            "a".repeat(64),
            "B".repeat(64)
        );
        let mut db = HashSignatureDb::new();
        let stats = db.load_csv(&csv);
        assert_eq!(
            stats,
            LoadStats {
                loaded: 2,
                invalid_lines: 1
            }
        );
        assert_eq!(
            db.lookup(&"A".repeat(64)).unwrap().severity,
            Severity::Critical
        );
        // Severity defaults to high when omitted.
        assert_eq!(db.lookup(&"b".repeat(64)).unwrap().severity, Severity::High);
    }
}
