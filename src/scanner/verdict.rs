//! Result types shared by all detection engines.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DetectionEngine {
    Hash,
    Yara,
    Heuristic,
    Ml,
    Behavior,
}

impl DetectionEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            DetectionEngine::Hash => "hash",
            DetectionEngine::Yara => "yara",
            DetectionEngine::Heuristic => "heuristic",
            DetectionEngine::Ml => "ml",
            DetectionEngine::Behavior => "behavior",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub engine: DetectionEngine,
    pub name: String,
    pub severity: Severity,
    pub details: String,
}

/// Overall classification of a file.
///
/// * `Malicious`  — at least one detection of high/critical severity (acted on automatically).
/// * `Suspicious` — only low/medium detections (reported; the user decides).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    pub fn from_detections(detections: &[Detection]) -> Self {
        match detections.iter().map(|d| d.severity).max() {
            None => Verdict::Clean,
            Some(severity) if severity >= Severity::High => Verdict::Malicious,
            Some(_) => Verdict::Suspicious,
        }
    }

    pub fn is_threat(self) -> bool {
        self != Verdict::Clean
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Clean => "clean",
            Verdict::Suspicious => "suspicious",
            Verdict::Malicious => "malicious",
        }
    }
}

/// Outcome of scanning one file.
#[derive(Debug, Clone, Serialize)]
pub struct FileReport {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: Option<String>,
    pub verdict: Verdict,
    pub detections: Vec<Detection>,
    /// Why the file was not scanned (too large, empty, ...).
    pub skipped: Option<String>,
    /// Not scanned because it is larger than the size limit (`max_file_size_mb`). Unlike
    /// empty files, these could contain malware, so scans report how many there were.
    pub too_large: bool,
    /// Errors that prevented (part of) the scan.
    pub error: Option<String>,
}

impl FileReport {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            size: 0,
            sha256: None,
            verdict: Verdict::Clean,
            detections: Vec::new(),
            skipped: None,
            too_large: false,
            error: None,
        }
    }

    /// The most severe detection (first one wins on ties).
    pub fn primary_detection(&self) -> Option<&Detection> {
        self.detections
            .iter()
            .reduce(|best, d| if d.severity > best.severity { d } else { best })
    }

    pub fn detection_name(&self) -> String {
        self.primary_detection()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| "Unknown".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detection(severity: Severity) -> Detection {
        Detection {
            engine: DetectionEngine::Yara,
            name: format!("{severity:?}"),
            severity,
            details: String::new(),
        }
    }

    #[test]
    fn verdict_follows_highest_severity() {
        assert_eq!(Verdict::from_detections(&[]), Verdict::Clean);
        assert_eq!(
            Verdict::from_detections(&[detection(Severity::Low), detection(Severity::Medium)]),
            Verdict::Suspicious
        );
        assert_eq!(
            Verdict::from_detections(&[detection(Severity::Low), detection(Severity::High)]),
            Verdict::Malicious
        );
    }

    #[test]
    fn primary_detection_is_most_severe() {
        let mut report = FileReport::new(PathBuf::from("x"));
        report.detections = vec![detection(Severity::Low), detection(Severity::Critical)];
        assert_eq!(report.detection_name(), "Critical");
    }
}
