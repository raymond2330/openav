//! Self-test: verifies on the user's machine that detection, quarantine and restore work.
//! Used by `openav self-test`, the desktop app and CI.

use serde::Serialize;
use std::fs;

use crate::scanner::engine::ScanEngine;
use crate::scanner::verdict::Verdict;
use crate::utils::hashing::{sha256_file, sha256_hex};
use crate::utils::native;
use crate::AppContext;

/// SHA-256 of the standard 68-byte EICAR test file.
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// The EICAR antivirus test string (harmless by design).
///
/// Stored reversed and rebuilt at runtime so neither this source file nor the compiled
/// binary contains the literal string — otherwise other antivirus products would flag them.
pub fn eicar_test_bytes() -> Vec<u8> {
    const REVERSED: &str = "*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\\4[PA@%P!O5X";
    REVERSED.bytes().rev().collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

fn check(name: &str, passed: bool, detail: impl Into<String>) -> CheckResult {
    CheckResult {
        name: name.to_string(),
        passed,
        detail: detail.into(),
    }
}

pub fn run(ctx: &AppContext, engine: &ScanEngine) -> Vec<CheckResult> {
    let mut results = Vec::new();
    let info = engine.info();

    results.push(check(
        "signatures loaded",
        info.hash_signatures > 0 && info.yara_rules > 0,
        format!(
            "{} hash signatures, {} YARA rules",
            info.hash_signatures, info.yara_rules
        ),
    ));
    if !info.rejected_rule_files.is_empty() {
        results.push(check(
            "rule files compile",
            false,
            info.rejected_rule_files.join("; "),
        ));
    }

    // Scanned from memory: writing EICAR to disk would trigger other installed antivirus.
    let eicar = eicar_test_bytes();
    let integrity_ok = sha256_hex(&eicar) == EICAR_SHA256;
    let report = engine.scan_bytes("eicar.com", &eicar);
    results.push(check(
        "detects EICAR test file",
        integrity_ok && report.verdict == Verdict::Malicious,
        format!(
            "verdict {}, detection {}",
            report.verdict.as_str(),
            report.detection_name()
        ),
    ));

    let clean = engine.scan_bytes("hello.txt", b"Hello from the OpenAV self-test.\n");
    results.push(check(
        "clean file stays clean",
        clean.verdict == Verdict::Clean,
        format!("verdict {}", clean.verdict.as_str()),
    ));

    results.push(quarantine_roundtrip(ctx));

    let sample: Vec<u8> = (0..10_000u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let native_value = native::shannon_entropy(&sample);
    let reference_value = native::reference::shannon_entropy(&sample);
    results.push(check(
        "native byte analysis",
        (native_value - reference_value).abs() < 1e-12,
        if native::is_native_enabled() {
            "C++ module matches the Rust reference".to_string()
        } else {
            "built without the C++ module (Rust fallback)".to_string()
        },
    ));

    results.push(check("ML model", true, info.ml_status.clone()));
    results
}

fn quarantine_roundtrip(ctx: &AppContext) -> CheckResult {
    let name = "quarantine and restore";
    let dir = ctx.paths.data_dir.join("selftest");
    let file = dir.join("openav-selftest.txt");
    let outcome = (|| -> anyhow::Result<String> {
        fs::create_dir_all(&dir)?;
        fs::write(&file, b"OpenAV quarantine self-test file\n")?;
        let original_hash = sha256_file(&file)?;
        let item = ctx.vault.quarantine(&file, "SelfTest")?;
        anyhow::ensure!(!file.exists(), "file still present after quarantine");
        ctx.vault.restore(&item.id, None, false)?;
        anyhow::ensure!(
            sha256_file(&file)? == original_hash,
            "restored file differs"
        );
        Ok("file was neutralised, restored and verified".to_string())
    })();
    let _ = fs::remove_dir_all(&dir);
    match outcome {
        Ok(detail) => check(name, true, detail),
        Err(err) => check(name, false, format!("{err:#}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eicar_reconstruction_is_exact() {
        let eicar = eicar_test_bytes();
        assert_eq!(eicar.len(), 68);
        assert_eq!(sha256_hex(&eicar), EICAR_SHA256);
    }
}
