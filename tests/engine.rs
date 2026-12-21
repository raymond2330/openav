//! End-to-end tests against the real bundled rules and signatures.
//! Each test uses its own temporary data directory.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use openav::scanner::scan_job::{self, ScanRequest};
use openav::scanner::verdict::Verdict;
use openav::selftest::{self, eicar_test_bytes};
use openav::utils::config::{Settings, ThreatAction};
use openav::utils::paths::AppPaths;
use openav::AppContext;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn test_context(data_dir: &std::path::Path) -> AppContext {
    let paths = AppPaths::new(data_dir.to_path_buf(), repo_root()).expect("paths");
    AppContext::from_paths(paths).expect("context")
}

#[test]
fn bundled_rules_and_signatures_load_without_errors() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();
    let info = engine.info();
    assert!(
        info.yara_rules >= 6,
        "expected the default rules, got {}",
        info.yara_rules
    );
    assert!(info.hash_signatures >= 1);
    assert!(
        info.rejected_rule_files.is_empty(),
        "rejected: {:?}",
        info.rejected_rule_files
    );
}

#[test]
fn eicar_is_malicious_and_plain_text_is_clean() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();

    let report = engine.scan_bytes("eicar.com", &eicar_test_bytes());
    assert_eq!(report.verdict, Verdict::Malicious);

    let clean = engine.scan_bytes("notes.txt", b"Shopping list: milk, eggs, bread.\n");
    assert_eq!(clean.verdict, Verdict::Clean, "{:?}", clean.detections);
}

#[test]
fn yara_rule_detects_eicar_without_the_hash_signature() {
    // Appending whitespace changes the hash but EICAR allows trailing whitespace,
    // so the YARA rule (not the hash list) must catch it.
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();
    let mut variant = eicar_test_bytes();
    variant.extend_from_slice(b"  \r\n");
    let report = engine.scan_bytes("eicar.txt", &variant);
    assert_eq!(
        report.verdict,
        Verdict::Malicious,
        "{:?}",
        report.detections
    );
}

/// Regression: vssadmin.exe.mui / wbadmin.exe.mui contain the tools' help text, which
/// mentions the same words as a shadow-copy deletion command.
#[test]
fn shadow_copy_rule_matches_commands_not_help_text() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();

    let help: Vec<u8> = "Delete Shadows /For=ForVolumeSpec [/Oldest | /All | /Shadow=ShadowId] [/Quiet]\r\n\
                         WBADMIN DELETE CATALOG [-quiet]\r\nvssadmin 1.1 - Volume Shadow Copy Service administrative command-line tool"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let report = engine.scan_bytes("vssadmin.exe.mui", &help);
    assert_eq!(report.verdict, Verdict::Clean, "{:?}", report.detections);

    // Split so this source file does not itself match the rule.
    let script = [
        b"@echo off\r\nvssadmin.exe Delete Shadows".as_slice(),
        b" /All /Quiet\r\n",
    ]
    .concat();
    let report = engine.scan_bytes("run.bat", &script);
    assert!(
        report
            .detections
            .iter()
            .any(|d| d.name == "Ransom.ShadowCopyDeletion"),
        "{:?}",
        report.detections
    );
}

#[test]
fn allowlisted_hash_is_never_detected() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    ctx.db
        .add_allowlist(selftest::EICAR_SHA256, "test")
        .unwrap();
    let engine = ctx.load_engine(&Settings::default()).unwrap();
    let report = engine.scan_bytes("eicar.com", &eicar_test_bytes());
    assert_eq!(report.verdict, Verdict::Clean);
}

#[test]
fn scan_job_quarantines_a_detected_file_and_restore_brings_it_back() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());

    // A test rule in the user's rules folder, so no real malware (and no EICAR file on
    // disk, which other installed antivirus products would remove) is needed.
    fs::write(
        ctx.paths.user_rules_dir().join("test.yar"),
        r#"rule Test_Marker { meta: threat_name = "Test.Marker" severity = "high"
           strings: $a = "OPENAV-INTEGRATION-TEST-MARKER-7f3c" condition: $a }"#,
    )
    .unwrap();
    let settings = Settings {
        action_on_malicious: ThreatAction::Quarantine,
        ..Settings::default()
    };
    let engine = ctx.load_engine(&settings).unwrap();

    let target_dir = tempfile::tempdir().unwrap();
    let infected = target_dir.path().join("infected.bin");
    let clean = target_dir.path().join("clean.txt");
    fs::write(
        &infected,
        b"header OPENAV-INTEGRATION-TEST-MARKER-7f3c trailer",
    )
    .unwrap();
    fs::write(&clean, b"nothing to see here").unwrap();

    let request = ScanRequest {
        scan_type: "custom".to_string(),
        targets: vec![target_dir.path().to_path_buf()],
        exclusions: ctx.exclusions(&settings),
        threads: 2,
        boost: false,
    };
    let cancel = AtomicBool::new(false);
    let summary = scan_job::run_scan(
        &engine,
        &ctx.db,
        &ctx.responder(&settings),
        &request,
        &cancel,
        &|_| {},
        &|_| {},
    )
    .unwrap();

    assert_eq!(summary.files_scanned, 2);
    assert_eq!(summary.threats.len(), 1);
    let threat = &summary.threats[0];
    assert_eq!(threat.detection_name, "Test.Marker");
    assert!(
        !infected.exists(),
        "infected file should have been quarantined"
    );
    assert!(clean.exists());

    let quarantine_id = threat.quarantine_id.clone().expect("quarantine id");
    ctx.vault.restore(&quarantine_id, None, false).unwrap();
    assert_eq!(
        fs::read(&infected).unwrap(),
        b"header OPENAV-INTEGRATION-TEST-MARKER-7f3c trailer"
    );
    assert!(ctx.vault.list().unwrap().is_empty());
    assert_eq!(ctx.db.recent_scans(5).unwrap().len(), 1);
}

#[test]
fn self_test_passes() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();
    let results = selftest::run(&ctx, &engine);
    let failures: Vec<_> = results.iter().filter(|r| !r.passed).collect();
    assert!(failures.is_empty(), "failed checks: {failures:?}");
}

/// Boost mode: unchanged clean files are skipped, but a modified file and any change to
/// the signatures (here: a new rule) force a rescan, so new detections are never hidden.
#[test]
fn boost_mode_skips_unchanged_files_but_never_hides_new_detections() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let settings = Settings {
        action_on_malicious: ThreatAction::Report,
        ..Settings::default()
    };
    let target_dir = tempfile::tempdir().unwrap();
    for index in 0..20 {
        fs::write(
            target_dir.path().join(format!("file{index}.txt")),
            format!("ordinary file {index}"),
        )
        .unwrap();
    }
    let boost_scan = |ctx: &AppContext| {
        let engine = ctx.load_engine(&settings).unwrap();
        let request = ScanRequest {
            scan_type: "custom".to_string(),
            targets: vec![target_dir.path().to_path_buf()],
            exclusions: ctx.exclusions(&settings),
            threads: 0,
            boost: true,
        };
        scan_job::run_scan(
            &engine,
            &ctx.db,
            &ctx.responder(&settings),
            &request,
            &AtomicBool::new(false),
            &|_| {},
            &|_| {},
        )
        .unwrap()
    };

    let first = boost_scan(&ctx);
    assert_eq!((first.files_scanned, first.files_unchanged), (20, 0));

    let second = boost_scan(&ctx);
    assert_eq!((second.files_scanned, second.files_unchanged), (20, 20));

    // Changing a file's content (and so its size) makes it a candidate again.
    fs::write(
        target_dir.path().join("file3.txt"),
        "changed content, longer",
    )
    .unwrap();
    let third = boost_scan(&ctx);
    assert_eq!(third.files_unchanged, 19);

    // A new rule matching an already-cached file must be applied to it.
    fs::write(
        ctx.paths.user_rules_dir().join("new.yar"),
        r#"rule New_Threat { meta: threat_name = "New.Threat" severity = "high"
           strings: $a = "ordinary file 7" condition: $a }"#,
    )
    .unwrap();
    let after_update = boost_scan(&ctx);
    assert_eq!(
        after_update.files_unchanged, 0,
        "new signatures must invalidate the cache"
    );
    assert_eq!(after_update.threats.len(), 1);
    assert_eq!(after_update.threats[0].detection_name, "New.Threat");

    // The detected file is never cached as clean.
    let again = boost_scan(&ctx);
    assert_eq!(again.files_unchanged, 19);
    assert_eq!(again.threats.len(), 1);
}

/// Files are scanned while folders are still being walked; the last progress update must
/// still report the real total, and every file is scanned exactly once.
#[test]
fn streaming_scan_reports_final_total_and_scans_each_file_once() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let settings = Settings::default();
    let engine = ctx.load_engine(&settings).unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    for folder in ["one", "two", "three"] {
        let folder = target_dir.path().join(folder);
        fs::create_dir(&folder).unwrap();
        for index in 0..40 {
            fs::write(folder.join(format!("{index}.txt")), format!("file {index}")).unwrap();
        }
    }
    let request = ScanRequest {
        scan_type: "custom".to_string(),
        // Overlapping targets must not scan anything twice.
        targets: vec![
            target_dir.path().join("one"),
            target_dir.path().to_path_buf(),
        ],
        exclusions: ctx.exclusions(&settings),
        threads: 4,
        boost: false,
    };
    let last_progress = std::sync::Mutex::new(None);
    let summary = scan_job::run_scan(
        &engine,
        &ctx.db,
        &ctx.responder(&settings),
        &request,
        &AtomicBool::new(false),
        &|progress| *last_progress.lock().unwrap() = Some(progress.clone()),
        &|_| {},
    )
    .unwrap();

    assert_eq!(summary.files_total, 120);
    assert_eq!(summary.files_scanned, 120);
    let last = last_progress
        .into_inner()
        .unwrap()
        .expect("progress was reported");
    assert!(last.discovery_complete);
    assert_eq!((last.files_scanned, last.files_total), (120, 120));
}

/// A cancelled scan must stop promptly instead of waiting on the file walker.
#[test]
fn cancelled_scan_finishes() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let settings = Settings::default();
    let engine = ctx.load_engine(&settings).unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    for index in 0..50 {
        fs::write(target_dir.path().join(format!("{index}.txt")), "x").unwrap();
    }
    let request = ScanRequest {
        scan_type: "custom".to_string(),
        targets: vec![target_dir.path().to_path_buf()],
        exclusions: ctx.exclusions(&settings),
        threads: 2,
        boost: false,
    };
    let summary = scan_job::run_scan(
        &engine,
        &ctx.db,
        &ctx.responder(&settings),
        &request,
        &AtomicBool::new(true),
        &|_| {},
        &|_| {},
    )
    .unwrap();
    assert!(summary.cancelled);
    assert!(summary.threats.is_empty());
}

/// Only files over the size limit count as skipped; empty files have nothing to scan.
#[test]
fn only_files_over_the_size_limit_count_as_skipped() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let settings = Settings {
        max_file_size_mb: 1,
        ..Settings::default()
    };
    let engine = ctx.load_engine(&settings).unwrap();
    let target_dir = tempfile::tempdir().unwrap();
    fs::write(target_dir.path().join("empty.txt"), b"").unwrap();
    fs::write(
        target_dir.path().join("big.bin"),
        vec![b'a'; 2 * 1024 * 1024],
    )
    .unwrap();
    fs::write(target_dir.path().join("small.txt"), b"hello").unwrap();
    let request = ScanRequest {
        scan_type: "custom".to_string(),
        targets: vec![target_dir.path().to_path_buf()],
        exclusions: ctx.exclusions(&settings),
        threads: 1,
        boost: false,
    };
    let summary = scan_job::run_scan(
        &engine,
        &ctx.db,
        &ctx.responder(&settings),
        &request,
        &AtomicBool::new(false),
        &|_| {},
        &|_| {},
    )
    .unwrap();
    assert_eq!(summary.files_scanned, 3);
    assert_eq!(summary.files_skipped, 1);
}

/// A minimal Windows shortcut: the 0x4C header with the shell-link CLSID, followed by the
/// strings a real shortcut stores (target path and UTF-16 arguments).
fn fake_shortcut(target: &str, arguments: &str) -> Vec<u8> {
    let mut data = vec![0u8; 0x4C];
    data[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
    data[4..8].copy_from_slice(&0x0002_1401u32.to_le_bytes());
    data.extend_from_slice(target.as_bytes());
    data.push(0);
    for unit in arguments.encode_utf16() {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    data
}

#[test]
fn usb_worm_shortcuts_are_detected_but_ordinary_shortcuts_are_not() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();

    let worm = fake_shortcut(
        r"C:\Windows\System32\cmd.exe",
        "/c start helper.vbs&start explorer Photos&exit",
    );
    let report = engine.scan_bytes("Photos.lnk", &worm);
    assert_eq!(report.verdict, Verdict::Suspicious);
    assert_eq!(report.detection_name(), "Worm.LNK.ScriptLauncher");

    let wscript_worm = fake_shortcut(r"C:\Windows\System32\wscript.exe", r"//B E:\x\run.jse");
    assert_eq!(
        engine.scan_bytes("Music.lnk", &wscript_worm).verdict,
        Verdict::Suspicious
    );

    // Visual Studio's "Developer Command Prompt" shortcut: cmd.exe running a .bat file.
    let dev_prompt = fake_shortcut(
        r"C:\Windows\System32\cmd.exe",
        r#"/k "C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\Tools\VsDevCmd.bat""#,
    );
    assert_eq!(
        engine
            .scan_bytes("Developer Command Prompt.lnk", &dev_prompt)
            .verdict,
        Verdict::Clean
    );
    let app = fake_shortcut(r"C:\Program Files\Mozilla Firefox\firefox.exe", "");
    assert_eq!(
        engine.scan_bytes("Firefox.lnk", &app).verdict,
        Verdict::Clean
    );
}

#[test]
fn autorun_inf_that_starts_a_program_is_detected() {
    let data = tempfile::tempdir().unwrap();
    let ctx = test_context(data.path());
    let engine = ctx.load_engine(&Settings::default()).unwrap();

    let worm = b"[AutoRun]\r\nopen=RECYCLER\\x.exe\r\nshell\\explore\\command=RECYCLER\\x.exe\r\n";
    let report = engine.scan_bytes("autorun.inf", worm);
    assert_eq!(report.verdict, Verdict::Suspicious);
    assert_eq!(report.detection_name(), "Worm.AutorunInf.Launcher");

    let verb_only = b"[autorun]\nshell\\open\\command=wscript.exe start.vbs\n";
    assert_eq!(
        engine.scan_bytes("autorun.inf", verb_only).verdict,
        Verdict::Suspicious
    );

    // Only sets the drive's icon and label: harmless.
    let label_only = b"[autorun]\r\nicon=drive.ico\r\nlabel=Holiday photos\r\n";
    assert_eq!(
        engine.scan_bytes("autorun.inf", label_only).verdict,
        Verdict::Clean
    );
}
