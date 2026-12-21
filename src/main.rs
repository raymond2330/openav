//! OpenAV command-line interface. Run `openav --help` for the command list.
//!
//! Exit codes: 0 = success / clean, 1 = threats found or a check failed, 2 = error.

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs::{self, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use walkdir::WalkDir;

use openav::behavior::process_monitor::{BlockPolicy, ProcessMonitor};
use openav::behavior::ransomware_guard::{RansomwareGuard, RansomwareGuardConfig};
use openav::behavior::{AlertCallback, BehaviorAlert};
use openav::cloud::github_api::{self, ReportDetails};
use openav::cloud::threat_intelligence;
use openav::core::file_analyzer;
use openav::core::repair::{self, FindingStatus};
use openav::scanner::engine::SignatureSources;
use openav::scanner::features;
use openav::scanner::realtime_monitor::{RealtimeMonitor, ThreatCallback};
use openav::scanner::scan_job::{self, ScanProgress, ScanRequest, ThreatRecord};
use openav::scanner::signature_scanner;
use openav::scanner::usb_guard::{UsbEvent, UsbEventCallback, UsbGuard, UsbStage};
use openav::scanner::verdict::{Severity, Verdict};
use openav::utils::config::{Settings, ThreatAction};
use openav::utils::drives::{DriveEntry, DriveKind, FullScanPlan};
use openav::utils::hashing::{is_sha256_hex, sha256_file, sha256_hex};
use openav::utils::logger;
use openav::utils::usb_policy;
use openav::{selftest, AppContext, VERSION};

#[derive(Parser)]
#[command(
    name = "openav",
    version,
    about = "OpenAV - open-source antivirus: signatures, heuristics, machine learning and behavior monitoring"
)]
struct Cli {
    /// More log output (-v info, -vv debug, -vvv trace)
    #[arg(short, long, action = clap::ArgAction::Count, global = true)]
    verbose: u8,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan files or folders for threats
    Scan(ScanArgs),
    /// Real-time protection in the foreground: watch folders and monitor processes (Ctrl+C stops)
    Monitor(MonitorArgs),
    /// List, add, restore or delete quarantined files
    #[command(subcommand)]
    Quarantine(QuarantineCommand),
    /// Show recent scans
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show recent detections (the ID can be used with `openav report`)
    Detections {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Show recent behavior-monitor alerts
    Alerts {
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Manage YARA rules
    #[command(subcommand)]
    Rules(RulesCommand),
    /// Add a SHA-256 hash to your personal signature list
    AddHash(AddHashArgs),
    /// Mark a file or SHA-256 as safe (fixes a false positive on this machine)
    Allow {
        /// File path or SHA-256
        target: String,
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Remove a SHA-256 from the allowlist
    Disallow { sha256: String },
    /// Download the latest community signatures from GitHub
    Update,
    /// Check GitHub Releases for a newer OpenAV version
    CheckUpdate,
    /// Share a detection or false positive with the community (opens a pre-filled GitHub issue)
    Report(ReportArgs),
    /// Remove malicious autostart entries and hosts-file tampering
    #[command(subcommand)]
    Repair(RepairCommand),
    /// USB drive protection settings (Windows: block programs on USB drives)
    #[command(subcommand)]
    Usb(UsbCommand),
    /// Machine-learning tools: model info, feature extraction, training
    #[command(subcommand)]
    Ml(MlCommand),
    /// Show engine status, signature counts and data locations
    Info,
    /// Verify that detection, quarantine and restore work on this machine
    SelfTest,
    /// Show or change settings
    #[command(subcommand)]
    Config(ConfigCommand),
}

#[derive(Args)]
struct ScanArgs {
    /// Files or folders to scan
    paths: Vec<PathBuf>,
    /// Scan common infection locations (Downloads, Desktop, Documents, temp, Startup)
    #[arg(long, conflicts_with = "full")]
    quick: bool,
    /// Scan every drive
    #[arg(long)]
    full: bool,
    /// Action for malicious files (default from settings: quarantine)
    #[arg(long, value_enum)]
    action: Option<ActionArg>,
    /// Disable the machine-learning scanner for this scan
    #[arg(long)]
    no_ml: bool,
    /// Disable heuristics for this scan
    #[arg(long)]
    no_heuristics: bool,
    /// Worker threads (0 = one per CPU core; ignored in Boost mode, which uses all cores)
    #[arg(long)]
    threads: Option<usize>,
    /// Boost mode: skip files unchanged since a clean scan, use every CPU core, raise priority
    #[arg(long, conflicts_with = "no_boost")]
    boost: bool,
    /// Scan every file even if Boost mode is on in the settings
    #[arg(long)]
    no_boost: bool,
    /// Print the result as JSON
    #[arg(long)]
    json: bool,
}

#[derive(Clone, Copy, ValueEnum)]
enum ActionArg {
    Report,
    Quarantine,
}

impl From<ActionArg> for ThreatAction {
    fn from(value: ActionArg) -> Self {
        match value {
            ActionArg::Report => ThreatAction::Report,
            ActionArg::Quarantine => ThreatAction::Quarantine,
        }
    }
}

#[derive(Args)]
struct MonitorArgs {
    /// Folders to watch (default: from settings)
    paths: Vec<PathBuf>,
    /// Disable process behavior monitoring
    #[arg(long)]
    no_behavior: bool,
    /// Disable the ransomware guard
    #[arg(long)]
    no_ransomware_guard: bool,
    /// Terminate processes that trigger high/critical behavior rules
    #[arg(long)]
    block: bool,
    /// Do not scan USB drives when they are connected
    #[arg(long)]
    no_usb: bool,
}

#[derive(Subcommand)]
enum UsbCommand {
    /// Windows: stop programs from running directly from USB drives (Windows' own policy).
    /// Asks for administrator approval when needed.
    Block {
        #[arg(value_enum)]
        state: UsbBlockState,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum UsbBlockState {
    On,
    Off,
    Status,
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// List quarantined files
    List,
    /// Quarantine a file manually
    Add {
        path: PathBuf,
        #[arg(long, default_value = "Manual quarantine")]
        reason: String,
    },
    /// Restore a quarantined file
    Restore {
        id: String,
        /// Restore to this path instead of the original location
        #[arg(long)]
        to: Option<PathBuf>,
        /// Overwrite an existing file at the destination
        #[arg(long)]
        overwrite: bool,
        /// Also allowlist the file so it is not detected again
        #[arg(long)]
        allow: bool,
    },
    /// Permanently delete a quarantined file
    Delete { id: String },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Show rule folders and how many rules each contains
    List,
    /// Check that YARA rule files compile (default: all active rule folders)
    Validate { paths: Vec<PathBuf> },
    /// Validate a .yar file and add it to your personal rules
    Add { file: PathBuf },
    /// Remove a file from your personal rules
    Remove { name: String },
}

#[derive(Args)]
struct AddHashArgs {
    sha256: String,
    /// Threat name shown on detection
    #[arg(long)]
    name: String,
    /// low, medium, high or critical (high/critical trigger the automatic action)
    #[arg(long, default_value = "high")]
    severity: String,
}

#[derive(Args)]
struct ReportArgs {
    /// Detection ID from `openav detections`
    detection_id: Option<i64>,
    /// Report a file directly instead of a stored detection
    #[arg(long, conflicts_with = "detection_id")]
    file: Option<PathBuf>,
    /// Report a false positive instead of malware
    #[arg(long)]
    false_positive: bool,
    /// Only print the URL; do not open a browser
    #[arg(long)]
    print_only: bool,
}

#[derive(Subcommand)]
enum RepairCommand {
    /// List autostart entries and check them and the hosts file
    Scan,
    /// Remove an autostart entry by ID (backed up; see `repair undo`)
    Remove { id: String },
    /// Undo a removal
    Undo { backup_id: String },
    /// List removal backups
    Backups,
    /// Check the hosts file for redirected security/update domains
    Hosts {
        /// Comment out tampered lines (requires administrator/root)
        #[arg(long)]
        fix: bool,
    },
}

#[derive(Subcommand)]
enum MlCommand {
    /// Show the active model
    Info,
    /// Extract training features from a folder of samples into a CSV file
    Extract {
        dir: PathBuf,
        #[arg(long, value_enum)]
        label: LabelArg,
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the model's score for a file
    Predict { file: PathBuf },
    /// Train a model with training/train.py (requires Python 3; see docs/ml-training.md)
    Train {
        /// Feature CSV files produced by `openav ml extract`
        #[arg(long, required = true, num_args = 1..)]
        data: Vec<PathBuf>,
        /// Output model (default: your personal models folder, used automatically)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Extra arguments passed to train.py
        #[arg(last = true)]
        extra: Vec<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum LabelArg {
    Malicious,
    Benign,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Print all settings as JSON
    Show,
    /// Print the settings file location
    Path,
    /// Change one setting, e.g. `openav config set behavior_block true`
    Set { key: String, value: String },
    /// Restore default settings
    Reset,
}

fn main() {
    let cli = Cli::parse();
    logger::init_console(cli.verbose);
    match run(cli.command) {
        Ok(code) => std::process::exit(code),
        Err(err) => {
            eprintln!("error: {err:#}");
            std::process::exit(2);
        }
    }
}

fn run(command: Commands) -> Result<i32> {
    match command {
        Commands::Scan(args) => cmd_scan(args),
        Commands::Monitor(args) => cmd_monitor(args),
        Commands::Quarantine(command) => cmd_quarantine(command),
        Commands::History { limit } => cmd_history(limit),
        Commands::Detections { limit } => cmd_detections(limit),
        Commands::Alerts { limit } => cmd_alerts(limit),
        Commands::Rules(command) => cmd_rules(command),
        Commands::AddHash(args) => cmd_add_hash(args),
        Commands::Allow { target, note } => cmd_allow(&target, &note),
        Commands::Disallow { sha256 } => cmd_disallow(&sha256),
        Commands::Update => cmd_update(),
        Commands::CheckUpdate => cmd_check_update(),
        Commands::Report(args) => cmd_report(args),
        Commands::Repair(command) => cmd_repair(command),
        Commands::Usb(command) => cmd_usb(command),
        Commands::Ml(command) => cmd_ml(command),
        Commands::Info => cmd_info(),
        Commands::SelfTest => cmd_self_test(),
        Commands::Config(command) => cmd_config(command),
    }
}

// ---------------------------------------------------------------------------
// Scanning and protection
// ---------------------------------------------------------------------------

fn verdict_label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Malicious => "MALICIOUS ",
        Verdict::Suspicious => "SUSPICIOUS",
        Verdict::Clean => "clean     ",
    }
}

fn cmd_scan(args: ScanArgs) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let mut settings = ctx.load_settings();
    if args.no_ml {
        settings.ml_enabled = false;
    }
    if args.no_heuristics {
        settings.heuristics_enabled = false;
    }

    let mut exclusions = ctx.exclusions(&settings);
    let mut full_plan = None;
    let (scan_type, targets) = if args.quick {
        ("quick", scan_job::quick_scan_targets())
    } else if args.full {
        let plan = scan_job::full_scan_plan(&settings);
        exclusions.extend(plan.excluded.iter().cloned());
        let targets = plan.targets.clone();
        if !args.json {
            print_full_scan_plan(&plan);
        }
        full_plan = Some(plan);
        ("full", targets)
    } else {
        ("custom", args.paths.clone())
    };
    if targets.is_empty() {
        bail!("nothing to scan: give one or more paths, --quick or --full");
    }
    for target in &targets {
        if !target.exists() {
            bail!("{} does not exist", target.display());
        }
    }

    eprintln!("Loading signatures...");
    let engine = ctx.load_engine(&settings)?;
    let info = engine.info();
    eprintln!(
        "Engine: {} hash signatures, {} YARA rules, heuristics {}, ML: {}",
        info.hash_signatures,
        info.yara_rules,
        if info.heuristics_enabled { "on" } else { "off" },
        info.ml_status
    );

    let mut responder = ctx.responder(&settings);
    if let Some(action) = args.action {
        responder = responder.with_malicious_action(action.into());
    }
    let request = ScanRequest {
        scan_type: scan_type.to_string(),
        targets,
        exclusions,
        threads: args.threads.unwrap_or(settings.scan_threads),
        boost: (args.boost || settings.boost_mode) && !args.no_boost,
    };

    if request.boost {
        eprintln!(
            "Boost mode: on (all CPU cores, unchanged files skipped; --no-boost scans everything)"
        );
    }
    let json = args.json;
    let on_progress = |progress: &ScanProgress| {
        if !json {
            let checked = if progress.discovery_complete {
                format!("{}/{}", progress.files_scanned, progress.files_total)
            } else {
                format!(
                    "{} (still finding files, {} found)",
                    progress.files_scanned, progress.files_total
                )
            };
            eprint!(
                "\r  checked {checked} files, {} unchanged, {} threats   ",
                progress.files_unchanged, progress.threats_found
            );
            let _ = std::io::stderr().flush();
        }
    };
    let on_threat = |threat: &ThreatRecord| {
        if !json {
            eprintln!();
            println!(
                "  {} {}  [{}]  -> {}",
                verdict_label(threat.verdict),
                threat.path,
                threat.detection_name,
                threat.action
            );
        }
    };
    let cancel = AtomicBool::new(false);
    let mut summary = scan_job::run_scan(
        &engine,
        &ctx.db,
        &responder,
        &request,
        &cancel,
        &on_progress,
        &on_threat,
    )?;
    if let Some(plan) = full_plan {
        summary.drives = plan.included;
        summary.skipped_drives = plan.skipped;
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        eprintln!();
        println!(
            "Scan complete: {} files checked ({} unchanged since the last clean scan), {} skipped (size limit), {} unreadable, {} threats.",
            summary.files_scanned,
            summary.files_unchanged,
            summary.files_skipped,
            summary.errors,
            summary.threats.len()
        );
        if !summary.threats.is_empty() {
            println!("Review with `openav detections`; restore false positives with `openav quarantine restore <id> --allow`.");
        }
    }
    Ok(if summary.threats.is_empty() { 0 } else { 1 })
}

fn print_full_scan_plan(plan: &FullScanPlan) {
    let describe = |entry: &DriveEntry| format!("{} ({})", entry.path, entry.kind.describe());
    let included: Vec<String> = plan.included.iter().map(describe).collect();
    eprintln!("Full scan of: {}", included.join(", "));
    for entry in &plan.skipped {
        eprintln!(
            "  not scanned: {} - {}",
            describe(entry),
            entry.reason.as_deref().unwrap_or("")
        );
    }
    if plan
        .skipped
        .iter()
        .any(|entry| matches!(entry.kind, DriveKind::Network | DriveKind::Optical))
    {
        eprintln!(
            "  (include them with `openav config set full_scan_network_drives true` or \
             `openav config set full_scan_optical_drives true`)"
        );
    }
}

fn cmd_monitor(args: MonitorArgs) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let settings = ctx.load_settings();
    let engine = Arc::new(ctx.load_engine(&settings)?);
    let responder = Arc::new(ctx.responder(&settings));
    let paths = if args.paths.is_empty() {
        settings.effective_realtime_paths()
    } else {
        args.paths
    };

    let on_threat: ThreatCallback = Arc::new(|threat: &ThreatRecord| {
        println!(
            "[{}] {} {}  [{}]  -> {}",
            threat.source,
            verdict_label(threat.verdict),
            threat.path,
            threat.detection_name,
            threat.action
        );
    });
    let realtime = RealtimeMonitor::start(
        &paths,
        ctx.exclusions(&settings),
        engine.clone(),
        responder.clone(),
        on_threat.clone(),
    )?;
    println!("Real-time protection is watching:");
    for path in realtime.watched_paths() {
        println!("  {}", path.display());
    }

    let on_alert: AlertCallback = Arc::new(|alert: &BehaviorAlert| {
        println!(
            "[behavior:{}] {} - {} ({}) -> {}",
            alert.severity.as_str(),
            alert.process_name,
            alert.description,
            alert.rule,
            alert.action
        );
    });

    let _process_monitor = if settings.behavior_monitoring && !args.no_behavior {
        let block = args.block || settings.behavior_block;
        println!(
            "Process behavior monitoring: on (blocking {})",
            if block { "on" } else { "off" }
        );
        Some(ProcessMonitor::start(
            Some(engine.clone()),
            Some(ctx.db.clone()),
            BlockPolicy {
                known_threats: settings.action_on_malicious == ThreatAction::Quarantine,
                behavior: block,
            },
            on_alert.clone(),
        )?)
    } else {
        None
    };

    let _ransomware_guard = if settings.ransomware_guard && !args.no_ransomware_guard {
        match RansomwareGuard::start(
            RansomwareGuardConfig::default(),
            Some(ctx.db.clone()),
            on_alert,
        ) {
            Ok(guard) => {
                println!("Ransomware guard: on");
                Some(guard)
            }
            Err(err) => {
                eprintln!("Ransomware guard disabled: {err:#}");
                None
            }
        }
    } else {
        None
    };

    let _usb_guard = if settings.usb_scan_on_connect && !args.no_usb {
        let on_event: UsbEventCallback = Arc::new(print_usb_event);
        match UsbGuard::start(
            engine.clone(),
            ctx.db.clone(),
            responder,
            ctx.exclusions(&settings),
            settings.scan_threads,
            on_event,
            on_threat,
        ) {
            Ok(guard) => {
                println!("USB protection: on (drives are scanned when connected)");
                Some(guard)
            }
            Err(err) => {
                eprintln!("USB protection disabled: {err:#}");
                None
            }
        }
    } else {
        None
    };

    println!("Press Ctrl+C to stop.");
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn print_usb_event(event: &UsbEvent) {
    match event.stage {
        UsbStage::Connected => println!("[usb] {} connected, scanning...", event.drive),
        UsbStage::Scanning => {}
        UsbStage::Finished => {
            println!(
                "[usb] {} scanned: {} files, {} threats",
                event.drive, event.files_scanned, event.threats_found
            );
            for warning in &event.warnings {
                println!("[usb] WARNING {}: {warning}", event.drive);
            }
        }
        UsbStage::Cancelled => println!("[usb] {} scan stopped", event.drive),
        UsbStage::Failed => println!(
            "[usb] {} scan failed: {}",
            event.drive,
            event.error.as_deref().unwrap_or("unknown error")
        ),
        UsbStage::Removed => println!("[usb] {} removed", event.drive),
    }
}

fn cmd_usb(command: UsbCommand) -> Result<i32> {
    let UsbCommand::Block { state } = command;
    match state {
        UsbBlockState::Status => {}
        UsbBlockState::On => {
            println!("Asking Windows to block programs on USB drives (an administrator prompt may appear)...");
            usb_policy::set_execute_block(true)?;
        }
        UsbBlockState::Off => {
            println!(
                "Allowing programs on USB drives again (an administrator prompt may appear)..."
            );
            usb_policy::set_execute_block(false)?;
        }
    }
    let enabled = usb_policy::execute_block_enabled()?;
    println!(
        "Programs on USB drives: {}",
        if enabled {
            "blocked by Windows policy (applies to drives connected from now on)"
        } else {
            "allowed"
        }
    );
    Ok(0)
}

// ---------------------------------------------------------------------------
// Quarantine, history, rules, allowlist
// ---------------------------------------------------------------------------

fn cmd_quarantine(command: QuarantineCommand) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    match command {
        QuarantineCommand::List => {
            let items = ctx.vault.list()?;
            if items.is_empty() {
                println!("The quarantine is empty.");
            }
            for item in items {
                println!(
                    "{}  {}  {}\n    from {}",
                    item.id, item.quarantined_at, item.detection, item.original_path
                );
            }
        }
        QuarantineCommand::Add { path, reason } => {
            let item = ctx.vault.quarantine(&path, &reason)?;
            println!("Quarantined {} as {}", item.original_path, item.id);
        }
        QuarantineCommand::Restore {
            id,
            to,
            overwrite,
            allow,
        } => {
            let item = ctx.vault.get(&id)?;
            let restored = ctx.vault.restore(&id, to.as_deref(), overwrite)?;
            if allow {
                ctx.db.add_allowlist(
                    &item.sha256,
                    &format!("restored from quarantine ({})", item.detection),
                )?;
                println!(
                    "Allowlisted {} so it will not be detected again.",
                    item.sha256
                );
            }
            println!("Restored to {}", restored.display());
        }
        QuarantineCommand::Delete { id } => {
            ctx.vault.delete(&id)?;
            println!("Deleted quarantine item {id}");
        }
    }
    Ok(0)
}

fn cmd_history(limit: usize) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let scans = ctx.db.recent_scans(limit)?;
    if scans.is_empty() {
        println!("No scans yet.");
    }
    for scan in scans {
        println!(
            "#{:<5} {:<25} {:<7} {:>8} files {:>4} threats  {:<9}  {}",
            scan.id,
            scan.started_at,
            scan.scan_type,
            scan.files_scanned,
            scan.threats_found,
            scan.status,
            scan.targets
        );
    }
    Ok(0)
}

fn cmd_detections(limit: usize) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let detections = ctx.db.recent_detections(limit)?;
    if detections.is_empty() {
        println!("No detections.");
    }
    for d in detections {
        println!(
            "#{:<5} {}  {:<10} {}  -> {}\n       {}",
            d.id, d.detected_at, d.verdict, d.detection_name, d.action, d.file_path
        );
    }
    Ok(0)
}

fn cmd_alerts(limit: usize) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let alerts = ctx.db.recent_behavior_alerts(limit)?;
    if alerts.is_empty() {
        println!("No behavior alerts.");
    }
    for alert in alerts {
        println!(
            "{}  [{}] {} - {} ({}) -> {}",
            alert.detected_at,
            alert.severity.as_str(),
            alert.process_name,
            alert.description,
            alert.rule,
            alert.action
        );
    }
    Ok(0)
}

fn cmd_rules(command: RulesCommand) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    match command {
        RulesCommand::List => {
            for dir in SignatureSources::discover(&ctx.paths).rule_dirs {
                let report = signature_scanner::validate_dirs(std::slice::from_ref(&dir));
                println!(
                    "{}\n    {} files, {} rules, {} invalid",
                    dir.display(),
                    report.valid_files,
                    report.rule_count,
                    report.rejected.len()
                );
            }
            Ok(0)
        }
        RulesCommand::Validate { paths } => {
            let dirs = if paths.is_empty() {
                SignatureSources::discover(&ctx.paths).rule_dirs
            } else {
                paths
            };
            let report = signature_scanner::validate_dirs(&dirs);
            println!(
                "{} valid files containing {} rules",
                report.valid_files, report.rule_count
            );
            for rejected in &report.rejected {
                println!("INVALID {}: {}", rejected.path.display(), rejected.error);
            }
            Ok(if report.rejected.is_empty() { 0 } else { 1 })
        }
        RulesCommand::Add { file } => {
            let extension_ok = file
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
            if !extension_ok {
                bail!("rule files must have a .yar or .yara extension");
            }
            let source = fs::read_to_string(&file)
                .with_context(|| format!("cannot read {}", file.display()))?;
            let count = signature_scanner::check_source(&source)
                .map_err(|e| anyhow::anyhow!("rule file does not compile: {e}"))?;
            let name = file.file_name().context("invalid file name")?;
            let destination = ctx.paths.user_rules_dir().join(name);
            fs::copy(&file, &destination)?;
            println!("Added {count} rules to {}", destination.display());
            Ok(0)
        }
        RulesCommand::Remove { name } => {
            if name.contains(['/', '\\']) || name.contains("..") {
                bail!("give just the file name of a rule in your personal rules folder");
            }
            let path = ctx.paths.user_rules_dir().join(&name);
            fs::remove_file(&path)
                .with_context(|| format!("no personal rule file named {name}"))?;
            println!("Removed {}", path.display());
            Ok(0)
        }
    }
}

fn cmd_add_hash(args: AddHashArgs) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    if !is_sha256_hex(&args.sha256) {
        bail!("'{}' is not a SHA-256 hash", args.sha256);
    }
    let severity = Severity::parse(&args.severity)
        .with_context(|| format!("unknown severity '{}'", args.severity))?;
    if args.name.contains([',', '\n', '\r']) || args.name.trim().is_empty() {
        bail!("the threat name must be non-empty and must not contain commas or newlines");
    }
    let path = ctx.paths.user_signatures_dir().join("local.csv");
    let is_new = !path.exists();
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    if is_new {
        writeln!(file, "sha256,name,severity,source,added")?;
    }
    writeln!(
        file,
        "{},{},{},local,{}",
        args.sha256.to_ascii_lowercase(),
        args.name.trim(),
        severity.as_str(),
        chrono::Utc::now().format("%Y-%m-%d")
    )?;
    println!("Added to {}", path.display());
    Ok(0)
}

fn cmd_allow(target: &str, note: &str) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let sha256 = if is_sha256_hex(target) {
        target.to_ascii_lowercase()
    } else {
        let path = Path::new(target);
        if !path.is_file() {
            bail!("'{target}' is neither a SHA-256 nor an existing file");
        }
        sha256_file(path)?
    };
    ctx.db.add_allowlist(&sha256, note)?;
    println!("Allowlisted {sha256}");
    Ok(0)
}

fn cmd_disallow(sha256: &str) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    if ctx.db.remove_allowlist(sha256)? {
        println!("Removed {sha256} from the allowlist");
    } else {
        println!("{sha256} was not allowlisted");
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Community
// ---------------------------------------------------------------------------

fn cmd_update() -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let settings = ctx.load_settings();
    println!(
        "Checking {} ({}) for new signatures...",
        settings.community_repo, settings.community_branch
    );
    let outcome = threat_intelligence::update_signatures(
        &ctx.paths,
        &settings.community_repo,
        &settings.community_branch,
    )?;
    println!("{}", outcome.message);
    if outcome.updated {
        println!(
            "{} files downloaded and verified.",
            outcome.files_downloaded
        );
    }
    Ok(0)
}

fn cmd_check_update() -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let settings = ctx.load_settings();
    let release = github_api::latest_release(&settings.community_repo)?;
    if release.is_newer {
        println!(
            "OpenAV {} is available (you have {VERSION}): {}",
            release.tag, release.url
        );
    } else {
        println!("You have the latest version ({VERSION}).");
    }
    Ok(0)
}

fn file_name_of(path: &str) -> String {
    path.rsplit(['/', '\\']).next().unwrap_or(path).to_string()
}

fn cmd_report(args: ReportArgs) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let settings = ctx.load_settings();

    let details = if let Some(id) = args.detection_id {
        let record = ctx
            .db
            .get_detection(id)?
            .with_context(|| format!("no detection with ID {id} (see `openav detections`)"))?;
        ReportDetails {
            sha256: record
                .sha256
                .clone()
                .context("this detection has no SHA-256")?,
            file_name: file_name_of(&record.file_path),
            file_size: None,
            detection: record.detection_name,
            notes: String::new(),
        }
    } else if let Some(file) = &args.file {
        let engine = ctx.load_engine(&settings)?;
        let report = engine.scan_file(file);
        let sha256 = report
            .sha256
            .clone()
            .map_or_else(|| sha256_file(file), Ok)?;
        ReportDetails {
            sha256,
            file_name: file_name_of(&file.display().to_string()),
            file_size: Some(fs::metadata(file)?.len()),
            detection: if report.verdict.is_threat() {
                report.detection_name()
            } else {
                "Undetected".to_string()
            },
            notes: String::new(),
        }
    } else {
        bail!("give a detection ID (see `openav detections`) or --file <path>");
    };

    let url = if args.false_positive {
        github_api::false_positive_url(&settings.community_repo, &details)
    } else {
        github_api::malware_report_url(&settings.community_repo, &details)
    };
    println!("Review and submit the report on GitHub. Only the hash, file name and detection are shared:");
    println!("{url}");
    if !args.print_only {
        if let Err(err) = github_api::open_in_browser(&url) {
            eprintln!("{err:#}");
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------------------
// Repair
// ---------------------------------------------------------------------------

fn cmd_repair(command: RepairCommand) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    match command {
        RepairCommand::Scan => {
            let engine = ctx.load_engine(&ctx.load_settings())?;
            let findings = repair::assess(repair::enumerate_persistence(), &engine);
            let mut problems = 0;
            println!("Autostart entries ({}):", findings.len());
            for finding in &findings {
                let label = match finding.status {
                    FindingStatus::Clean => "ok        ",
                    FindingStatus::Orphaned => "ORPHANED  ",
                    FindingStatus::Suspicious => "SUSPICIOUS",
                    FindingStatus::Malicious => "MALICIOUS ",
                };
                if finding.status != FindingStatus::Clean {
                    problems += 1;
                }
                println!(
                    "  {label} [{}] {} -> {}",
                    finding.entry.id, finding.entry.name, finding.entry.command
                );
                println!("             in {}", finding.entry.source);
                for reason in &finding.reasons {
                    println!("             - {reason}");
                }
            }
            match repair::check_hosts_file() {
                Ok(hosts) if hosts.is_empty() => println!("Hosts file: ok"),
                Ok(hosts) => {
                    problems += hosts.len();
                    println!("Hosts file: {} suspicious redirects (fix with `openav repair hosts --fix`)", hosts.len());
                    for finding in hosts {
                        println!("  line {}: {}", finding.line_number, finding.line);
                    }
                }
                Err(err) => println!("Hosts file: {err:#}"),
            }
            if problems > 0 {
                println!("Remove an entry with `openav repair remove <id>` (it can be undone).");
            }
            Ok(if problems > 0 { 1 } else { 0 })
        }
        RepairCommand::Remove { id } => {
            let entry = repair::enumerate_persistence()
                .into_iter()
                .find(|entry| entry.id == id)
                .with_context(|| {
                    format!("no autostart entry with ID {id} (run `openav repair scan`)")
                })?;
            let backup = repair::remove_entry(&entry, &ctx.paths.repair_backups_dir(), &ctx.vault)?;
            println!(
                "Removed {} (undo with `openav repair undo {}`)",
                backup.description, backup.id
            );
            Ok(0)
        }
        RepairCommand::Undo { backup_id } => {
            repair::undo_removal(&backup_id, &ctx.paths.repair_backups_dir(), &ctx.vault)?;
            println!("Restored entry from backup {backup_id}");
            Ok(0)
        }
        RepairCommand::Backups => {
            let backups = repair::list_backups(&ctx.paths.repair_backups_dir());
            if backups.is_empty() {
                println!("No repair backups.");
            }
            for backup in backups {
                println!(
                    "{}  {}  {}",
                    backup.id, backup.created_at, backup.description
                );
            }
            Ok(0)
        }
        RepairCommand::Hosts { fix } => {
            let findings = repair::check_hosts_file()?;
            if findings.is_empty() {
                println!(
                    "No tampering found in {}",
                    repair::hosts_file_path().display()
                );
                return Ok(0);
            }
            for finding in &findings {
                println!(
                    "line {}: {} redirects {}",
                    finding.line_number, finding.address, finding.domain
                );
            }
            if fix {
                let fixed = repair::repair_hosts_file(&ctx.paths.repair_backups_dir())?;
                println!(
                    "Disabled {fixed} lines (backup saved in {}).",
                    ctx.paths.repair_backups_dir().display()
                );
                Ok(0)
            } else {
                Ok(1)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Machine learning
// ---------------------------------------------------------------------------

fn cmd_ml(command: MlCommand) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    match command {
        MlCommand::Info => {
            let engine = ctx.load_engine(&ctx.load_settings())?;
            println!("ML status: {}", engine.info().ml_status);
            if let Some(model) = engine.ml_model() {
                println!("Model file: {}", model.model_path().display());
                println!(
                    "Manifest:\n{}",
                    serde_json::to_string_pretty(model.manifest())?
                );
            }
            println!(
                "Feature set: {} ({} features)",
                features::FEATURE_VERSION,
                features::FEATURE_COUNT
            );
            Ok(0)
        }
        MlCommand::Extract { dir, label, out } => cmd_ml_extract(&ctx, &dir, label, &out),
        MlCommand::Predict { file } => {
            let engine = ctx.load_engine(&ctx.load_settings())?;
            let model = engine
                .ml_model()
                .with_context(|| format!("no ML model loaded: {}", engine.info().ml_status))?;
            let data = fs::read(&file)?;
            let name = file_name_of(&file.display().to_string());
            let analysis = file_analyzer::analyze(&name, &data);
            match model.predict(&analysis, &data)? {
                Some(probability) => println!(
                    "{}: malicious probability {:.4} (threshold {:.2})",
                    file.display(),
                    probability,
                    model.threshold()
                ),
                None => println!(
                    "The model does not apply to {} files (it handles: {})",
                    analysis.kind.as_str(),
                    model.manifest().file_kinds.join(", ")
                ),
            }
            Ok(0)
        }
        MlCommand::Train { data, out, extra } => cmd_ml_train(&ctx, &data, out, &extra),
    }
}

fn cmd_ml_extract(ctx: &AppContext, dir: &Path, label: LabelArg, out: &Path) -> Result<i32> {
    let settings = ctx.load_settings();
    let max_size = settings.max_file_size_bytes();
    let label_value = match label {
        LabelArg::Malicious => 1,
        LabelArg::Benign => 0,
    };

    let write_header = !out.exists() || fs::metadata(out)?.len() == 0;
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(out)
        .with_context(|| format!("cannot write {}", out.display()))?;
    let mut writer = BufWriter::new(file);
    if write_header {
        writeln!(
            writer,
            "sha256,label,{}",
            features::feature_names().join(",")
        )?;
    }

    let mut rows = 0usize;
    for entry in WalkDir::new(dir).into_iter().filter_map(|e| e.ok()) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(data) = fs::read(entry.path()) else {
            continue;
        };
        if data.is_empty() || data.len() as u64 > max_size {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        let analysis = file_analyzer::analyze(&name, &data);
        let vector = features::extract(&analysis, &data);
        write!(writer, "{},{label_value}", sha256_hex(&data))?;
        for value in vector {
            write!(writer, ",{value}")?;
        }
        writeln!(writer)?;
        rows += 1;
        if rows.is_multiple_of(500) {
            eprint!("\r  {rows} files");
        }
    }
    writer.flush()?;
    eprintln!();
    println!(
        "Wrote {rows} rows ({}) to {}",
        features::FEATURE_VERSION,
        out.display()
    );
    Ok(0)
}

fn find_python() -> Option<&'static str> {
    ["python3", "python", "py"].into_iter().find(|candidate| {
        ProcessCommand::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    })
}

fn cmd_ml_train(
    ctx: &AppContext,
    data: &[PathBuf],
    out: Option<PathBuf>,
    extra: &[String],
) -> Result<i32> {
    let script = ctx.paths.training_script();
    if !script.is_file() {
        bail!(
            "training script not found at {} (it ships in the source repository under training/)",
            script.display()
        );
    }
    let python =
        find_python().context("Python 3 was not found on PATH (see docs/ml-training.md)")?;
    let out = out.unwrap_or_else(|| ctx.paths.user_models_dir().join("openav-ml.onnx"));
    let status = ProcessCommand::new(python)
        .arg(&script)
        .arg("--data")
        .args(data)
        .arg("--out")
        .arg(&out)
        .args(extra)
        .status()
        .context("failed to start the training script")?;
    if !status.success() {
        bail!("training failed ({status})");
    }
    println!(
        "Model saved to {}. OpenAV will use it on the next scan.",
        out.display()
    );
    Ok(0)
}

// ---------------------------------------------------------------------------
// Status, self-test, settings
// ---------------------------------------------------------------------------

fn cmd_info() -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let settings = ctx.load_settings();
    let engine = ctx.load_engine(&settings)?;
    let info = engine.info();
    println!("OpenAV {VERSION}");
    println!("Data directory:      {}", ctx.paths.data_dir.display());
    println!("Resource directory:  {}", ctx.paths.resource_dir.display());
    println!(
        "Signatures:          version {} ({})",
        info.signature_version, info.signature_origin
    );
    println!("Hash signatures:     {}", info.hash_signatures);
    println!("Allowlisted hashes:  {}", info.allowlisted_hashes);
    println!("YARA rules:          {}", info.yara_rules);
    for rejected in &info.rejected_rule_files {
        println!("  rejected: {rejected}");
    }
    println!(
        "Heuristics:          {}",
        if info.heuristics_enabled { "on" } else { "off" }
    );
    println!("ML model:            {}", info.ml_status);
    println!(
        "C++ acceleration:    {}",
        if info.native_acceleration {
            "yes"
        } else {
            "no (Rust fallback)"
        }
    );
    println!("Quarantined files:   {}", ctx.vault.list()?.len());
    println!(
        "Community repo:      {}",
        github_api::repository_url(&settings.community_repo)
    );
    Ok(0)
}

fn cmd_self_test() -> Result<i32> {
    let ctx = AppContext::open(None)?;
    let engine = ctx.load_engine(&ctx.load_settings())?;
    let results = selftest::run(&ctx, &engine);
    let mut failed = 0;
    for result in &results {
        if !result.passed {
            failed += 1;
        }
        println!(
            "[{}] {}: {}",
            if result.passed { "PASS" } else { "FAIL" },
            result.name,
            result.detail
        );
    }
    println!(
        "{} of {} checks passed",
        results.len() - failed,
        results.len()
    );
    Ok(if failed == 0 { 0 } else { 1 })
}

fn cmd_config(command: ConfigCommand) -> Result<i32> {
    let ctx = AppContext::open(None)?;
    match command {
        ConfigCommand::Show => println!("{}", serde_json::to_string_pretty(&ctx.load_settings())?),
        ConfigCommand::Path => println!("{}", ctx.paths.settings_file().display()),
        ConfigCommand::Set { key, value } => {
            let mut json = serde_json::to_value(ctx.load_settings())?;
            let object = json
                .as_object_mut()
                .context("settings are not a JSON object")?;
            if !object.contains_key(&key) {
                let known: Vec<&String> = object.keys().collect();
                bail!("unknown setting '{key}'; known settings: {known:?}");
            }
            // Accept JSON values (true, 3, ["a"]) and fall back to a plain string.
            let parsed = serde_json::from_str(&value).unwrap_or(serde_json::Value::String(value));
            object.insert(key.clone(), parsed);
            let settings: Settings = serde_json::from_value(json)
                .with_context(|| format!("invalid value for '{key}'"))?;
            ctx.save_settings(&settings)?;
            println!("Saved {key}.");
        }
        ConfigCommand::Reset => {
            ctx.save_settings(&Settings::default())?;
            println!("Settings reset to defaults.");
        }
    }
    Ok(0)
}
