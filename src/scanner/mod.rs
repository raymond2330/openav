//! Detection engines and scan orchestration.
//!
//! * [`engine`] combines all detectors into one [`engine::ScanEngine`].
//! * [`scan_job`] walks folders and scans in parallel (on-demand scans).
//! * [`realtime_monitor`] scans files as they are created or modified.
//! * [`usb_guard`] scans USB drives and other drives as soon as they are connected.

pub mod engine;
pub mod features;
pub mod hash_scanner;
pub mod heuristic_scanner;
pub mod indicators;
pub mod ml_scanner;
pub mod realtime_monitor;
pub mod scan_cache;
pub mod scan_job;
pub mod signature_scanner;
pub mod usb_guard;
pub mod verdict;
