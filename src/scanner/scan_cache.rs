//! Scan cache for Boost mode: remembers files that were scanned clean so unchanged files
//! can be skipped next time.
//!
//! A cached result is trusted only if **all** of these still match:
//! * the engine fingerprint (OpenAV version, settings, every rule/signature file, the
//!   allowlist and the ML model — any signature update invalidates the whole cache);
//! * the file's path, size, last-modified time and creation time.
//!
//! Limitation: a program that already has write access can rewrite a file and then
//! restore both timestamps. Real-time protection still scans every write as it happens,
//! and a scan with Boost mode off always scans every file.
//!
//! Only clean results are cached; detected files are always rescanned.

use anyhow::Result;
use std::collections::HashMap;
use std::fs::Metadata;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::database::{CachedFile, Database};

/// The parts of a file's metadata that change when its content is rewritten.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub size: u64,
    pub modified_ns: i64,
    pub created_ns: Option<i64>,
}

impl FileStamp {
    /// `None` if the platform cannot report a modification time (then never cache).
    pub fn from_metadata(metadata: &Metadata) -> Option<Self> {
        Some(Self {
            size: metadata.len(),
            modified_ns: unix_nanos(metadata.modified().ok()?)?,
            created_ns: metadata.created().ok().and_then(unix_nanos),
        })
    }
}

fn unix_nanos(time: SystemTime) -> Option<i64> {
    let nanos = time.duration_since(UNIX_EPOCH).ok()?.as_nanos();
    i64::try_from(nanos).ok()
}

pub struct ScanCache {
    fingerprint: String,
    /// Clean files from earlier scans with the same fingerprint (empty when not reusing).
    known: HashMap<String, FileStamp>,
    /// Clean results from this scan, written back by [`ScanCache::save`].
    fresh: Mutex<Vec<CachedFile>>,
}

impl ScanCache {
    /// Loads earlier results when `reuse` is true (Boost mode). Without reuse the cache
    /// only records this scan's clean files, so a later Boost scan can benefit.
    pub fn open(db: &Database, fingerprint: &str, reuse: bool) -> Self {
        let known = if reuse {
            match db.load_scan_cache(fingerprint) {
                Ok(files) => files
                    .into_iter()
                    .map(|file| {
                        let stamp = FileStamp {
                            size: file.size,
                            modified_ns: file.modified_ns,
                            created_ns: file.created_ns,
                        };
                        (file.path, stamp)
                    })
                    .collect(),
                Err(err) => {
                    // A broken cache only costs speed, never safety: scan everything.
                    tracing::warn!("scan cache unavailable, scanning every file: {err:#}");
                    HashMap::new()
                }
            }
        } else {
            HashMap::new()
        };
        Self {
            fingerprint: fingerprint.to_string(),
            known,
            fresh: Mutex::new(Vec::new()),
        }
    }

    /// Number of cached clean files that can be skipped if unchanged.
    pub fn known_len(&self) -> usize {
        self.known.len()
    }

    /// True if `path` was scanned clean with the same engine and has not changed since.
    pub fn is_unchanged(&self, path: &Path, stamp: &FileStamp) -> bool {
        self.known.get(&cache_key(path)) == Some(stamp)
    }

    /// Remembers that `path` (with metadata `stamp` taken *before* it was read) is clean.
    pub fn record_clean(&self, path: &Path, stamp: FileStamp) {
        let entry = CachedFile {
            path: cache_key(path),
            size: stamp.size,
            modified_ns: stamp.modified_ns,
            created_ns: stamp.created_ns,
        };
        self.fresh
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(entry);
    }

    /// Writes this scan's clean results. Returns how many were stored.
    pub fn save(self, db: &Database) -> Result<usize> {
        let fresh = self
            .fresh
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        db.store_scan_cache(&self.fingerprint, &fresh)?;
        Ok(fresh.len())
    }
}

fn cache_key(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(size: u64, modified_ns: i64) -> FileStamp {
        FileStamp {
            size,
            modified_ns,
            created_ns: Some(1),
        }
    }

    #[test]
    fn reuses_only_matching_fingerprint_and_metadata() {
        let db = Database::open_in_memory().unwrap();
        let path = Path::new("/data/report.pdf");

        let first = ScanCache::open(&db, "engine-a", true);
        first.record_clean(path, stamp(100, 5));
        assert_eq!(first.save(&db).unwrap(), 1);

        let same_engine = ScanCache::open(&db, "engine-a", true);
        assert!(same_engine.is_unchanged(path, &stamp(100, 5)));
        assert!(
            !same_engine.is_unchanged(path, &stamp(101, 5)),
            "size changed"
        );
        assert!(!same_engine.is_unchanged(path, &stamp(100, 6)), "modified");
        assert!(!same_engine.is_unchanged(Path::new("/data/other"), &stamp(100, 5)));

        let new_signatures = ScanCache::open(&db, "engine-b", true);
        assert!(!new_signatures.is_unchanged(path, &stamp(100, 5)));
    }

    #[test]
    fn without_reuse_nothing_is_skipped_but_results_are_recorded() {
        let db = Database::open_in_memory().unwrap();
        let path = Path::new("/data/a.txt");
        let seed = ScanCache::open(&db, "engine", true);
        seed.record_clean(path, stamp(1, 1));
        seed.save(&db).unwrap();

        let normal = ScanCache::open(&db, "engine", false);
        assert!(!normal.is_unchanged(path, &stamp(1, 1)));
        assert_eq!(normal.known_len(), 0);
    }

    #[test]
    fn saving_with_new_fingerprint_drops_old_entries() {
        let db = Database::open_in_memory().unwrap();
        let old = ScanCache::open(&db, "old", true);
        old.record_clean(Path::new("/a"), stamp(1, 1));
        old.save(&db).unwrap();
        ScanCache::open(&db, "new", true).save(&db).unwrap();
        assert!(db.load_scan_cache("old").unwrap().is_empty());
    }
}
