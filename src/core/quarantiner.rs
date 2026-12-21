//! Quarantine vault.
//!
//! A quarantined file is moved into `<data dir>/quarantine/<id>.oavq`, XOR-encoded
//! so it can neither run nor be opened by accident, and is not re-detected by
//! other antivirus products. (This is neutralisation, not encryption.) Metadata is
//! stored in the database and in a `<id>.json` sidecar so the vault can be
//! recovered even if the database is lost. Restores are verified by SHA-256.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::core::database::Database;

const VAULT_KEY: &[u8] = b"OpenAV quarantine vault v1";
const VAULT_EXTENSION: &str = "oavq";
const CHUNK_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub detection: String,
    pub quarantined_at: String,
}

pub struct QuarantineVault {
    dir: PathBuf,
    db: Arc<Database>,
}

impl QuarantineVault {
    pub fn new(dir: PathBuf, db: Arc<Database>) -> Result<Self> {
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create quarantine vault {}", dir.display()))?;
        Ok(Self { dir, db })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Moves `path` into the vault. The original is removed only after the encoded copy
    /// and its metadata are safely written; on failure everything is rolled back.
    pub fn quarantine(&self, path: &Path, detection: &str) -> Result<QuarantineItem> {
        let original =
            fs::canonicalize(path).with_context(|| format!("cannot access {}", path.display()))?;
        let metadata = fs::metadata(&original)?;
        if !metadata.is_file() {
            bail!("{} is not a regular file", original.display());
        }
        if original.starts_with(fs::canonicalize(&self.dir)?) {
            bail!(
                "{} is already inside the quarantine vault",
                original.display()
            );
        }

        let staging = self.dir.join(format!("incoming-{}.tmp", unique_suffix()));
        let sha256 = match xor_copy(&original, &staging, Plaintext::Input) {
            Ok(hash) => hash,
            Err(err) => {
                let _ = fs::remove_file(&staging);
                return Err(err.context(format!("failed to read {}", original.display())));
            }
        };

        let item = QuarantineItem {
            id: format!("{}-{}", Utc::now().format("%Y%m%d%H%M%S%3f"), &sha256[..8]),
            original_path: display_path(&original),
            sha256,
            size: metadata.len(),
            detection: detection.to_string(),
            quarantined_at: Utc::now().to_rfc3339(),
        };

        let vault_file = self.vault_file(&item.id);
        let sidecar = self.sidecar_file(&item.id);
        if let Err(err) = self.store(&staging, &item) {
            let _ = fs::remove_file(&staging);
            let _ = fs::remove_file(&vault_file);
            let _ = fs::remove_file(&sidecar);
            return Err(err.context("failed to store file in the quarantine vault"));
        }

        if let Err(err) = remove_file_forcefully(&original) {
            // Roll back so the file is never tracked in two places.
            let _ = self.db.remove_quarantine(&item.id);
            let _ = fs::remove_file(&vault_file);
            let _ = fs::remove_file(&sidecar);
            return Err(anyhow::Error::from(err).context(format!(
                "could not remove {} (it may be running or locked; try again as administrator)",
                original.display()
            )));
        }

        tracing::info!("quarantined {} as {}", item.original_path, item.id);
        Ok(item)
    }

    /// Restores an item to `destination` (default: its original path) and removes it from the vault.
    pub fn restore(
        &self,
        id: &str,
        destination: Option<&Path>,
        overwrite: bool,
    ) -> Result<PathBuf> {
        let item = self.get(id)?;
        let target = destination
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(&item.original_path));
        if target.exists() && !overwrite {
            bail!(
                "{} already exists; restore to another location or allow overwriting",
                target.display()
            );
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }

        let file_name = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "restored".to_string());
        let staging = target.with_file_name(format!(".{file_name}.openav-restore"));
        let restored_hash = match xor_copy(&self.vault_file(id), &staging, Plaintext::Output) {
            Ok(hash) => hash,
            Err(err) => {
                let _ = fs::remove_file(&staging);
                return Err(err.context("failed to decode quarantined file"));
            }
        };
        if restored_hash != item.sha256 {
            let _ = fs::remove_file(&staging);
            bail!("integrity check failed for quarantine item {id}: vault file is damaged");
        }
        if overwrite && target.exists() {
            remove_file_forcefully(&target)?;
        }
        fs::rename(&staging, &target)
            .with_context(|| format!("failed to write {}", target.display()))?;

        self.forget(id)?;
        tracing::info!("restored quarantine item {id} to {}", target.display());
        Ok(target)
    }

    /// Permanently deletes a quarantined file.
    pub fn delete(&self, id: &str) -> Result<()> {
        self.get(id)?;
        self.forget(id)
    }

    pub fn get(&self, id: &str) -> Result<QuarantineItem> {
        validate_id(id)?;
        self.db
            .get_quarantine(id)?
            .with_context(|| format!("no quarantined item with id {id}"))
    }

    pub fn list(&self) -> Result<Vec<QuarantineItem>> {
        self.db.list_quarantine()
    }

    /// Moves the encoded staging file into place and records its metadata (sidecar + database).
    fn store(&self, staging: &Path, item: &QuarantineItem) -> Result<()> {
        fs::rename(staging, self.vault_file(&item.id))?;
        fs::write(
            self.sidecar_file(&item.id),
            serde_json::to_vec_pretty(item)?,
        )?;
        self.db.insert_quarantine(item)
    }

    fn forget(&self, id: &str) -> Result<()> {
        for file in [self.vault_file(id), self.sidecar_file(id)] {
            match fs::remove_file(&file) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        self.db.remove_quarantine(id)
    }

    fn vault_file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.{VAULT_EXTENSION}"))
    }

    fn sidecar_file(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }
}

/// Which side of the XOR transform is the original file (for hashing).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Plaintext {
    Input,
    Output,
}

/// Streams `src` to `dst` XOR-ing with the vault key; returns the SHA-256 of the plaintext side.
fn xor_copy(src: &Path, dst: &Path, plaintext: Plaintext) -> Result<String> {
    let mut reader = BufReader::new(File::open(src)?);
    let mut writer = BufWriter::new(File::create(dst)?);
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; CHUNK_SIZE];
    let mut offset = 0usize;

    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        let chunk = &mut buffer[..read];
        if plaintext == Plaintext::Input {
            hasher.update(&*chunk);
        }
        for (i, byte) in chunk.iter_mut().enumerate() {
            *byte ^= VAULT_KEY[(offset + i) % VAULT_KEY.len()];
        }
        if plaintext == Plaintext::Output {
            hasher.update(&*chunk);
        }
        writer.write_all(chunk)?;
        offset += read;
    }

    let file = writer.into_inner().map_err(|err| err.into_error())?;
    file.sync_all()?;
    Ok(hex::encode(hasher.finalize()))
}

/// Deletes a file, clearing the read-only attribute first if necessary.
fn remove_file_forcefully(path: &Path) -> std::io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    if permissions.readonly() {
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        let _ = fs::set_permissions(path, permissions);
    }
    fs::remove_file(path)
}

/// IDs become file names, so only allow the characters we generate.
fn validate_id(id: &str) -> Result<()> {
    let valid =
        !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    if !valid {
        bail!("invalid quarantine id: {id}");
    }
    Ok(())
}

/// Removes the `\\?\` prefix Windows adds to canonical paths (keeps UNC paths intact).
fn display_path(path: &Path) -> String {
    let text = path.display().to_string();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => rest.to_string(),
        _ => text,
    }
}

fn unique_suffix() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or_default()
    )
}
