//! sec-012 Backup encryption.
//!
//! A directory becomes one encrypted blob:
//! `[manifest_len:u32 BE][manifest JSON][file bytes...]`, all sealed with
//! `cute-e2ee::secretbox_seal` (ChaCha20-Poly1305, 256-bit key).
//! Restore decrypts, then verifies every file's BLAKE3 hash from the manifest
//! BEFORE writing anything — a tampered archive yields zero partial output.

use cute_e2ee::{secretbox_open, secretbox_seal, E2eeError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

pub mod organelle;

#[derive(Error, Debug)]
pub enum BackupError {
    #[error("crypto: {0}")]
    Crypto(#[from] E2eeError),
    #[error("io: {0}")]
    Io(String),
    #[error("bad archive format")]
    BadFormat,
    #[error("file hash mismatch: {0}")]
    HashMismatch(String),
    #[error("path escapes destination: {0}")]
    PathEscape(String),
}

impl From<std::io::Error> for BackupError {
    fn from(e: std::io::Error) -> Self {
        BackupError::Io(e.to_string())
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct FileEntry {
    path: String, // relative, forward slashes
    size: u64,
    blake3: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct Manifest {
    version: u32,
    files: Vec<FileEntry>,
}

/// Create an encrypted backup of `src_dir`. Returns the sealed blob.
pub fn backup(src_dir: &Path, key: &[u8; 32]) -> Result<Vec<u8>, BackupError> {
    let mut files: Vec<FileEntry> = Vec::new();
    let mut blobs: Vec<Vec<u8>> = Vec::new();
    let mut entries: Vec<PathBuf> = WalkDir::new(src_dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.path().to_path_buf())
        .collect();
    entries.sort();
    for p in entries {
        let rel = p
            .strip_prefix(src_dir)
            .map_err(|_| BackupError::BadFormat)?
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = std::fs::read(&p)?;
        files.push(FileEntry {
            path: rel,
            size: bytes.len() as u64,
            blake3: cute_e2ee::hash_hex(&bytes),
        });
        blobs.push(bytes);
    }
    let manifest = Manifest { version: 1, files };
    let mjson = serde_json::to_vec(&manifest).map_err(|e| BackupError::Io(e.to_string()))?;
    let mut plain = Vec::new();
    plain.extend_from_slice(&(mjson.len() as u32).to_be_bytes());
    plain.extend_from_slice(&mjson);
    for b in &blobs {
        plain.extend_from_slice(b);
    }
    Ok(secretbox_seal(key, &plain)?)
}

/// Restore a backup into `dest_dir`. Verifies hashes before writing anything.
pub fn restore(blob: &[u8], key: &[u8; 32], dest_dir: &Path) -> Result<Vec<String>, BackupError> {
    let plain = secretbox_open(key, blob)?;
    if plain.len() < 4 {
        return Err(BackupError::BadFormat);
    }
    let mlen = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
    if plain.len() < 4 + mlen {
        return Err(BackupError::BadFormat);
    }
    let manifest: Manifest =
        serde_json::from_slice(&plain[4..4 + mlen]).map_err(|_| BackupError::BadFormat)?;
    if manifest.version != 1 {
        return Err(BackupError::BadFormat);
    }
    // Slice out blobs and verify BEFORE touching the filesystem.
    let mut off = 4 + mlen;
    let mut verified: Vec<(String, Vec<u8>)> = Vec::new();
    for f in &manifest.files {
        let end = off + f.size as usize;
        if end > plain.len() {
            return Err(BackupError::BadFormat);
        }
        let bytes = &plain[off..end];
        if cute_e2ee::hash_hex(bytes) != f.blake3 {
            return Err(BackupError::HashMismatch(f.path.clone()));
        }
        // Path traversal guard.
        let rel = Path::new(&f.path);
        if rel.is_absolute() || rel.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            return Err(BackupError::PathEscape(f.path.clone()));
        }
        verified.push((f.path.clone(), bytes.to_vec()));
        off = end;
    }
    if off != plain.len() {
        return Err(BackupError::BadFormat); // trailing garbage
    }
    // All verified — now write.
    let mut written = Vec::new();
    for (rel, bytes) in verified {
        let dest = dest_dir.join(&rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, &bytes)?;
        written.push(rel);
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmpdir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("backup-scan-{}", tag));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn plant(dir: &Path, rel: &str, content: &[u8]) {
        let p = dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(content).unwrap();
    }

    const KEY: [u8; 32] = [9u8; 32];

    #[test]
    fn roundtrip_nested() {
        let src = tmpdir("rt-src");
        plant(&src, "a.txt", b"hello");
        plant(&src, "sub/b.txt", b"world");
        plant(&src, "sub/deep/c.bin", &[0, 1, 2, 255]);
        let blob = backup(&src, &KEY).unwrap();
        let dest = tmpdir("rt-dest");
        let written = restore(&blob, &KEY, &dest).unwrap();
        assert_eq!(written.len(), 3);
        assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"hello");
        assert_eq!(std::fs::read(dest.join("sub/deep/c.bin")).unwrap(), &[0, 1, 2, 255]);
    }

    #[test]
    fn roundtrip_empty_dir() {
        let src = tmpdir("empty-src");
        let blob = backup(&src, &KEY).unwrap();
        let dest = tmpdir("empty-dest");
        assert!(restore(&blob, &KEY, &dest).unwrap().is_empty());
    }

    #[test]
    fn wrong_key_fails() {
        let src = tmpdir("wk-src");
        plant(&src, "a.txt", b"data");
        let blob = backup(&src, &KEY).unwrap();
        let dest = tmpdir("wk-dest");
        assert!(restore(&blob, &[8u8; 32], &dest).is_err());
        // and nothing was written
        assert!(std::fs::read_dir(&dest).unwrap().next().is_none());
    }

    #[test]
    fn tampered_blob_fails() {
        let src = tmpdir("tp-src");
        plant(&src, "a.txt", b"data");
        let mut blob = backup(&src, &KEY).unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        let dest = tmpdir("tp-dest");
        assert!(restore(&blob, &KEY, &dest).is_err());
    }

    #[test]
    fn truncated_blob_fails() {
        let src = tmpdir("tr-src");
        plant(&src, "a.txt", b"data");
        let blob = backup(&src, &KEY).unwrap();
        let dest = tmpdir("tr-dest");
        assert!(restore(&blob[..blob.len() / 2], &KEY, &dest).is_err());
    }

    #[test]
    fn blob_reveals_nothing() {
        let src = tmpdir("op-src");
        plant(&src, "secret.txt", b"top secret backup content");
        let blob = backup(&src, &KEY).unwrap();
        let s = String::from_utf8_lossy(&blob);
        assert!(!s.contains("top secret backup content"));
        assert!(!s.contains("secret.txt"));
    }

    #[test]
    fn backups_are_randomized() {
        let src = tmpdir("rz-src");
        plant(&src, "a.txt", b"same");
        assert_ne!(backup(&src, &KEY).unwrap(), backup(&src, &KEY).unwrap());
    }
}
