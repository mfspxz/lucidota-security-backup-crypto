//! backup-crypto as an organelle (Tier A native migration).
//!
//! Two ops over sealed directory archives (ChaCha20-Poly1305 secretbox via
//! cute-e2ee; restore verifies every file's BLAKE3 hash BEFORE writing):
//!   backup  {src_dir, key_b64}            -> sealed blob (ReadOnly)
//!   restore {blob_b64, key_b64, dest_dir} -> files (Write, cap backup.restore)
//!
//! Execution personality: fs = caller-supplied src/dest dirs only; no
//! network. Secret policy: the 256-bit key arrives per-call from the caller's
//! vault (never env, never persisted, never in the manifest), is zeroized
//! after use. Restore commits nothing unless every hash verifies — a
//! tampered archive yields zero partial output.
//! Resource envelope: 2 cpu, 512 MB, 300 s wall-time.
//! Kill semantics: suspend-first; suspend = no-op (no durable organelle
//! state); kill = drop in-flight; a killed restore leaves no partial files
//! because restore verifies before writing.

use organelle_host::{CallContext, HostRef, Organelle, OrganelleError};
use organelle_manifest::{
    Authority, Contract, MutationClass, OrganelleManifest, ReceiptPolicy, Transport, Valence,
    MANIFEST_SCHEMA_VERSION, RECEIPT_ALGORITHM,
};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;

use base64::prelude::*;
use zeroize::Zeroize;

const RESTORE_CAP: &str = "backup.restore";

fn b64d(s: &str) -> Result<Vec<u8>, OrganelleError> {
    BASE64_STANDARD
        .decode(s)
        .map_err(|e| OrganelleError::failed(format!("bad base64: {e}")))
}

fn str_field(input: &Value, name: &str) -> Result<String, OrganelleError> {
    input
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| OrganelleError::failed(format!("missing string field '{name}'")))
}

fn key32(input: &Value) -> Result<[u8; 32], OrganelleError> {
    let raw = b64d(&str_field(input, "key_b64")?)?;
    if raw.len() != 32 {
        return Err(OrganelleError::failed("key_b64 must decode to 32 bytes"));
    }
    let mut b = [0u8; 32];
    b.copy_from_slice(&raw);
    Ok(b)
}

fn manifest() -> OrganelleManifest {
    OrganelleManifest {
        schema_version: MANIFEST_SCHEMA_VERSION.to_string(),
        name: "backup-crypto".to_string(),
        codon: "bu".to_string(),
        version: "0.1.0".to_string(),
        description: "sealed directory backups: encrypt, hash-verify, restore (organelle)".to_string(),
        contracts: vec![
            Contract {
                op: "backup".to_string(),
                description: "seal a directory into one encrypted blob".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["src_dir", "key_b64"],
                    "properties": {
                        "src_dir": {"type": "string"},
                        "key_b64": {"type": "string"}
                    }
                }),
                mutation_class: None, // organelle-level ReadOnly
                required_capability: None,
            },
            Contract {
                op: "restore".to_string(),
                description: "verify hashes then restore a sealed blob to a directory".to_string(),
                input_schema: serde_json::json!({
                    "type": "object",
                    "required": ["blob_b64", "key_b64", "dest_dir"],
                    "properties": {
                        "blob_b64": {"type": "string"},
                        "key_b64": {"type": "string"},
                        "dest_dir": {"type": "string"}
                    }
                }),
                mutation_class: Some(MutationClass::Write),
                required_capability: Some(RESTORE_CAP.to_string()),
            },
        ],
        authority: Authority {
            mutation_class: MutationClass::ReadOnly,
            declared_valence: Valence::Candidate, // touches caller filesystems
            required_capability: None,
            granted_capabilities: vec![],
        },
        transports: Transport::all().to_vec(),
        receipt_policy: ReceiptPolicy {
            content_addressed: true,
            algorithm: RECEIPT_ALGORITHM.to_string(),
            chain: true,
        },
    }
}

pub struct BackupCryptoOrganelle {
    manifest: OrganelleManifest,
}

pub fn organelle() -> Arc<dyn Organelle> {
    Arc::new(BackupCryptoOrganelle { manifest: manifest() })
}

impl Organelle for BackupCryptoOrganelle {
    fn manifest(&self) -> OrganelleManifest {
        self.manifest.clone()
    }

    fn handle(
        &self,
        _ctx: &CallContext,
        _host: &dyn HostRef,
        op: &str,
        input: Value,
    ) -> Result<Value, OrganelleError> {
        match op {
            "backup" => {
                let src = PathBuf::from(str_field(&input, "src_dir")?);
                let mut kb = key32(&input)?;
                let blob = crate::backup(&src, &kb)
                    .map_err(|e| OrganelleError::failed(format!("backup failed: {e}")))?;
                kb.zeroize();
                Ok(serde_json::json!({
                    "blob_b64": BASE64_STANDARD.encode(&blob),
                    "blob_bytes": blob.len(),
                }))
            }
            "restore" => {
                let dest = PathBuf::from(str_field(&input, "dest_dir")?);
                let blob = b64d(&str_field(&input, "blob_b64")?)?;
                let mut kb = key32(&input)?;
                let files = crate::restore(&blob, &kb, &dest)
                    .map_err(|e| OrganelleError::failed(format!("restore failed: {e}")))?;
                kb.zeroize();
                Ok(serde_json::json!({
                    "files": files,
                    "file_count": files.len(),
                }))
            }
            _ => Err(OrganelleError::not_found(format!("unknown op {op}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use organelle_host::Host;
    use organelle_manifest::validate_manifest_json;

    fn manifest_json() -> Value {
        let txt = include_str!("../organelles/backup-crypto.manifest.json");
        serde_json::from_str(txt).expect("manifest JSON parses")
    }

    #[test]
    fn static_manifest_validates() {
        let v = manifest_json();
        let m = validate_manifest_json(&v).expect("static manifest must validate");
        assert_eq!(m.name, "backup-crypto");
        assert_eq!(m.codon, "bu");
        // fail-closed: the Write contract declares its capability
        let (mc, cap) = m.authority_for("restore");
        assert_eq!(mc, MutationClass::Write);
        assert_eq!(cap, Some(RESTORE_CAP));
    }

    #[test]
    fn rust_manifest_matches_static_json() {
        let from_rust = serde_json::to_value(manifest()).unwrap();
        let from_file = manifest_json();
        assert_eq!(from_rust, from_file, "Rust manifest() and organelles/*.json must agree");
    }

    #[test]
    fn registers_and_serves_through_host_with_receipts() {
        let host = Host::new();
        host.register(organelle()).expect("registration must succeed");
        let restorer = CallContext::new("backup-test", vec![RESTORE_CAP.to_string()]);
        let reader = CallContext::new("backup-test", vec![]);

        // build a small source tree in temp (ephemeral, cleaned after)
        let src = std::env::temp_dir().join("bc-org-src");
        let dest = std::env::temp_dir().join("bc-org-dest");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dest);
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("note.txt"), b"back me up").unwrap();
        let key_b64 = BASE64_STANDARD.encode([9u8; 32]);

        let b = host
            .call(
                &reader,
                "bu",
                "backup",
                serde_json::json!({"src_dir": src.to_string_lossy(), "key_b64": key_b64}),
            )
            .expect("backup");
        let blob_b64 = b.output["blob_b64"].as_str().unwrap().to_string();
        assert!(b.output["blob_bytes"].as_u64().unwrap() > 0);

        // restore without the capability is denied at the host boundary
        assert!(host
            .call(
                &reader,
                "bu",
                "restore",
                serde_json::json!({"blob_b64": blob_b64, "key_b64": key_b64, "dest_dir": dest.to_string_lossy()}),
            )
            .is_err());

        // with the capability: restore round-trips
        let r = host
            .call(
                &restorer,
                "bu",
                "restore",
                serde_json::json!({"blob_b64": blob_b64, "key_b64": key_b64, "dest_dir": dest.to_string_lossy()}),
            )
            .expect("restore");
        assert_eq!(r.output["file_count"], serde_json::json!(1));
        assert_eq!(
            std::fs::read(dest.join("note.txt")).unwrap(),
            b"back me up".to_vec()
        );

        // tampered blob -> clean failure, zero partial output
        let mut bad = BASE64_STANDARD.decode(&blob_b64).unwrap();
        let mid = bad.len() / 2;
        bad[mid] ^= 0xFF;
        let bad_dest = std::env::temp_dir().join("bc-org-baddest");
        let _ = std::fs::remove_dir_all(&bad_dest);
        assert!(host
            .call(
                &restorer,
                "bu",
                "restore",
                serde_json::json!({
                    "blob_b64": BASE64_STANDARD.encode(&bad),
                    "key_b64": key_b64,
                    "dest_dir": bad_dest.to_string_lossy()
                }),
            )
            .is_err());
        assert!(!bad_dest.join("note.txt").exists());

        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&bad_dest);

        let n = host.verify_chain().expect("receipt chain must verify");
        assert!(n >= 5, "register + 4 calls = >=5 receipts, got {n}");
    }
}
