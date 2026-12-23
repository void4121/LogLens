//! Compares stored evidence with the SHA-256 recorded when it was added.
use crate::Evidence;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fs, io, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Integrity {
    Unchanged,
    Changed,
    Missing,
    /// No hash was recorded, so there is nothing to compare with.
    Unverified,
}

pub fn matches_recorded_hash(evidence: &Evidence, bytes: &[u8]) -> bool {
    let recorded = evidence.sha256.trim();
    recorded.is_empty() || recorded.eq_ignore_ascii_case(&format!("{:x}", Sha256::digest(bytes)))
}

/// Hashes the stored file in small pieces, so large evidence is never held in memory.
pub fn check(folder: &Path, evidence: &Evidence) -> Integrity {
    let Ok(mut file) = fs::File::open(folder.join(&evidence.id)) else {
        return Integrity::Missing;
    };
    let recorded = evidence.sha256.trim();
    if recorded.is_empty() {
        return Integrity::Unverified;
    }
    let mut hasher = Sha256::new();
    if io::copy(&mut file, &mut hasher).is_err() {
        return Integrity::Missing;
    }
    if recorded.eq_ignore_ascii_case(&format!("{:x}", hasher.finalize())) {
        Integrity::Unchanged
    } else {
        Integrity::Changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_files_are_compared_with_the_recorded_hash() {
        let dir = std::env::temp_dir().join(format!("loglens-evidence-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let mut evidence = Evidence {
            id: "e1".into(),
            sha256: format!("{:X}", Sha256::digest(b"original")),
            ..Default::default()
        };
        assert_eq!(check(&dir, &evidence), Integrity::Missing);
        fs::write(dir.join("e1"), b"original").unwrap();
        assert_eq!(check(&dir, &evidence), Integrity::Unchanged);
        assert!(matches_recorded_hash(&evidence, b"original"));
        fs::write(dir.join("e1"), b"tampered").unwrap();
        assert_eq!(check(&dir, &evidence), Integrity::Changed);
        assert!(!matches_recorded_hash(&evidence, b"tampered"));
        evidence.sha256.clear();
        assert_eq!(check(&dir, &evidence), Integrity::Unverified);
        fs::remove_dir_all(&dir).unwrap();
    }
}
