//! Privileged TUN helper daemon library for `relay-box` desktop.
//!
//! Exposes OS-native IPC (`server`), strict `sing-box` execution and SHA-256
//! pinning (`runner`), transactional OS DNS backup & crash recovery
//! (`net_backup`), and launchd/systemd manifest generators (`install`).

pub mod install;
pub mod net_backup;
pub mod runner;
pub mod server;

use std::fs;
use std::io;
use std::path::Path;

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let ba = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ba ^ bb);
    }
    diff == 0
}

/// Rejects `path` if it exists as a symbolic link.
pub fn reject_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(format!("refusing to follow symlink at {}", path.display()))
        }
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("stat failed for {}: {err}", path.display())),
    }
}
