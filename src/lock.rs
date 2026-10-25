//! §8.5 single-instance lock: exclusive non-blocking OS file lock adjacent to
//! the state DB, held for the process lifetime.

use fs2::FileExt;
use std::fs::{File, OpenOptions};
use std::path::Path;

use crate::error::{Result, SyncError};

pub struct ProcessLock {
    _file: File,
}

pub fn acquire(db_path: &Path) -> Result<ProcessLock> {
    let lock_path = db_path.with_extension("lock");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .append(false)
        .open(&lock_path)
        .map_err(|e| SyncError::Lock(format!("cannot open {}: {e}", lock_path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600));
    }
    file.try_lock_exclusive().map_err(|_| {
        SyncError::Lock(format!(
            "another sync instance holds {}",
            lock_path.display()
        ))
    })?;
    Ok(ProcessLock { _file: file })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_held_until_the_guard_is_dropped() {
        let directory =
            std::env::temp_dir().join(format!("dxdds-lock-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("state.sqlite");
        let guard = acquire(&path).unwrap();
        assert!(
            acquire(&path).is_err(),
            "second instance must not acquire the lock"
        );
        drop(guard);
        let guard = acquire(&path).expect("dropping the guard must release the lock");
        drop(guard);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
