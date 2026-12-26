//! Concurrent intake job limiting.
//!
//! Each workspace has `max_concurrent_intake_jobs` slots. On Unix a slot is an
//! advisory file lock, so the ceiling also holds across processes (each CLI
//! invocation is its own process) and the kernel frees a crashed job's slot.
//! Elsewhere slots are tracked per process.

use crate::error::{IntakeError, QuarantineReason};
use crate::limits::IntakeLimits;
use std::path::Path;

/// RAII guard holding one intake job slot.
#[derive(Debug)]
pub struct IntakeJobPermit {
    _slot: platform::Slot,
}

impl IntakeJobPermit {
    /// Take a free slot in `slot_dir`.
    ///
    /// # Errors
    /// Returns a limit error when every slot is taken.
    pub fn acquire(slot_dir: &Path, limits: &IntakeLimits) -> Result<Self, IntakeError> {
        std::fs::create_dir_all(slot_dir)
            .map_err(|err| IntakeError::Persistence(format!("job slot mkdir: {err}")))?;
        let max = limits.max_concurrent_intake_jobs;
        for index in 0..max {
            if let Some(slot) = platform::try_slot(slot_dir, index)? {
                return Ok(Self { _slot: slot });
            }
        }
        Err(IntakeError::quarantine_rule(
            QuarantineReason::EntryLimitExceeded,
            format!("max_concurrent_intake_jobs ({max}) already active"),
            "max_concurrent_intake_jobs",
        ))
    }
}

#[cfg(unix)]
mod platform {
    use super::{IntakeError, Path};
    use rustix::fs::FlockOperation;
    use rustix::io::Errno;

    /// Locked slot file; closing it releases the lock.
    pub(super) type Slot = std::fs::File;

    pub(super) fn try_slot(dir: &Path, index: u32) -> Result<Option<Slot>, IntakeError> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("slot-{index}.lock")))
            .map_err(|err| IntakeError::Persistence(format!("job slot open: {err}")))?;
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(Some(file)),
            Err(Errno::WOULDBLOCK) => Ok(None),
            Err(err) => Err(IntakeError::Persistence(format!("job slot lock: {err}"))),
        }
    }
}

#[cfg(not(unix))]
mod platform {
    use super::{IntakeError, Path};
    use std::collections::BTreeSet;
    use std::path::PathBuf;
    use std::sync::{Mutex, PoisonError};

    static HELD: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

    /// In-process slot.
    #[derive(Debug)]
    pub(super) struct Slot(PathBuf);

    impl Drop for Slot {
        fn drop(&mut self) {
            HELD.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.0);
        }
    }

    pub(super) fn try_slot(dir: &Path, index: u32) -> Result<Option<Slot>, IntakeError> {
        let key = std::fs::canonicalize(dir)
            .map_err(|err| IntakeError::Persistence(format!("job slot dir: {err}")))?
            .join(format!("slot-{index}"));
        let taken = HELD
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone());
        Ok(taken.then_some(Slot(key)))
    }
}
