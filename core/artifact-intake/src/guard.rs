//! Per-job resource accounting: time, memory, temporary storage, and concurrency.

use crate::error::{IntakeError, QuarantineReason};
use crate::limits::IntakeLimits;
use rustix::fs::{flock, FlockOperation};
use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Tracks one intake job against its limits.
///
/// Memory is accounted, not measured: callers charge the bytes they load and the
/// normalized data they retain.
#[derive(Debug)]
pub struct ResourceGuard {
    started: Instant,
    max_seconds: u64,
    max_memory: u64,
    memory: Cell<u64>,
    max_temp: u64,
    temp: Cell<u64>,
}

impl ResourceGuard {
    /// Start accounting for a job.
    #[must_use]
    pub fn start(limits: &IntakeLimits) -> Self {
        Self {
            started: Instant::now(),
            max_seconds: limits.max_processing_time_seconds,
            max_memory: limits.max_memory_bytes,
            memory: Cell::new(0),
            max_temp: limits.max_temporary_storage_bytes,
            temp: Cell::new(0),
        }
    }

    /// Fail once the processing-time limit has passed.
    ///
    /// # Errors
    /// Returns [`IntakeError::Timeout`].
    pub fn check_time(&self) -> Result<(), IntakeError> {
        if self.started.elapsed() > Duration::from_secs(self.max_seconds) {
            return Err(IntakeError::Timeout {
                seconds: self.max_seconds,
            });
        }
        Ok(())
    }

    /// Charge retained or loaded bytes against the memory limit.
    ///
    /// # Errors
    /// Returns a `memory_limit_exceeded` quarantine error.
    pub fn charge_memory(&self, bytes: u64) -> Result<(), IntakeError> {
        let total = self.memory.get().saturating_add(bytes);
        if total > self.max_memory {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::MemoryLimitExceeded,
                "accounted memory exceeds max_memory_bytes",
                "max_memory_bytes",
            ));
        }
        self.memory.set(total);
        Ok(())
    }

    /// Currently accounted memory, to be restored with [`Self::restore_memory`].
    #[must_use]
    pub fn memory(&self) -> u64 {
        self.memory.get()
    }

    /// Return to an earlier accounting level after dropping per-item data.
    pub fn restore_memory(&self, level: u64) {
        self.memory.set(level);
    }

    /// Bytes that may still be written to temporary storage.
    #[must_use]
    pub fn temp_remaining(&self) -> u64 {
        self.max_temp.saturating_sub(self.temp.get())
    }

    /// Charge bytes written to temporary storage.
    ///
    /// # Errors
    /// Returns a `size_limit_exceeded` quarantine error.
    pub fn charge_temp(&self, bytes: u64) -> Result<(), IntakeError> {
        if bytes > self.temp_remaining() {
            return Err(IntakeError::quarantine_rule(
                QuarantineReason::SizeLimitExceeded,
                "temporary storage exceeds max_temporary_storage_bytes",
                "max_temporary_storage_bytes",
            ));
        }
        self.temp.set(self.temp.get() + bytes);
        Ok(())
    }

    /// Return bytes after deleting a temporary file.
    pub fn release_temp(&self, bytes: u64) {
        self.temp.set(self.temp.get().saturating_sub(bytes));
    }
}

/// One of `max_concurrent_intake_jobs` slots, held through an advisory file lock.
///
/// The lock is released by the kernel if the process dies. The slot's scratch directory
/// belongs to whoever holds the lock, so leftovers from a crash are removed on acquire.
#[derive(Debug)]
pub struct JobSlot {
    _lock: fs::File,
    scratch: PathBuf,
}

impl JobSlot {
    /// Take a free slot under `temp_root`.
    ///
    /// # Errors
    /// Returns an `entry_limit_exceeded` error when every slot is busy, or I/O errors.
    pub fn acquire(temp_root: &Path, max_jobs: u32) -> Result<Self, IntakeError> {
        let io = |err: std::io::Error| IntakeError::Persistence(format!("job slot: {err}"));
        fs::create_dir_all(temp_root).map_err(io)?;
        for slot in 0..max_jobs {
            let lock = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(temp_root.join(format!("slot-{slot}.lock")))
                .map_err(io)?;
            match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    let scratch = temp_root.join(format!("slot-{slot}"));
                    if scratch.exists() {
                        fs::remove_dir_all(&scratch).map_err(io)?;
                    }
                    fs::create_dir(&scratch).map_err(io)?;
                    return Ok(Self {
                        _lock: lock,
                        scratch,
                    });
                }
                Err(rustix::io::Errno::WOULDBLOCK) => {}
                Err(err) => return Err(io(err.into())),
            }
        }
        Err(IntakeError::quarantine_rule(
            QuarantineReason::EntryLimitExceeded,
            "all intake job slots are busy",
            "max_concurrent_intake_jobs",
        ))
    }

    /// Scratch directory owned by this job.
    #[must_use]
    pub fn scratch(&self) -> &Path {
        &self.scratch
    }
}

impl Drop for JobSlot {
    fn drop(&mut self) {
        // A failed removal is retried by the next holder of this slot.
        let _ = fs::remove_dir_all(&self.scratch);
    }
}
