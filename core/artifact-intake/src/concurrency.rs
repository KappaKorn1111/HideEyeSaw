//! Concurrent intake job limiting.

use crate::error::{IntakeError, QuarantineReason};
use crate::limits::IntakeLimits;
use std::sync::atomic::{AtomicU32, Ordering};

static ACTIVE_INTAKE_JOBS: AtomicU32 = AtomicU32::new(0);

/// RAII guard that holds one concurrent intake job slot.
#[derive(Debug)]
pub struct IntakeJobPermit {
    released: bool,
}

impl IntakeJobPermit {
    /// Acquire a permit under `limits.max_concurrent_intake_jobs`.
    ///
    /// # Errors
    /// Returns a quarantine error when the concurrency ceiling is reached.
    pub fn acquire(limits: &IntakeLimits) -> Result<Self, IntakeError> {
        let max = limits.max_concurrent_intake_jobs.max(1);
        loop {
            let current = ACTIVE_INTAKE_JOBS.load(Ordering::SeqCst);
            if current >= max {
                return Err(IntakeError::quarantine_rule(
                    QuarantineReason::EntryLimitExceeded,
                    format!("max_concurrent_intake_jobs ({max}) already active"),
                    "max_concurrent_intake_jobs",
                ));
            }
            match ACTIVE_INTAKE_JOBS.compare_exchange(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Ok(Self { released: false });
                }
                Err(_) => continue,
            }
        }
    }

    /// Active job count (tests / diagnostics).
    #[must_use]
    pub fn active_count() -> u32 {
        ACTIVE_INTAKE_JOBS.load(Ordering::SeqCst)
    }
}

impl Drop for IntakeJobPermit {
    fn drop(&mut self) {
        if !self.released {
            self.released = true;
            ACTIVE_INTAKE_JOBS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::IntakeLimits;

    #[test]
    fn enforces_max_concurrent_intake_jobs() {
        let mut limits = IntakeLimits::test_tight();
        limits.max_concurrent_intake_jobs = 1;
        let first = IntakeJobPermit::acquire(&limits).unwrap();
        let second = IntakeJobPermit::acquire(&limits).unwrap_err();
        assert!(matches!(
            second,
            IntakeError::Quarantined {
                reason: QuarantineReason::EntryLimitExceeded,
                ..
            }
        ));
        drop(first);
        let third = IntakeJobPermit::acquire(&limits).unwrap();
        drop(third);
    }
}
