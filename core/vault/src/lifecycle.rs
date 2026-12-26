//! Vault artifact lifecycle transition enforcement.

use crate::error::VaultError;
use crate::types::VaultLifecycle;

const TABLE: &[(VaultLifecycle, &[VaultLifecycle])] = &[
    (VaultLifecycle::Received, &[VaultLifecycle::Hashing]),
    (VaultLifecycle::Hashing, &[VaultLifecycle::Validating]),
    (
        VaultLifecycle::Validating,
        &[
            VaultLifecycle::Stored,
            VaultLifecycle::Quarantined,
            VaultLifecycle::Rejected,
        ],
    ),
    (
        VaultLifecycle::Stored,
        &[
            VaultLifecycle::Verified,
            VaultLifecycle::Duplicate,
            VaultLifecycle::Quarantined,
        ],
    ),
    (
        VaultLifecycle::Verified,
        &[
            VaultLifecycle::Sealed,
            VaultLifecycle::Archived,
            VaultLifecycle::Quarantined,
        ],
    ),
    (
        VaultLifecycle::Duplicate,
        &[VaultLifecycle::Quarantined, VaultLifecycle::Archived],
    ),
    (
        VaultLifecycle::Quarantined,
        &[VaultLifecycle::Rejected, VaultLifecycle::Stored],
    ),
    (VaultLifecycle::Sealed, &[VaultLifecycle::Archived]),
    (VaultLifecycle::Archived, &[]),
    (VaultLifecycle::Rejected, &[]),
];

/// Assert a vault lifecycle transition is allowed.
///
/// Any active (non-terminal) state may transition to quarantined when integrity fails;
/// that path is also listed explicitly above for clarity.
///
/// # Errors
/// Returns [`VaultError::InvalidTransition`] when disallowed.
pub fn assert_vault_transition(from: VaultLifecycle, to: VaultLifecycle) -> Result<(), VaultError> {
    if from == to {
        return Ok(());
    }
    // Integrity failure escape hatch: any active state → quarantined.
    if to == VaultLifecycle::Quarantined
        && !matches!(from, VaultLifecycle::Archived | VaultLifecycle::Rejected)
    {
        return Ok(());
    }
    let allowed = TABLE
        .iter()
        .find(|(state, _)| *state == from)
        .is_some_and(|(_, next)| next.contains(&to));
    if allowed {
        Ok(())
    } else {
        Err(VaultError::InvalidTransition {
            from: from.as_str().to_string(),
            to: to.as_str().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_minimum_path() {
        assert_vault_transition(VaultLifecycle::Received, VaultLifecycle::Hashing).unwrap();
        assert_vault_transition(VaultLifecycle::Hashing, VaultLifecycle::Validating).unwrap();
        assert_vault_transition(VaultLifecycle::Validating, VaultLifecycle::Stored).unwrap();
        assert_vault_transition(VaultLifecycle::Stored, VaultLifecycle::Verified).unwrap();
        assert_vault_transition(VaultLifecycle::Verified, VaultLifecycle::Sealed).unwrap();
        assert_vault_transition(VaultLifecycle::Sealed, VaultLifecycle::Archived).unwrap();
    }

    #[test]
    fn rejects_invalid() {
        assert!(assert_vault_transition(VaultLifecycle::Received, VaultLifecycle::Sealed).is_err());
        assert!(assert_vault_transition(VaultLifecycle::Archived, VaultLifecycle::Stored).is_err());
    }

    #[test]
    fn quarantines_from_active() {
        assert_vault_transition(VaultLifecycle::Verified, VaultLifecycle::Quarantined).unwrap();
        assert_vault_transition(VaultLifecycle::Stored, VaultLifecycle::Quarantined).unwrap();
    }
}
