//! Shared SQLite helpers for the authorization database.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, Transaction, TransactionBehavior};

use crate::error::AuthError;

/// Open the database with a lock wait and owner-only file permissions.
pub(crate) fn open(path: &Path) -> Result<Connection, AuthError> {
    let conn = Connection::open(path).map_err(store_error)?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(store_error)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(store_error)?;
    }
    Ok(conn)
}

/// Start a transaction that holds the write lock, so a read followed by a
/// write cannot interleave with another process.
pub(crate) fn write_tx(conn: &mut Connection) -> Result<Transaction<'_>, AuthError> {
    conn.transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(store_error)
}

pub(crate) fn store_error(err: impl std::fmt::Display) -> AuthError {
    AuthError::Store(err.to_string())
}
