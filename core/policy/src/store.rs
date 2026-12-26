//! Policy store for loading applicable Policy entities.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use hideeyesaw_domain::{Policy, PolicyLifecycle};
use rusqlite::{params, Connection};

use crate::error::AuthError;

/// Policy persistence for the authorization engine.
pub trait PolicyStore: Send + Sync {
    /// Upsert a policy version.
    ///
    /// # Errors
    /// Returns store errors.
    fn put(&self, policy: Policy) -> Result<(), AuthError>;

    /// Get a policy by id.
    ///
    /// # Errors
    /// Returns when missing.
    fn get(&self, policy_id: &str) -> Result<Policy, AuthError>;

    /// List all stored policies (any lifecycle).
    ///
    /// # Errors
    /// Returns store errors.
    fn list_all(&self) -> Result<Vec<Policy>, AuthError>;

    /// Load policies applicable at `now` (active, within validity window).
    ///
    /// # Errors
    /// Returns store errors.
    fn load_applicable(&self, now: DateTime<Utc>) -> Result<Vec<Policy>, AuthError> {
        let mut policies = self.list_all()?;
        policies.retain(|p| is_applicable(p, now));
        policies.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.id.to_string().cmp(&b.id.to_string()))
        });
        Ok(policies)
    }
}

/// Whether a policy is eligible for evaluation.
#[must_use]
pub fn is_applicable(policy: &Policy, now: DateTime<Utc>) -> bool {
    if policy.lifecycle_state != PolicyLifecycle::Active {
        return false;
    }
    if let Some(valid_from) = policy.valid_from {
        if now < valid_from {
            return false;
        }
    }
    if let Some(expires_at) = policy.expires_at {
        if now >= expires_at {
            return false;
        }
    }
    true
}

/// In-memory policy store.
#[derive(Debug, Default, Clone)]
pub struct InMemoryPolicyStore {
    inner: Arc<Mutex<HashMap<String, Policy>>>,
}

impl InMemoryPolicyStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl PolicyStore for InMemoryPolicyStore {
    fn put(&self, policy: Policy) -> Result<(), AuthError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))?;
        guard.insert(policy.id.to_string(), policy);
        Ok(())
    }

    fn get(&self, policy_id: &str) -> Result<Policy, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))?;
        guard
            .get(policy_id)
            .cloned()
            .ok_or_else(|| AuthError::Store(format!("policy not found: {policy_id}")))
    }

    fn list_all(&self) -> Result<Vec<Policy>, AuthError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))?;
        Ok(guard.values().cloned().collect())
    }
}

/// SQLite-backed policy store.
pub struct SqlitePolicyStore {
    conn: Mutex<Connection>,
}

impl SqlitePolicyStore {
    /// Open or create a SQLite policy store.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let conn =
            Connection::open(path.as_ref()).map_err(|err| AuthError::Store(err.to_string()))?;
        conn.execute_batch(
            r"
            CREATE TABLE IF NOT EXISTS policies (
                id TEXT PRIMARY KEY NOT NULL,
                version TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            ",
        )
        .map_err(|err| AuthError::Store(err.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl PolicyStore for SqlitePolicyStore {
    fn put(&self, policy: Policy) -> Result<(), AuthError> {
        let payload = serde_json::to_string(&policy)
            .map_err(|err| AuthError::Serialization(err.to_string()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))?;
        conn.execute(
            "INSERT INTO policies (id, version, lifecycle_state, payload) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET version=excluded.version, lifecycle_state=excluded.lifecycle_state, payload=excluded.payload",
            params![
                policy.id.to_string(),
                policy.version,
                policy.lifecycle_state.as_str(),
                payload
            ],
        )
        .map_err(|err| AuthError::Store(err.to_string()))?;
        Ok(())
    }

    fn get(&self, policy_id: &str) -> Result<Policy, AuthError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))?;
        let payload: String = conn
            .query_row(
                "SELECT payload FROM policies WHERE id = ?1",
                params![policy_id],
                |row| row.get(0),
            )
            .map_err(|_| AuthError::Store(format!("policy not found: {policy_id}")))?;
        serde_json::from_str(&payload).map_err(|err| AuthError::Serialization(err.to_string()))
    }

    fn list_all(&self) -> Result<Vec<Policy>, AuthError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))?;
        let mut stmt = conn
            .prepare("SELECT payload FROM policies")
            .map_err(|err| AuthError::Store(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|err| AuthError::Store(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let payload = row.map_err(|err| AuthError::Store(err.to_string()))?;
            let policy: Policy = serde_json::from_str(&payload)
                .map_err(|err| AuthError::Serialization(err.to_string()))?;
            out.push(policy);
        }
        Ok(out)
    }
}
