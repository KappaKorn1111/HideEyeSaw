//! Policy store for loading applicable Policy entities.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

use chrono::{DateTime, Utc};
use hideeyesaw_domain::{Policy, PolicyLifecycle};
use rusqlite::{params, Connection, OptionalExtension};

use crate::database::{self, store_error};
use crate::error::AuthError;

/// Policy persistence for the authorization engine.
pub trait PolicyStore: Send + Sync {
    /// Append a policy revision, which becomes the current one. Earlier
    /// revisions are kept.
    ///
    /// # Errors
    /// Returns store errors.
    fn put(&self, policy: Policy) -> Result<(), AuthError>;

    /// Add a policy whose id must not be in use.
    ///
    /// # Errors
    /// Returns when the id exists.
    fn create(&self, policy: Policy) -> Result<(), AuthError>;

    /// Change the current revision without interleaving with other writers.
    /// Nothing is stored when `apply` fails.
    ///
    /// # Errors
    /// Returns when missing, or the error from `apply`.
    fn update(
        &self,
        policy_id: &str,
        apply: &mut dyn FnMut(&mut Policy) -> Result<(), AuthError>,
    ) -> Result<Policy, AuthError>;

    /// Every stored revision of a policy, oldest first.
    ///
    /// # Errors
    /// Returns when missing.
    fn history(&self, policy_id: &str) -> Result<Vec<Policy>, AuthError>;

    /// Get the current revision by id.
    ///
    /// # Errors
    /// Returns when missing.
    fn get(&self, policy_id: &str) -> Result<Policy, AuthError>;

    /// List the current revision of every policy (any lifecycle).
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

fn missing(policy_id: &str) -> AuthError {
    AuthError::Store(format!("policy not found: {policy_id}"))
}

fn id_in_use() -> AuthError {
    AuthError::Administration("policy id already exists".into())
}

/// In-memory policy store.
#[derive(Debug, Default, Clone)]
pub struct InMemoryPolicyStore {
    revisions: Arc<Mutex<HashMap<String, Vec<Policy>>>>,
}

impl InMemoryPolicyStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, HashMap<String, Vec<Policy>>>, AuthError> {
        self.revisions
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))
    }
}

impl PolicyStore for InMemoryPolicyStore {
    fn put(&self, policy: Policy) -> Result<(), AuthError> {
        self.lock()?
            .entry(policy.id.to_string())
            .or_default()
            .push(policy);
        Ok(())
    }

    fn create(&self, policy: Policy) -> Result<(), AuthError> {
        let mut guard = self.lock()?;
        if guard.contains_key(&policy.id.to_string()) {
            return Err(id_in_use());
        }
        guard.insert(policy.id.to_string(), vec![policy]);
        Ok(())
    }

    fn update(
        &self,
        policy_id: &str,
        apply: &mut dyn FnMut(&mut Policy) -> Result<(), AuthError>,
    ) -> Result<Policy, AuthError> {
        let mut guard = self.lock()?;
        let revisions = guard.get_mut(policy_id).ok_or_else(|| missing(policy_id))?;
        let mut policy = revisions
            .last()
            .cloned()
            .ok_or_else(|| missing(policy_id))?;
        apply(&mut policy)?;
        revisions.push(policy.clone());
        Ok(policy)
    }

    fn history(&self, policy_id: &str) -> Result<Vec<Policy>, AuthError> {
        self.lock()?
            .get(policy_id)
            .cloned()
            .ok_or_else(|| missing(policy_id))
    }

    fn get(&self, policy_id: &str) -> Result<Policy, AuthError> {
        self.lock()?
            .get(policy_id)
            .and_then(|revisions| revisions.last().cloned())
            .ok_or_else(|| missing(policy_id))
    }

    fn list_all(&self) -> Result<Vec<Policy>, AuthError> {
        Ok(self
            .lock()?
            .values()
            .filter_map(|revisions| revisions.last().cloned())
            .collect())
    }
}

/// SQLite-backed policy store with append-only revisions.
pub struct SqlitePolicyStore {
    conn: Mutex<Connection>,
}

impl SqlitePolicyStore {
    /// Open or create a SQLite policy store.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let conn = database::open(path.as_ref())?;
        conn.execute_batch(
            r"
            CREATE TABLE IF NOT EXISTS policy_revisions (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                policy_id TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS policy_revisions_by_policy
            ON policy_revisions (policy_id, seq);
            CREATE TRIGGER IF NOT EXISTS policy_revisions_no_update
            BEFORE UPDATE ON policy_revisions
            BEGIN
                SELECT RAISE(ABORT, 'policy revisions are append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS policy_revisions_no_delete
            BEFORE DELETE ON policy_revisions
            BEGIN
                SELECT RAISE(ABORT, 'policy revisions are append-only');
            END;
            ",
        )
        .map_err(store_error)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, AuthError> {
        self.conn
            .lock()
            .map_err(|_| AuthError::Store("policy store lock poisoned".into()))
    }
}

impl PolicyStore for SqlitePolicyStore {
    fn put(&self, policy: Policy) -> Result<(), AuthError> {
        append(&*self.lock()?, &policy)
    }

    fn create(&self, policy: Policy) -> Result<(), AuthError> {
        let mut conn = self.lock()?;
        let tx = database::write_tx(&mut conn)?;
        if current(&tx, &policy.id.to_string())?.is_some() {
            return Err(id_in_use());
        }
        append(&tx, &policy)?;
        tx.commit().map_err(store_error)
    }

    fn update(
        &self,
        policy_id: &str,
        apply: &mut dyn FnMut(&mut Policy) -> Result<(), AuthError>,
    ) -> Result<Policy, AuthError> {
        let mut conn = self.lock()?;
        let tx = database::write_tx(&mut conn)?;
        let mut policy = current(&tx, policy_id)?.ok_or_else(|| missing(policy_id))?;
        apply(&mut policy)?;
        append(&tx, &policy)?;
        tx.commit().map_err(store_error)?;
        Ok(policy)
    }

    fn history(&self, policy_id: &str) -> Result<Vec<Policy>, AuthError> {
        let revisions = load(
            &*self.lock()?,
            "SELECT payload FROM policy_revisions WHERE policy_id = ?1 ORDER BY seq",
            &[&policy_id],
        )?;
        if revisions.is_empty() {
            return Err(missing(policy_id));
        }
        Ok(revisions)
    }

    fn get(&self, policy_id: &str) -> Result<Policy, AuthError> {
        current(&*self.lock()?, policy_id)?.ok_or_else(|| missing(policy_id))
    }

    fn list_all(&self) -> Result<Vec<Policy>, AuthError> {
        load(
            &*self.lock()?,
            "SELECT payload FROM policy_revisions WHERE seq IN
             (SELECT MAX(seq) FROM policy_revisions GROUP BY policy_id)",
            &[],
        )
    }
}

fn append(conn: &Connection, policy: &Policy) -> Result<(), AuthError> {
    let payload =
        serde_json::to_string(policy).map_err(|err| AuthError::Serialization(err.to_string()))?;
    conn.execute(
        "INSERT INTO policy_revisions (policy_id, payload) VALUES (?1, ?2)",
        params![policy.id.to_string(), payload],
    )
    .map_err(store_error)?;
    Ok(())
}

fn current(conn: &Connection, policy_id: &str) -> Result<Option<Policy>, AuthError> {
    let payload: Option<String> = conn
        .query_row(
            "SELECT payload FROM policy_revisions WHERE policy_id = ?1 ORDER BY seq DESC LIMIT 1",
            params![policy_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(store_error)?;
    payload.map(|text| decode(&text)).transpose()
}

fn load(
    conn: &Connection,
    sql: &str,
    args: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Policy>, AuthError> {
    let mut stmt = conn.prepare(sql).map_err(store_error)?;
    let rows = stmt
        .query_map(args, |row| row.get::<_, String>(0))
        .map_err(store_error)?;
    rows.map(|row| decode(&row.map_err(store_error)?)).collect()
}

fn decode(payload: &str) -> Result<Policy, AuthError> {
    serde_json::from_str(payload).map_err(|err| AuthError::Serialization(err.to_string()))
}
