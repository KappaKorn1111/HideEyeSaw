//! Server-side directory of authorization subjects.
//!
//! Callers name an actor; type, status, roles and case membership come from
//! here and never from the request.

use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Map, Value};

use crate::database::{self, store_error};
use crate::error::AuthError;
use crate::subject::{AuthenticationContext, IdentityStatus, Subject, SubjectType};

/// Persistent subject directory.
pub struct SubjectDirectory {
    conn: Mutex<Connection>,
}

impl SubjectDirectory {
    /// Open or create the directory in the authorization database.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn open(path: &Path) -> Result<Self, AuthError> {
        Self::with_connection(database::open(path)?)
    }

    /// Directory held in memory.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn in_memory() -> Result<Self, AuthError> {
        Self::with_connection(Connection::open_in_memory().map_err(store_error)?)
    }

    fn with_connection(conn: Connection) -> Result<Self, AuthError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS subjects (
                subject_id TEXT PRIMARY KEY NOT NULL,
                payload TEXT NOT NULL
            );",
        )
        .map_err(store_error)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>, AuthError> {
        self.conn
            .lock()
            .map_err(|_| AuthError::Store("subject directory lock poisoned".into()))
    }

    /// Look up a subject.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn get(&self, subject_id: &str) -> Result<Option<Subject>, AuthError> {
        read(&*self.lock()?, subject_id)
    }

    /// Whether no subject has been registered yet.
    ///
    /// # Errors
    /// Returns persistence errors.
    pub fn is_empty(&self) -> Result<bool, AuthError> {
        count(&*self.lock()?).map(|n| n == 0)
    }

    /// Register a new subject.
    ///
    /// # Errors
    /// Returns when the id is taken.
    pub fn create(&self, subject: &Subject) -> Result<(), AuthError> {
        insert(&*self.lock()?, subject)
    }

    /// Register the first subjects, only if the directory is still empty.
    ///
    /// # Errors
    /// Returns when any subject already exists.
    pub fn create_first(&self, subjects: &[Subject]) -> Result<(), AuthError> {
        let mut conn = self.lock()?;
        let tx = database::write_tx(&mut conn)?;
        if count(&tx)? != 0 {
            return Err(already_bootstrapped());
        }
        for subject in subjects {
            insert(&tx, subject)?;
        }
        tx.commit().map_err(store_error)
    }

    /// Change a subject under the write lock.
    ///
    /// # Errors
    /// Returns when the subject is unknown.
    pub fn update(
        &self,
        subject_id: &str,
        apply: impl FnOnce(&mut Subject),
    ) -> Result<Subject, AuthError> {
        let mut conn = self.lock()?;
        let tx = database::write_tx(&mut conn)?;
        let mut subject = read(&tx, subject_id)?
            .ok_or_else(|| AuthError::UnknownSubject(subject_id.to_string()))?;
        apply(&mut subject);
        subject.updated_at = Utc::now();
        tx.execute(
            "UPDATE subjects SET payload = ?2 WHERE subject_id = ?1",
            params![subject_id, encode(&subject)?],
        )
        .map_err(store_error)?;
        tx.commit().map_err(store_error)?;
        Ok(subject)
    }
}

pub(crate) fn already_bootstrapped() -> AuthError {
    AuthError::Administration("authorization database is already bootstrapped".into())
}

/// Build an active subject with the given roles and case memberships.
#[must_use]
pub fn new_subject(
    subject_id: &str,
    subject_type: SubjectType,
    roles: &[&str],
    cases: &[&str],
) -> Subject {
    let now = Utc::now();
    let mut attributes = Map::new();
    attributes.insert("role".into(), json!(roles));
    attributes.insert("case_membership".into(), json!(cases));
    Subject {
        subject_id: subject_id.to_string(),
        subject_type,
        identity_status: IdentityStatus::Active,
        attributes,
        authentication_context: AuthenticationContext {
            authentication_strength: "none".into(),
            session_id: None,
            authenticated_at: now,
            method: "host_process".into(),
        },
        authorization_scope: Vec::new(),
        effective_permissions: Vec::new(),
        created_at: now,
        updated_at: now,
    }
}

/// Add or remove values in a subject's list attribute.
pub(crate) fn edit_list(subject: &mut Subject, key: &str, values: &[String], add: bool) {
    let mut items: Vec<String> = match subject.attributes.get(key) {
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(item)) => vec![item.clone()],
        _ => Vec::new(),
    };
    items.retain(|item| !values.contains(item));
    if add {
        items.extend(values.iter().cloned());
    }
    subject.attributes.insert(key.into(), json!(items));
}

fn count(conn: &Connection) -> Result<i64, AuthError> {
    conn.query_row("SELECT COUNT(*) FROM subjects", [], |row| row.get(0))
        .map_err(store_error)
}

fn read(conn: &Connection, subject_id: &str) -> Result<Option<Subject>, AuthError> {
    let payload: Option<String> = conn
        .query_row(
            "SELECT payload FROM subjects WHERE subject_id = ?1",
            params![subject_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(store_error)?;
    payload
        .map(|text| serde_json::from_str(&text).map_err(store_error))
        .transpose()
}

fn insert(conn: &Connection, subject: &Subject) -> Result<(), AuthError> {
    if subject.subject_id.trim().is_empty() {
        return Err(AuthError::UnknownSubject("empty subject_id".into()));
    }
    let inserted = conn
        .execute(
            "INSERT OR IGNORE INTO subjects (subject_id, payload) VALUES (?1, ?2)",
            params![subject.subject_id, encode(subject)?],
        )
        .map_err(store_error)?;
    if inserted == 0 {
        return Err(AuthError::Administration(
            "subject id already exists".into(),
        ));
    }
    Ok(())
}

fn encode(subject: &Subject) -> Result<String, AuthError> {
    serde_json::to_string(subject).map_err(|err| AuthError::Serialization(err.to_string()))
}
