//! SQLite backend built on [`rusqlite`](https://docs.rs/rusqlite).
//!
//! `role_user.user_id` is
//! intentionally not a foreign key: this crate does not own your users table.
//! Add the constraint in your own migration if you want it.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, params};

use crate::error::{Error, Result};
use crate::model::{NewPermission, NewRole, Permission, Role};
use crate::store::{DeletedPermission, DeletedRole, Store, SyncResult};

/// Table names used by [`SqliteStore`].
///
/// Defaults: `roles`, `permissions`,
/// `permission_role`, `role_user`. Pivot names can be changed with
/// [`Tables::new`], which validates every identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tables {
    /// Roles table.
    pub roles: String,
    /// Permissions table.
    pub permissions: String,
    /// Permission/role pivot table.
    pub permission_role: String,
    /// Role/subject pivot table.
    pub role_user: String,
}

impl Default for Tables {
    fn default() -> Self {
        Self {
            roles: "roles".to_string(),
            permissions: "permissions".to_string(),
            permission_role: "permission_role".to_string(),
            role_user: "role_user".to_string(),
        }
    }
}

impl Tables {
    /// Build a validated set of table names.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Storage`] when a name is empty or contains anything
    /// other than ASCII letters, digits and underscores.
    pub fn new(
        roles: impl Into<String>,
        permissions: impl Into<String>,
        permission_role: impl Into<String>,
        role_user: impl Into<String>,
    ) -> Result<Self> {
        let tables = Self {
            roles: roles.into(),
            permissions: permissions.into(),
            permission_role: permission_role.into(),
            role_user: role_user.into(),
        };

        tables.validate()?;

        Ok(tables)
    }

    /// Validate every table name so none can break out of a query.
    ///
    /// Stores call this again when they are constructed, so a `Tables`
    /// assembled through the public fields cannot bypass validation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Storage`] when a name is empty or contains anything
    /// other than ASCII letters, digits and underscores.
    pub fn validate(&self) -> Result<()> {
        for name in [
            &self.roles,
            &self.permissions,
            &self.permission_role,
            &self.role_user,
        ] {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(Error::Storage(format!(
                    "invalid table identifier: {name:?}"
                )));
            }
        }

        Ok(())
    }
}

/// A SQLite-backed store.
#[derive(Debug)]
pub struct SqliteStore {
    connection: Mutex<Connection>,
    tables: Tables,
}

impl SqliteStore {
    /// Open (or create) a database file and enable foreign keys.
    ///
    /// The schema is not created automatically; call [`SqliteStore::migrate`].
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be opened.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let connection = Connection::open(path)?;
        Self::from_connection(connection, Tables::default())
    }

    /// Open an in-memory database. Call [`SqliteStore::migrate`] before use.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be opened.
    pub fn in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?, Tables::default())
    }

    /// Wrap an existing connection.
    ///
    /// Enables foreign keys, waits up to five seconds for a busy database,
    /// and enables WAL when the filesystem supports it.
    ///
    /// # Errors
    ///
    /// Returns an error when the table names are invalid or foreign keys
    /// cannot be enabled.
    pub fn from_connection(connection: Connection, tables: Tables) -> Result<Self> {
        tables.validate()?;
        connection.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;
        // WAL is best-effort: some filesystems do not support it.
        let _ = connection.execute_batch("PRAGMA journal_mode = WAL;");

        Ok(Self {
            connection: Mutex::new(connection),
            tables,
        })
    }

    /// The table names in use.
    #[must_use]
    pub const fn tables(&self) -> &Tables {
        &self.tables
    }

    /// Whether a table exists in the database.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be queried.
    pub fn table_exists(&self, table: &str) -> Result<bool> {
        let connection = self.connection()?;
        let exists = connection
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |_| Ok(()),
            )
            .optional()?
            .is_some();

        Ok(exists)
    }

    /// Create the schema if it does not exist. Safe to call repeatedly.
    ///
    /// # Errors
    ///
    /// Returns an error when a statement fails.
    pub fn migrate(&self) -> Result<()> {
        self.tables.validate()?;

        let t = &self.tables;
        let sql = format!(
            r#"
            CREATE TABLE IF NOT EXISTS {roles} (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                name         TEXT    NOT NULL UNIQUE,
                label        TEXT,
                description  TEXT,
                is_protected INTEGER NOT NULL DEFAULT 0,
                created_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS {permissions} (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                name         TEXT    NOT NULL UNIQUE,
                label        TEXT,
                description  TEXT,
                "group"      TEXT,
                is_wildcard  INTEGER NOT NULL DEFAULT 0,
                created_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at   TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS {permissions}_group_index ON {permissions} ("group");

            CREATE TABLE IF NOT EXISTS {permission_role} (
                permission_id INTEGER NOT NULL REFERENCES {permissions} (id) ON DELETE CASCADE,
                role_id       INTEGER NOT NULL REFERENCES {roles} (id) ON DELETE CASCADE,
                PRIMARY KEY (permission_id, role_id)
            );

            CREATE TABLE IF NOT EXISTS {role_user} (
                role_id INTEGER NOT NULL REFERENCES {roles} (id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL,
                PRIMARY KEY (role_id, user_id)
            );

            CREATE INDEX IF NOT EXISTS {permission_role}_role_id_index
                ON {permission_role} (role_id);

            CREATE INDEX IF NOT EXISTS {role_user}_user_id_index
                ON {role_user} (user_id);
            "#,
            roles = t.roles,
            permissions = t.permissions,
            permission_role = t.permission_role,
            role_user = t.role_user,
        );

        self.connection()?.execute_batch(&sql)?;

        Ok(())
    }

    /// Borrow the connection, mapping a poisoned lock to an error.
    fn connection(&self) -> Result<MutexGuard<'_, Connection>> {
        self.connection
            .lock()
            .map_err(|_| Error::Storage("sqlite connection lock poisoned".to_string()))
    }

    fn row_to_role(row: &rusqlite::Row<'_>) -> rusqlite::Result<Role> {
        Ok(Role {
            id: row.get("id")?,
            name: row.get("name")?,
            label: row.get("label")?,
            description: row.get("description")?,
            is_protected: row.get::<_, i64>("is_protected")? != 0,
        })
    }

    fn row_to_permission(row: &rusqlite::Row<'_>) -> rusqlite::Result<Permission> {
        Ok(Permission {
            id: row.get("id")?,
            name: row.get("name")?,
            label: row.get("label")?,
            description: row.get("description")?,
            group: row.get("group")?,
            is_wildcard: row.get::<_, i64>("is_wildcard")? != 0,
        })
    }

    fn get_role(connection: &Connection, table: &str, id: i64) -> Result<Option<Role>> {
        let sql =
            format!("SELECT id, name, label, description, is_protected FROM {table} WHERE id = ?1");
        Ok(connection
            .query_row(&sql, [id], Self::row_to_role)
            .optional()?)
    }

    fn get_permission(connection: &Connection, table: &str, id: i64) -> Result<Option<Permission>> {
        let sql = format!(
            "SELECT id, name, label, description, \"group\", is_wildcard FROM {table} WHERE id = ?1"
        );
        Ok(connection
            .query_row(&sql, [id], Self::row_to_permission)
            .optional()?)
    }

    fn escape_like(value: &str) -> String {
        value
            .replace('!', "!!")
            .replace('%', "!%")
            .replace('_', "!_")
    }
}

/// True when SQLite rejected a write because a unique or primary key
/// constraint was violated.
fn is_unique_violation(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(failure, _)
            if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                || failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
    )
}

impl Store for SqliteStore {
    fn create_role(&self, role: NewRole) -> Result<Role> {
        let connection = self.connection()?;

        let exists = connection
            .query_row(
                &format!("SELECT id FROM {} WHERE name = ?1", self.tables.roles),
                [&role.name],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some();

        if exists {
            return Err(Error::Duplicate {
                model: "role",
                name: role.name,
            });
        }

        let name = role.name.clone();
        if let Err(error) = connection.execute(
            &format!(
                "INSERT INTO {} (name, label, description, is_protected) VALUES (?1, ?2, ?3, ?4)",
                self.tables.roles
            ),
            params![
                role.name,
                role.label,
                role.description,
                i64::from(role.is_protected)
            ],
        ) {
            if is_unique_violation(&error) {
                return Err(Error::Duplicate {
                    model: "role",
                    name,
                });
            }

            return Err(error.into());
        }

        let id = connection.last_insert_rowid();

        Self::get_role(&connection, &self.tables.roles, id)?
            .ok_or_else(|| Error::not_found("role", id))
    }

    fn update_role(&self, role: &Role) -> Result<Role> {
        let connection = self.connection()?;

        let duplicate = connection
            .query_row(
                &format!(
                    "SELECT id FROM {} WHERE name = ?1 AND id <> ?2",
                    self.tables.roles
                ),
                params![role.name, role.id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some();

        if duplicate {
            return Err(Error::Duplicate {
                model: "role",
                name: role.name.clone(),
            });
        }

        let name = role.name.clone();
        let changed = match connection.execute(
            &format!(
                "UPDATE {} SET name = ?1, label = ?2, description = ?3, is_protected = ?4, \
                 updated_at = CURRENT_TIMESTAMP WHERE id = ?5",
                self.tables.roles
            ),
            params![
                role.name,
                role.label,
                role.description,
                i64::from(role.is_protected),
                role.id
            ],
        ) {
            Ok(changed) => changed,
            Err(error) if is_unique_violation(&error) => {
                return Err(Error::Duplicate {
                    model: "role",
                    name,
                });
            }
            Err(error) => return Err(error.into()),
        };

        if changed == 0 {
            return Err(Error::not_found("role", role.id));
        }

        Self::get_role(&connection, &self.tables.roles, role.id)?
            .ok_or_else(|| Error::not_found("role", role.id))
    }

    fn find_role(&self, id: i64) -> Result<Option<Role>> {
        let connection = self.connection()?;
        Self::get_role(&connection, &self.tables.roles, id)
    }

    fn find_role_by_name(&self, name: &str) -> Result<Option<Role>> {
        let sql = format!(
            "SELECT id, name, label, description, is_protected FROM {} WHERE name = ?1",
            self.tables.roles
        );

        Ok(self
            .connection()?
            .query_row(&sql, [name], Self::row_to_role)
            .optional()?)
    }

    fn roles(&self) -> Result<Vec<Role>> {
        let sql = format!(
            "SELECT id, name, label, description, is_protected FROM {} ORDER BY name, id",
            self.tables.roles
        );

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([], Self::row_to_role)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn delete_role(&self, id: i64) -> Result<DeletedRole> {
        let connection = self.connection()?;

        let Some(role) = Self::get_role(&connection, &self.tables.roles, id)? else {
            return Err(Error::not_found("role", id));
        };

        if role.is_protected {
            return Err(Error::ProtectedRole(role.name));
        }

        let permission_ids: Vec<i64> = {
            let mut statement = connection.prepare(&format!(
                "SELECT permission_id FROM {} WHERE role_id = ?1 ORDER BY permission_id",
                self.tables.permission_role
            ))?;
            let rows = statement.query_map([id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        let subject_ids: Vec<i64> = {
            let mut statement = connection.prepare(&format!(
                "SELECT user_id FROM {} WHERE role_id = ?1 ORDER BY user_id",
                self.tables.role_user
            ))?;
            let rows = statement.query_map([id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        connection.execute(
            &format!("DELETE FROM {} WHERE id = ?1", self.tables.roles),
            [id],
        )?;

        Ok(DeletedRole {
            role,
            permission_ids,
            subject_ids,
        })
    }

    fn roles_by_protection(&self, protected: bool) -> Result<Vec<Role>> {
        let sql = format!(
            "SELECT id, name, label, description, is_protected FROM {} \
             WHERE is_protected = ?1 ORDER BY name, id",
            self.tables.roles
        );

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([i64::from(protected)], Self::row_to_role)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn create_permission(&self, permission: NewPermission) -> Result<Permission> {
        let connection = self.connection()?;

        let exists = connection
            .query_row(
                &format!("SELECT id FROM {} WHERE name = ?1", self.tables.permissions),
                [&permission.name],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some();

        if exists {
            return Err(Error::Duplicate {
                model: "permission",
                name: permission.name,
            });
        }

        let normalized = permission.normalized();
        let name = permission.name.clone();

        if let Err(error) = connection.execute(
            &format!(
                "INSERT INTO {} (name, label, description, \"group\", is_wildcard) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                self.tables.permissions
            ),
            params![
                permission.name,
                permission.label,
                permission.description,
                normalized.group,
                i64::from(normalized.is_wildcard)
            ],
        ) {
            if is_unique_violation(&error) {
                return Err(Error::Duplicate {
                    model: "permission",
                    name,
                });
            }

            return Err(error.into());
        }

        let id = connection.last_insert_rowid();

        Self::get_permission(&connection, &self.tables.permissions, id)?
            .ok_or_else(|| Error::not_found("permission", id))
    }

    fn update_permission(&self, permission: &Permission) -> Result<Permission> {
        let connection = self.connection()?;
        let is_wildcard = permission.name.ends_with('*');
        let group = match &permission.group {
            Some(group) if !group.is_empty() => group.clone(),
            _ => permission
                .name
                .split('.')
                .next()
                .unwrap_or_default()
                .to_string(),
        };

        let duplicate = connection
            .query_row(
                &format!(
                    "SELECT id FROM {} WHERE name = ?1 AND id <> ?2",
                    self.tables.permissions
                ),
                params![permission.name, permission.id],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .is_some();

        if duplicate {
            return Err(Error::Duplicate {
                model: "permission",
                name: permission.name.clone(),
            });
        }

        let name = permission.name.clone();
        let changed = match connection.execute(
            &format!(
                "UPDATE {} SET name = ?1, label = ?2, description = ?3, \"group\" = ?4, \
                 is_wildcard = ?5, updated_at = CURRENT_TIMESTAMP WHERE id = ?6",
                self.tables.permissions
            ),
            params![
                permission.name,
                permission.label,
                permission.description,
                group,
                i64::from(is_wildcard),
                permission.id
            ],
        ) {
            Ok(changed) => changed,
            Err(error) if is_unique_violation(&error) => {
                return Err(Error::Duplicate {
                    model: "permission",
                    name,
                });
            }
            Err(error) => return Err(error.into()),
        };

        if changed == 0 {
            return Err(Error::not_found("permission", permission.id));
        }

        Self::get_permission(&connection, &self.tables.permissions, permission.id)?
            .ok_or_else(|| Error::not_found("permission", permission.id))
    }

    fn find_permission(&self, id: i64) -> Result<Option<Permission>> {
        let connection = self.connection()?;
        Self::get_permission(&connection, &self.tables.permissions, id)
    }

    fn find_permission_by_name(&self, name: &str) -> Result<Option<Permission>> {
        let sql = format!(
            "SELECT id, name, label, description, \"group\", is_wildcard FROM {} WHERE name = ?1",
            self.tables.permissions
        );

        Ok(self
            .connection()?
            .query_row(&sql, [name], Self::row_to_permission)
            .optional()?)
    }

    fn permissions(&self) -> Result<Vec<Permission>> {
        let sql = format!(
            "SELECT id, name, label, description, \"group\", is_wildcard FROM {} ORDER BY name, id",
            self.tables.permissions
        );

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([], Self::row_to_permission)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn permissions_by_group(&self, group: &str) -> Result<Vec<Permission>> {
        let sql = format!(
            "SELECT id, name, label, description, \"group\", is_wildcard FROM {} \
             WHERE name LIKE ?1 ESCAPE '!' ORDER BY name, id",
            self.tables.permissions
        );
        let pattern = format!("{}.%", Self::escape_like(group));

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([pattern], Self::row_to_permission)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn wildcard_permissions(&self) -> Result<Vec<Permission>> {
        let sql = format!(
            "SELECT id, name, label, description, \"group\", is_wildcard FROM {} \
             WHERE name LIKE '%*' ORDER BY name, id",
            self.tables.permissions
        );

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([], Self::row_to_permission)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn delete_permission(&self, id: i64) -> Result<DeletedPermission> {
        let connection = self.connection()?;

        let Some(permission) = Self::get_permission(&connection, &self.tables.permissions, id)?
        else {
            return Err(Error::not_found("permission", id));
        };

        let role_ids: Vec<i64> = {
            let mut statement = connection.prepare(&format!(
                "SELECT role_id FROM {} WHERE permission_id = ?1 ORDER BY role_id",
                self.tables.permission_role
            ))?;
            let rows = statement.query_map([id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        connection.execute(
            &format!("DELETE FROM {} WHERE id = ?1", self.tables.permissions),
            [id],
        )?;

        Ok(DeletedPermission {
            permission,
            role_ids,
        })
    }

    fn attach_role(&self, subject_id: i64, role_id: i64) -> Result<bool> {
        let connection = self.connection()?;

        if Self::get_role(&connection, &self.tables.roles, role_id)?.is_none() {
            return Err(Error::not_found("role", role_id));
        }

        let changed = connection.execute(
            &format!(
                "INSERT OR IGNORE INTO {} (role_id, user_id) VALUES (?1, ?2)",
                self.tables.role_user
            ),
            [role_id, subject_id],
        )?;

        Ok(changed > 0)
    }

    fn detach_role(&self, subject_id: i64, role_id: i64) -> Result<bool> {
        let changed = self.connection()?.execute(
            &format!(
                "DELETE FROM {} WHERE role_id = ?1 AND user_id = ?2",
                self.tables.role_user
            ),
            [role_id, subject_id],
        )?;

        Ok(changed > 0)
    }

    fn sync_roles(&self, subject_id: i64, role_ids: &[i64]) -> Result<SyncResult> {
        let target: BTreeSet<i64> = role_ids.iter().copied().collect();
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;

        for role_id in &target {
            let exists = transaction
                .query_row(
                    &format!("SELECT 1 FROM {} WHERE id = ?1", self.tables.roles),
                    [role_id],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();

            if !exists {
                return Err(Error::not_found("role", role_id));
            }
        }

        let existing: BTreeSet<i64> = {
            let mut statement = transaction.prepare(&format!(
                "SELECT role_id FROM {} WHERE user_id = ?1",
                self.tables.role_user
            ))?;
            let rows = statement.query_map([subject_id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<BTreeSet<_>>>()?
        };

        let attached: Vec<i64> = target.difference(&existing).copied().collect();
        let detached: Vec<i64> = existing.difference(&target).copied().collect();

        for role_id in &detached {
            transaction.execute(
                &format!(
                    "DELETE FROM {} WHERE role_id = ?1 AND user_id = ?2",
                    self.tables.role_user
                ),
                params![role_id, subject_id],
            )?;
        }

        for role_id in &attached {
            transaction.execute(
                &format!(
                    "INSERT OR IGNORE INTO {} (role_id, user_id) VALUES (?1, ?2)",
                    self.tables.role_user
                ),
                params![role_id, subject_id],
            )?;
        }

        transaction.commit()?;

        Ok(SyncResult { attached, detached })
    }

    fn detach_all_roles(&self, subject_id: i64) -> Result<Vec<i64>> {
        let connection = self.connection()?;

        let role_ids: Vec<i64> = {
            let mut statement = connection.prepare(&format!(
                "SELECT role_id FROM {} WHERE user_id = ?1 ORDER BY role_id",
                self.tables.role_user
            ))?;
            let rows = statement.query_map([subject_id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        connection.execute(
            &format!("DELETE FROM {} WHERE user_id = ?1", self.tables.role_user),
            [subject_id],
        )?;

        Ok(role_ids)
    }

    fn role_ids_of_subject(&self, subject_id: i64) -> Result<Vec<i64>> {
        let sql = format!(
            "SELECT role_id FROM {} WHERE user_id = ?1 ORDER BY role_id",
            self.tables.role_user
        );
        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([subject_id], |row| row.get(0))?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn roles_of_subject(&self, subject_id: i64) -> Result<Vec<Role>> {
        let sql = format!(
            "SELECT r.id, r.name, r.label, r.description, r.is_protected \
             FROM {} r INNER JOIN {} pivot ON pivot.role_id = r.id \
             WHERE pivot.user_id = ?1 ORDER BY r.name, r.id",
            self.tables.roles, self.tables.role_user
        );

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([subject_id], Self::row_to_role)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn subject_ids_with_role(&self, role_id: i64) -> Result<Vec<i64>> {
        let sql = format!(
            "SELECT user_id FROM {} WHERE role_id = ?1 ORDER BY user_id",
            self.tables.role_user
        );
        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([role_id], |row| row.get(0))?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn attach_permission(&self, role_id: i64, permission_id: i64) -> Result<bool> {
        let connection = self.connection()?;

        if Self::get_role(&connection, &self.tables.roles, role_id)?.is_none() {
            return Err(Error::not_found("role", role_id));
        }
        if Self::get_permission(&connection, &self.tables.permissions, permission_id)?.is_none() {
            return Err(Error::not_found("permission", permission_id));
        }

        let changed = connection.execute(
            &format!(
                "INSERT OR IGNORE INTO {} (permission_id, role_id) VALUES (?1, ?2)",
                self.tables.permission_role
            ),
            [permission_id, role_id],
        )?;

        Ok(changed > 0)
    }

    fn detach_permission(&self, role_id: i64, permission_id: i64) -> Result<bool> {
        let changed = self.connection()?.execute(
            &format!(
                "DELETE FROM {} WHERE role_id = ?1 AND permission_id = ?2",
                self.tables.permission_role
            ),
            [role_id, permission_id],
        )?;

        Ok(changed > 0)
    }

    fn sync_permissions(&self, role_id: i64, permission_ids: &[i64]) -> Result<SyncResult> {
        let target: BTreeSet<i64> = permission_ids.iter().copied().collect();
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;

        let role_exists = transaction
            .query_row(
                &format!("SELECT 1 FROM {} WHERE id = ?1", self.tables.roles),
                [role_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();

        if !role_exists {
            return Err(Error::not_found("role", role_id));
        }

        for permission_id in &target {
            let exists = transaction
                .query_row(
                    &format!("SELECT 1 FROM {} WHERE id = ?1", self.tables.permissions),
                    [permission_id],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();

            if !exists {
                return Err(Error::not_found("permission", permission_id));
            }
        }

        let existing: BTreeSet<i64> = {
            let mut statement = transaction.prepare(&format!(
                "SELECT permission_id FROM {} WHERE role_id = ?1",
                self.tables.permission_role
            ))?;
            let rows = statement.query_map([role_id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<BTreeSet<_>>>()?
        };

        let attached: Vec<i64> = target.difference(&existing).copied().collect();
        let detached: Vec<i64> = existing.difference(&target).copied().collect();

        for permission_id in &detached {
            transaction.execute(
                &format!(
                    "DELETE FROM {} WHERE role_id = ?1 AND permission_id = ?2",
                    self.tables.permission_role
                ),
                params![role_id, permission_id],
            )?;
        }

        for permission_id in &attached {
            transaction.execute(
                &format!(
                    "INSERT OR IGNORE INTO {} (permission_id, role_id) VALUES (?1, ?2)",
                    self.tables.permission_role
                ),
                params![permission_id, role_id],
            )?;
        }

        transaction.commit()?;

        Ok(SyncResult { attached, detached })
    }

    fn detach_all_permissions(&self, role_id: i64) -> Result<Vec<i64>> {
        let connection = self.connection()?;

        let permission_ids: Vec<i64> = {
            let mut statement = connection.prepare(&format!(
                "SELECT permission_id FROM {} WHERE role_id = ?1 ORDER BY permission_id",
                self.tables.permission_role
            ))?;
            let rows = statement.query_map([role_id], |row| row.get(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        connection.execute(
            &format!(
                "DELETE FROM {} WHERE role_id = ?1",
                self.tables.permission_role
            ),
            [role_id],
        )?;

        Ok(permission_ids)
    }

    fn permission_ids_of_role(&self, role_id: i64) -> Result<Vec<i64>> {
        let sql = format!(
            "SELECT permission_id FROM {} WHERE role_id = ?1 ORDER BY permission_id",
            self.tables.permission_role
        );
        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([role_id], |row| row.get(0))?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn permissions_of_role(&self, role_id: i64) -> Result<Vec<Permission>> {
        let sql = format!(
            "SELECT p.id, p.name, p.label, p.description, p.\"group\", p.is_wildcard \
             FROM {} p INNER JOIN {} pivot ON pivot.permission_id = p.id \
             WHERE pivot.role_id = ?1 ORDER BY p.name, p.id",
            self.tables.permissions, self.tables.permission_role
        );

        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([role_id], Self::row_to_permission)?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn role_ids_of_permission(&self, permission_id: i64) -> Result<Vec<i64>> {
        let sql = format!(
            "SELECT role_id FROM {} WHERE permission_id = ?1 ORDER BY role_id",
            self.tables.permission_role
        );
        let connection = self.connection()?;
        let mut statement = connection.prepare(&sql)?;
        let rows = statement.query_map([permission_id], |row| row.get(0))?;

        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    fn role_has_permission(&self, role_id: i64, permission_id: i64) -> Result<bool> {
        let exists = self
            .connection()?
            .query_row(
                &format!(
                    "SELECT 1 FROM {} WHERE role_id = ?1 AND permission_id = ?2",
                    self.tables.permission_role
                ),
                [role_id, permission_id],
                |_| Ok(()),
            )
            .optional()?
            .is_some();

        Ok(exists)
    }
}

#[cfg(test)]
mod tests {
    use super::{SqliteStore, Tables};
    use rusqlite::Connection;

    #[test]
    fn invalid_table_names_are_rejected_by_new() {
        assert!(Tables::new("bad name", "permissions", "permission_role", "role_user").is_err());
        assert!(Tables::new("roles", "permissions", "permission_role", "").is_err());
        assert!(Tables::new("roles", "permissions", "permission_role", "x;y").is_err());
    }

    #[test]
    fn from_connection_rejects_invalid_table_names() {
        let tables = Tables {
            roles: "roles; DROP TABLE x".to_string(),
            ..Tables::default()
        };

        let error = SqliteStore::from_connection(Connection::open_in_memory().unwrap(), tables)
            .unwrap_err();
        assert!(matches!(error, crate::Error::Storage(_)));
    }

    #[test]
    fn table_exists_reports_schema_state() {
        let store = SqliteStore::in_memory().unwrap();
        assert!(!store.table_exists("permissions").unwrap());

        store.migrate().unwrap();

        assert!(store.table_exists("roles").unwrap());
        assert!(store.table_exists("permissions").unwrap());
        assert!(store.table_exists("permission_role").unwrap());
        assert!(store.table_exists("role_user").unwrap());
        assert!(!store.table_exists("missing").unwrap());
    }

    #[test]
    fn busy_timeout_is_configured() {
        let store = SqliteStore::in_memory().unwrap();
        let timeout: i64 = store
            .connection()
            .unwrap()
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();

        assert_eq!(timeout, 5000);
    }
}
