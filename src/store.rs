#![allow(clippy::missing_errors_doc)]
//! Storage contract implemented by [`MemoryStore`](crate::MemoryStore) and
//! [`SqliteStore`](crate::SqliteStore).
//!
//! The service owns every behavioural rule; stores only persist rows. This
//! keeps the port testable and lets other backends (PostgreSQL, MySQL, an
//! ORM, a remote API) implement the same small surface.

use crate::error::Result;
use crate::model::{NewPermission, NewRole, Permission, Role};

/// The outcome of a `sync` operation, matching Laravel's `sync()` result.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncResult {
    /// IDs that were newly attached.
    pub attached: Vec<i64>,
    /// IDs that were detached.
    pub detached: Vec<i64>,
}

impl SyncResult {
    /// True when nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.attached.is_empty() && self.detached.is_empty()
    }
}

/// A role after deletion, including rows removed by cascade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedRole {
    /// The deleted role.
    pub role: Role,
    /// Permission IDs that pointed at the role.
    pub permission_ids: Vec<i64>,
    /// Subject IDs that held the role.
    pub subject_ids: Vec<i64>,
}

/// A permission after deletion, including roles that held it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletedPermission {
    /// The deleted permission.
    pub permission: Permission,
    /// Role IDs that held the permission.
    pub role_ids: Vec<i64>,
}

/// Persistence operations used by the service.
pub trait Store: Send + Sync {
    /// Insert a role and return it with its assigned ID.
    fn create_role(&self, role: NewRole) -> Result<Role>;
    /// Replace the mutable fields of a role.
    fn update_role(&self, role: &Role) -> Result<Role>;
    /// Find a role by ID.
    fn find_role(&self, id: i64) -> Result<Option<Role>>;
    /// Find a role by its unique name.
    fn find_role_by_name(&self, name: &str) -> Result<Option<Role>>;
    /// All roles, ordered by name.
    fn roles(&self) -> Result<Vec<Role>>;
    /// Delete a role and report the rows removed by cascade.
    fn delete_role(&self, id: i64) -> Result<DeletedRole>;
    /// Roles filtered by protection flag.
    fn roles_by_protection(&self, protected: bool) -> Result<Vec<Role>>;

    /// Insert a permission and return it with its assigned ID.
    fn create_permission(&self, permission: NewPermission) -> Result<Permission>;
    /// Replace the mutable fields of a permission.
    fn update_permission(&self, permission: &Permission) -> Result<Permission>;
    /// Find a permission by ID.
    fn find_permission(&self, id: i64) -> Result<Option<Permission>>;
    /// Find a permission by its unique name.
    fn find_permission_by_name(&self, name: &str) -> Result<Option<Permission>>;
    /// All permissions, ordered by name.
    fn permissions(&self) -> Result<Vec<Permission>>;
    /// Permissions whose group matches exactly.
    fn permissions_by_group(&self, group: &str) -> Result<Vec<Permission>>;
    /// Permissions whose name ends in `*`.
    fn wildcard_permissions(&self) -> Result<Vec<Permission>>;
    /// Delete a permission and report the roles that held it.
    fn delete_permission(&self, id: i64) -> Result<DeletedPermission>;

    /// Attach a role to a subject. Returns `true` when a row was inserted.
    fn attach_role(&self, subject_id: i64, role_id: i64) -> Result<bool>;
    /// Detach a role from a subject. Returns `true` when a row was deleted.
    fn detach_role(&self, subject_id: i64, role_id: i64) -> Result<bool>;
    /// Make the subject's roles exactly `role_ids`.
    fn sync_roles(&self, subject_id: i64, role_ids: &[i64]) -> Result<SyncResult>;
    /// Detach every role from a subject and return the former IDs.
    fn detach_all_roles(&self, subject_id: i64) -> Result<Vec<i64>>;
    /// Role IDs assigned to a subject.
    fn role_ids_of_subject(&self, subject_id: i64) -> Result<Vec<i64>>;
    /// Roles assigned to a subject, ordered by name.
    fn roles_of_subject(&self, subject_id: i64) -> Result<Vec<Role>>;
    /// Subject IDs holding a role.
    fn subject_ids_with_role(&self, role_id: i64) -> Result<Vec<i64>>;

    /// Attach a permission to a role. Returns `true` when a row was inserted.
    fn attach_permission(&self, role_id: i64, permission_id: i64) -> Result<bool>;
    /// Detach a permission from a role. Returns `true` when a row was deleted.
    fn detach_permission(&self, role_id: i64, permission_id: i64) -> Result<bool>;
    /// Make the role's permissions exactly `permission_ids`.
    fn sync_permissions(&self, role_id: i64, permission_ids: &[i64]) -> Result<SyncResult>;
    /// Detach every permission from a role and return the former IDs.
    fn detach_all_permissions(&self, role_id: i64) -> Result<Vec<i64>>;
    /// Permission IDs granted to a role.
    fn permission_ids_of_role(&self, role_id: i64) -> Result<Vec<i64>>;
    /// Permissions granted to a role, ordered by name.
    fn permissions_of_role(&self, role_id: i64) -> Result<Vec<Permission>>;
    /// Role IDs holding a permission.
    fn role_ids_of_permission(&self, permission_id: i64) -> Result<Vec<i64>>;
    /// Whether a role directly holds a permission.
    fn role_has_permission(&self, role_id: i64, permission_id: i64) -> Result<bool>;
}
