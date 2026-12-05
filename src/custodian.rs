//! The service that implements Custodian's behaviour on top of a [`Store`].

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::error::{Error, Result};
use crate::events::{Event, EventSink, NoopEventSink};
use crate::identifier::{Identifier, looks_like_id};
use crate::model::{NewPermission, NewRole, Permission, Role};
use crate::store::{DeletedPermission, DeletedRole, Store, SyncResult};
use crate::wildcard::matches_wildcard;

/// Runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// When true (the default), a held `posts.*` permission grants `posts.edit`.
    pub wildcard_enabled: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            wildcard_enabled: true,
        }
    }
}

/// Role and permission management for one [`Store`].
pub struct Custodian<S: Store> {
    store: S,
    config: Config,
    events: Arc<dyn EventSink>,
}

impl<S: Store> Custodian<S> {
    /// Create a service around a store with default configuration.
    pub fn new(store: S) -> Self {
        Self {
            store,
            config: Config::default(),
            events: Arc::new(NoopEventSink),
        }
    }

    /// Replace the configuration.
    #[must_use]
    pub fn with_config(mut self, config: Config) -> Self {
        self.config = config;
        self
    }

    /// Enable or disable wildcard matching.
    #[must_use]
    pub fn with_wildcards(mut self, enabled: bool) -> Self {
        self.config.wildcard_enabled = enabled;
        self
    }

    /// Install an event sink.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = events;
        self
    }

    /// The underlying store.
    #[must_use]
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// The current configuration.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    fn emit(&self, event: Event) {
        self.events.dispatch(event);
    }

    // ---------------------------------------------------------------------
    // Roles
    // ---------------------------------------------------------------------

    /// Create a role.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Duplicate`] when the name is taken.
    pub fn create_role(&self, role: NewRole) -> Result<Role> {
        self.store.create_role(role)
    }

    /// Create a role with only a name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Duplicate`] when the name is taken.
    pub fn create_role_named(&self, name: &str) -> Result<Role> {
        self.create_role(NewRole::new(name))
    }

    /// Update a role.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] or [`Error::Duplicate`].
    pub fn update_role(&self, role: &Role) -> Result<Role> {
        self.store.update_role(role)
    }

    /// Resolve a role by ID or name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] when no role matches.
    pub fn resolve_role(&self, identifier: impl Into<Identifier>) -> Result<Role> {
        let identifier = identifier.into();

        match &identifier {
            Identifier::Id(id) => self
                .store
                .find_role(*id)?
                .ok_or_else(|| Error::not_found("role", id)),
            Identifier::Name(name) => {
                if looks_like_id(name) {
                    if let Ok(id) = name.parse::<i64>() {
                        if let Some(role) = self.store.find_role(id)? {
                            return Ok(role);
                        }
                    }
                }

                self.store
                    .find_role_by_name(name)?
                    .ok_or_else(|| Error::not_found("role", name))
            }
        }
    }

    /// Find a role without throwing.
    ///
    /// # Errors
    ///
    /// Returns an error only when the store fails.
    pub fn find_role(&self, identifier: impl Into<Identifier>) -> Result<Option<Role>> {
        let identifier = identifier.into();

        match &identifier {
            Identifier::Id(id) => self.store.find_role(*id),
            Identifier::Name(name) => {
                if looks_like_id(name) {
                    if let Ok(id) = name.parse::<i64>() {
                        if let Some(role) = self.store.find_role(id)? {
                            return Ok(Some(role));
                        }
                    }
                }

                self.store.find_role_by_name(name)
            }
        }
    }

    /// Find a role by its unique name, without the numeric-ID fallback.
    ///
    /// # Errors
    ///
    /// Returns an error only when the store fails.
    pub fn find_role_by_name(&self, name: &str) -> Result<Option<Role>> {
        self.store.find_role_by_name(name)
    }

    /// All roles.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn roles(&self) -> Result<Vec<Role>> {
        self.store.roles()
    }

    /// Protected roles only.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn protected_roles(&self) -> Result<Vec<Role>> {
        self.store.roles_by_protection(true)
    }

    /// Unprotected roles only.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn unprotected_roles(&self) -> Result<Vec<Role>> {
        self.store.roles_by_protection(false)
    }

    /// Delete a role. Protected roles are rejected and cascades are reported
    /// through [`Event`]s after the delete succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ProtectedRole`] or [`Error::NotFound`].
    pub fn delete_role(&self, role: impl Into<Identifier>) -> Result<DeletedRole> {
        let role = self.resolve_role(role)?;

        if role.is_protected {
            return Err(Error::ProtectedRole(role.name));
        }

        let deleted = self.store.delete_role(role.id)?;

        if !deleted.permission_ids.is_empty() {
            self.emit(Event::PermissionRevoked {
                role: deleted.role.clone(),
                permission: None,
                permission_ids: deleted.permission_ids.clone(),
            });
        }

        for subject_id in &deleted.subject_ids {
            self.emit(Event::RoleRevoked {
                subject_id: *subject_id,
                role: Some(deleted.role.clone()),
                role_ids: vec![deleted.role.id],
            });
        }

        Ok(deleted)
    }

    /// Attach roles to a subject. Existing assignments are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role identifier.
    pub fn assign_role(&self, subject_id: i64, roles: &[Identifier]) -> Result<Vec<i64>> {
        // Resolve every identifier before attaching anything, so an unknown
        // name cannot leave a partial assignment behind (PHP parity).
        let resolved = roles
            .iter()
            .map(|identifier| self.resolve_role(identifier))
            .collect::<Result<Vec<_>>>()?;
        let mut attached = Vec::new();

        for role in resolved {
            if self.store.attach_role(subject_id, role.id)? {
                attached.push(role.id);
            }
        }

        if !attached.is_empty() {
            self.emit(Event::RoleAssigned {
                subject_id,
                role_ids: attached.clone(),
            });
        }

        Ok(attached)
    }

    /// Assign roles by name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown name.
    pub fn assign_role_names<I, T>(&self, subject_id: i64, roles: I) -> Result<Vec<i64>>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        self.assign_role(subject_id, &Identifier::names(roles))
    }

    /// Make the subject's roles exactly `roles`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role identifier.
    pub fn sync_roles(
        &self,
        subject_id: i64,
        roles: &[Identifier],
        detach: bool,
    ) -> Result<SyncResult> {
        let role_ids = roles
            .iter()
            .map(|identifier| self.resolve_role(identifier).map(|role| role.id))
            .collect::<Result<Vec<_>>>()?;

        let synced = if detach {
            self.store.sync_roles(subject_id, &role_ids)?
        } else {
            let existing: HashSet<i64> = self
                .store
                .role_ids_of_subject(subject_id)?
                .into_iter()
                .collect();
            let mut attached = Vec::new();

            for role_id in role_ids {
                if !existing.contains(&role_id) && self.store.attach_role(subject_id, role_id)? {
                    attached.push(role_id);
                }
            }

            SyncResult {
                attached,
                detached: Vec::new(),
            }
        };

        self.dispatch_role_sync(subject_id, &synced, detach);

        Ok(synced)
    }

    /// Sync roles without detaching.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role identifier.
    pub fn sync_roles_without_detaching(
        &self,
        subject_id: i64,
        roles: &[Identifier],
    ) -> Result<SyncResult> {
        self.sync_roles(subject_id, roles, false)
    }

    fn dispatch_role_sync(&self, subject_id: i64, synced: &SyncResult, detach: bool) {
        if !synced.attached.is_empty() {
            self.emit(Event::RoleAssigned {
                subject_id,
                role_ids: synced.attached.clone(),
            });
        }

        if detach && !synced.detached.is_empty() {
            self.emit(Event::RoleRevoked {
                subject_id,
                role: None,
                role_ids: synced.detached.clone(),
            });
        }
    }

    /// Revoke one role from a subject.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role identifier.
    pub fn revoke_role(&self, subject_id: i64, role: impl Into<Identifier>) -> Result<bool> {
        let role = self.resolve_role(role)?;
        let detached = self.store.detach_role(subject_id, role.id)?;

        if detached {
            self.emit(Event::RoleRevoked {
                subject_id,
                role: Some(role.clone()),
                role_ids: vec![role.id],
            });
        }

        Ok(detached)
    }

    /// Revoke every role from a subject. Returns the number detached.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn revoke_roles(&self, subject_id: i64) -> Result<usize> {
        let role_ids = self.store.detach_all_roles(subject_id)?;
        let count = role_ids.len();

        self.emit(Event::RoleRevoked {
            subject_id,
            role: None,
            role_ids,
        });

        Ok(count)
    }

    /// Names of the subject's roles, ordered by name.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn get_role_names(&self, subject_id: i64) -> Result<Vec<String>> {
        Ok(self
            .store
            .roles_of_subject(subject_id)?
            .into_iter()
            .map(|role| role.name)
            .collect())
    }

    /// Role labels keyed by role name, falling back to the name.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn get_role_labels(&self, subject_id: i64) -> Result<BTreeMap<String, String>> {
        let mut labels = BTreeMap::new();

        for role in self.store.roles_of_subject(subject_id)? {
            labels.insert(role.name.clone(), role.display_label().to_string());
        }

        Ok(labels)
    }

    /// Roles assigned to a subject.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn roles_of_subject(&self, subject_id: i64) -> Result<Vec<Role>> {
        self.store.roles_of_subject(subject_id)
    }

    /// Subject IDs holding a role.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn subjects_with_role(&self, role: impl Into<Identifier>) -> Result<Vec<i64>> {
        let role = self.resolve_role(role)?;
        self.store.subject_ids_with_role(role.id)
    }

    /// True when the subject has any of the given role names.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_role(&self, subject_id: i64, role: &str) -> Result<bool> {
        self.has_any_role(subject_id, [role])
    }

    /// True when the subject has any of the given role names.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_any_role<I, T>(&self, subject_id: i64, roles: I) -> Result<bool>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let wanted: HashSet<String> = roles
            .into_iter()
            .map(|role| role.as_ref().to_string())
            .collect();

        if wanted.is_empty() {
            return Ok(false);
        }

        Ok(self
            .get_role_names(subject_id)?
            .into_iter()
            .any(|name| wanted.contains(&name)))
    }

    /// True when the subject has every given role name. An empty list is false.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_all_roles<I, T>(&self, subject_id: i64, roles: I) -> Result<bool>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let assigned: HashSet<String> = self.get_role_names(subject_id)?.into_iter().collect();
        let mut wanted = roles.into_iter().peekable();

        if wanted.peek().is_none() {
            return Ok(false);
        }

        Ok(wanted.all(|role| assigned.contains(role.as_ref())))
    }

    // ---------------------------------------------------------------------
    // Permissions
    // ---------------------------------------------------------------------

    /// Create a permission. `group` and `is_wildcard` are derived on save.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Duplicate`] when the name is taken.
    pub fn create_permission(&self, permission: NewPermission) -> Result<Permission> {
        self.store.create_permission(permission)
    }

    /// Create a permission with only a name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Duplicate`] when the name is taken.
    pub fn create_permission_named(&self, name: &str) -> Result<Permission> {
        self.create_permission(NewPermission::new(name))
    }

    /// Update a permission. `is_wildcard` is recalculated from the name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] or [`Error::Duplicate`].
    pub fn update_permission(&self, permission: &Permission) -> Result<Permission> {
        self.store.update_permission(permission)
    }

    /// Resolve a permission by ID or name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] when no permission matches.
    pub fn resolve_permission(&self, identifier: impl Into<Identifier>) -> Result<Permission> {
        let identifier = identifier.into();

        match &identifier {
            Identifier::Id(id) => self
                .store
                .find_permission(*id)?
                .ok_or_else(|| Error::not_found("permission", id)),
            Identifier::Name(name) => {
                if looks_like_id(name) {
                    if let Ok(id) = name.parse::<i64>() {
                        if let Some(permission) = self.store.find_permission(id)? {
                            return Ok(permission);
                        }
                    }
                }

                self.store
                    .find_permission_by_name(name)?
                    .ok_or_else(|| Error::not_found("permission", name))
            }
        }
    }

    /// Find a permission without throwing.
    ///
    /// # Errors
    ///
    /// Returns an error only when the store fails.
    pub fn find_permission(&self, identifier: impl Into<Identifier>) -> Result<Option<Permission>> {
        let identifier = identifier.into();

        match &identifier {
            Identifier::Id(id) => self.store.find_permission(*id),
            Identifier::Name(name) => {
                if looks_like_id(name) {
                    if let Ok(id) = name.parse::<i64>() {
                        if let Some(permission) = self.store.find_permission(id)? {
                            return Ok(Some(permission));
                        }
                    }
                }

                self.store.find_permission_by_name(name)
            }
        }
    }

    /// Find a permission by its unique name, without the numeric-ID fallback.
    ///
    /// # Errors
    ///
    /// Returns an error only when the store fails.
    pub fn find_permission_by_name(&self, name: &str) -> Result<Option<Permission>> {
        self.store.find_permission_by_name(name)
    }

    /// All permissions.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn permissions(&self) -> Result<Vec<Permission>> {
        self.store.permissions()
    }

    /// Permissions in a group, matched against the name prefix (`users.`).
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn permissions_by_group(&self, group: &str) -> Result<Vec<Permission>> {
        self.store.permissions_by_group(group)
    }

    /// Permissions whose name ends in `*`.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn wildcard_permissions(&self) -> Result<Vec<Permission>> {
        self.store.wildcard_permissions()
    }

    /// Delete a permission and emit revoke events for the roles that held it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] when the permission does not exist.
    pub fn delete_permission(
        &self,
        permission: impl Into<Identifier>,
    ) -> Result<DeletedPermission> {
        let permission = self.resolve_permission(permission)?;
        let deleted = self.store.delete_permission(permission.id)?;

        for role_id in &deleted.role_ids {
            if let Some(role) = self.store.find_role(*role_id)? {
                self.emit(Event::PermissionRevoked {
                    role,
                    permission: Some(deleted.permission.clone()),
                    permission_ids: vec![deleted.permission.id],
                });
            }
        }

        Ok(deleted)
    }

    /// Grant permissions to a role. Existing grants are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role or permission.
    pub fn give_permission_to(
        &self,
        role: impl Into<Identifier>,
        permissions: &[Identifier],
    ) -> Result<Vec<i64>> {
        let role = self.resolve_role(role)?;
        // Resolve every identifier before attaching anything, so an unknown
        // name cannot leave a partial grant behind (PHP parity).
        let resolved = permissions
            .iter()
            .map(|identifier| self.resolve_permission(identifier))
            .collect::<Result<Vec<_>>>()?;
        let mut attached = Vec::new();

        for permission in resolved {
            if self.store.attach_permission(role.id, permission.id)? {
                attached.push(permission.id);
            }
        }

        if !attached.is_empty() {
            self.emit(Event::PermissionGranted {
                role,
                permission_ids: attached.clone(),
            });
        }

        Ok(attached)
    }

    /// Grant permissions by name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role or permission.
    pub fn give_permission_names<I, T>(
        &self,
        role: impl Into<Identifier>,
        permissions: I,
    ) -> Result<Vec<i64>>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        self.give_permission_to(role, &Identifier::names(permissions))
    }

    /// Make the role's permissions exactly `permissions`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role or permission.
    pub fn sync_permissions(
        &self,
        role: impl Into<Identifier>,
        permissions: &[Identifier],
    ) -> Result<SyncResult> {
        let role = self.resolve_role(role)?;
        let permission_ids = permissions
            .iter()
            .map(|identifier| {
                self.resolve_permission(identifier)
                    .map(|permission| permission.id)
            })
            .collect::<Result<Vec<_>>>()?;

        let synced = self.store.sync_permissions(role.id, &permission_ids)?;

        if !synced.attached.is_empty() {
            self.emit(Event::PermissionGranted {
                role: role.clone(),
                permission_ids: synced.attached.clone(),
            });
        }
        if !synced.detached.is_empty() {
            self.emit(Event::PermissionRevoked {
                role,
                permission: None,
                permission_ids: synced.detached.clone(),
            });
        }

        Ok(synced)
    }

    /// Revoke one permission from a role.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role or permission.
    pub fn revoke_permission_to(
        &self,
        role: impl Into<Identifier>,
        permission: impl Into<Identifier>,
    ) -> Result<bool> {
        let role = self.resolve_role(role)?;
        let permission = self.resolve_permission(permission)?;
        let detached = self.store.detach_permission(role.id, permission.id)?;

        if detached {
            self.emit(Event::PermissionRevoked {
                role,
                permission: Some(permission.clone()),
                permission_ids: vec![permission.id],
            });
        }

        Ok(detached)
    }

    /// Revoke every permission from a role. Returns the number detached.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn revoke_all_permissions(&self, role: impl Into<Identifier>) -> Result<usize> {
        let role = self.resolve_role(role)?;
        let permission_ids = self.store.detach_all_permissions(role.id)?;
        let count = permission_ids.len();

        self.emit(Event::PermissionRevoked {
            role,
            permission: None,
            permission_ids,
        });

        Ok(count)
    }

    /// Permissions directly granted to a role.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn permissions_of_role(&self, role: impl Into<Identifier>) -> Result<Vec<Permission>> {
        let role = self.resolve_role(role)?;
        self.store.permissions_of_role(role.id)
    }

    /// Whether a role directly holds a permission.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NotFound`] for an unknown role or permission.
    pub fn role_has_permission(
        &self,
        role: impl Into<Identifier>,
        permission: impl Into<Identifier>,
    ) -> Result<bool> {
        let role = self.resolve_role(role)?;

        // An unknown permission is simply not held, matching
        // `Role::hasPermission()`.
        let Some(permission) = self.find_permission(permission)? else {
            return Ok(false);
        };

        self.store.role_has_permission(role.id, permission.id)
    }

    /// All permissions inherited through the subject's roles, deduplicated.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn get_permissions(&self, subject_id: i64) -> Result<Vec<Permission>> {
        let mut seen = HashSet::new();
        let mut permissions = Vec::new();

        for role in self.store.roles_of_subject(subject_id)? {
            for permission in self.store.permissions_of_role(role.id)? {
                if seen.insert(permission.id) {
                    permissions.push(permission);
                }
            }
        }

        Ok(permissions)
    }

    /// Permission names inherited through roles.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn get_permission_names(&self, subject_id: i64) -> Result<Vec<String>> {
        Ok(self
            .get_permissions(subject_id)?
            .into_iter()
            .map(|permission| permission.name)
            .collect())
    }

    /// Whether the subject holds a permission by name, honouring wildcards.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_permission(&self, subject_id: i64, permission: &str) -> Result<bool> {
        let held = self.get_permission_names(subject_id)?;
        Ok(permission_held(
            permission,
            &held,
            self.config.wildcard_enabled,
        ))
    }

    /// Whether the subject holds at least one of the given permissions.
    ///
    /// Permission names are loaded once, so this is cheaper than calling
    /// [`has_permission`](Self::has_permission) in a loop. An empty list is
    /// false, matching the middleware rules.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_any_permission<I, T>(&self, subject_id: i64, permissions: I) -> Result<bool>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let held = self.get_permission_names(subject_id)?;

        Ok(permissions.into_iter().any(|permission| {
            permission_held(permission.as_ref(), &held, self.config.wildcard_enabled)
        }))
    }

    /// Whether the subject holds every one of the given permissions.
    ///
    /// Permission names are loaded once. An empty list is false, matching
    /// the middleware rules.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_all_permissions<I, T>(&self, subject_id: i64, permissions: I) -> Result<bool>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let held = self.get_permission_names(subject_id)?;
        let mut wanted = permissions.into_iter().peekable();

        if wanted.peek().is_none() {
            return Ok(false);
        }

        Ok(wanted.all(|permission| {
            permission_held(permission.as_ref(), &held, self.config.wildcard_enabled)
        }))
    }

    /// Whether the subject holds a permission model by name.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn has_permission_model(&self, subject_id: i64, permission: &Permission) -> Result<bool> {
        self.has_permission(subject_id, &permission.name)
    }

    /// Whether the subject holds the literal `*` permission.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn is_super_admin(&self, subject_id: i64) -> Result<bool> {
        if !self.config.wildcard_enabled {
            return Ok(false);
        }

        Ok(self
            .get_permission_names(subject_id)?
            .iter()
            .any(|name| name == "*"))
    }
}

fn permission_held(permission: &str, held: &[String], wildcard_enabled: bool) -> bool {
    held.iter().any(|name| name == permission)
        || (wildcard_enabled && matches_wildcard(permission, held))
}

impl Identifier {
    /// Convert an iterator of strings into identifiers.
    pub fn names<I, T>(names: I) -> Vec<Self>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        names
            .into_iter()
            .map(|name| Self::Name(name.as_ref().to_string()))
            .collect()
    }
}
