//! In-memory store, useful for tests, examples and short-lived processes.
//!
//! It implements exactly the same contract as [`SqliteStore`](crate::SqliteStore);
//! swapping stores does not change service behaviour.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard};

use crate::error::{Error, Result};
use crate::model::{NewPermission, NewRole, Permission, Role};
use crate::store::{DeletedPermission, DeletedRole, Store, SyncResult};

#[derive(Debug)]
struct State {
    roles: BTreeMap<i64, Role>,
    permissions: BTreeMap<i64, Permission>,
    role_permissions: BTreeMap<i64, BTreeSet<i64>>,
    role_subjects: BTreeMap<i64, BTreeSet<i64>>,
    next_role_id: i64,
    next_permission_id: i64,
}

impl Default for State {
    fn default() -> Self {
        Self {
            roles: BTreeMap::new(),
            permissions: BTreeMap::new(),
            role_permissions: BTreeMap::new(),
            role_subjects: BTreeMap::new(),
            next_role_id: 1,
            next_permission_id: 1,
        }
    }
}

/// A thread-safe, dependency-free store backed by a `BTreeMap`.
#[derive(Debug, Default)]
pub struct MemoryStore {
    state: Mutex<State>,
}

impl MemoryStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| Error::Storage("memory store lock poisoned".to_string()))
    }

    fn role_by_name<'a>(state: &'a State, name: &str) -> Option<&'a Role> {
        state.roles.values().find(|role| role.name == name)
    }

    fn permission_by_name<'a>(state: &'a State, name: &str) -> Option<&'a Permission> {
        state
            .permissions
            .values()
            .find(|permission| permission.name == name)
    }
}

fn starts_with_ignore_ascii_case(value: &str, prefix: &str) -> bool {
    value
        .as_bytes()
        .get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix.as_bytes()))
}

impl Store for MemoryStore {
    fn create_role(&self, role: NewRole) -> Result<Role> {
        let mut state = self.state()?;

        if Self::role_by_name(&state, &role.name).is_some() {
            return Err(Error::Duplicate {
                model: "role",
                name: role.name,
            });
        }

        let id = state.next_role_id;
        state.next_role_id += 1;

        let stored = Role {
            id,
            name: role.name,
            label: role.label,
            description: role.description,
            is_protected: role.is_protected,
        };
        state.roles.insert(id, stored.clone());

        Ok(stored)
    }

    fn update_role(&self, role: &Role) -> Result<Role> {
        let mut state = self.state()?;

        if !state.roles.contains_key(&role.id) {
            return Err(Error::not_found("role", role.id));
        }

        if state
            .roles
            .values()
            .any(|existing| existing.name == role.name && existing.id != role.id)
        {
            return Err(Error::Duplicate {
                model: "role",
                name: role.name.clone(),
            });
        }

        state.roles.insert(role.id, role.clone());

        Ok(role.clone())
    }

    fn find_role(&self, id: i64) -> Result<Option<Role>> {
        Ok(self.state()?.roles.get(&id).cloned())
    }

    fn find_role_by_name(&self, name: &str) -> Result<Option<Role>> {
        let state = self.state()?;
        Ok(Self::role_by_name(&state, name).cloned())
    }

    fn roles(&self) -> Result<Vec<Role>> {
        let mut roles: Vec<Role> = self.state()?.roles.values().cloned().collect();
        roles.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(roles)
    }

    fn delete_role(&self, id: i64) -> Result<DeletedRole> {
        let mut state = self.state()?;

        let Some(role) = state.roles.get(&id).cloned() else {
            return Err(Error::not_found("role", id));
        };

        if role.is_protected {
            return Err(Error::ProtectedRole(role.name));
        }

        let permission_ids = state
            .role_permissions
            .remove(&id)
            .map(|ids| ids.into_iter().collect())
            .unwrap_or_default();
        let subject_ids = state
            .role_subjects
            .remove(&id)
            .map(|ids| ids.into_iter().collect())
            .unwrap_or_default();

        state.roles.remove(&id);

        Ok(DeletedRole {
            role,
            permission_ids,
            subject_ids,
        })
    }

    fn roles_by_protection(&self, protected: bool) -> Result<Vec<Role>> {
        let mut roles: Vec<Role> = self
            .state()?
            .roles
            .values()
            .filter(|role| role.is_protected == protected)
            .cloned()
            .collect();
        roles.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(roles)
    }

    fn create_permission(&self, permission: NewPermission) -> Result<Permission> {
        let mut state = self.state()?;

        if Self::permission_by_name(&state, &permission.name).is_some() {
            return Err(Error::Duplicate {
                model: "permission",
                name: permission.name,
            });
        }

        let normalized = permission.normalized();
        let id = state.next_permission_id;
        state.next_permission_id += 1;

        let stored = Permission {
            id,
            name: permission.name,
            label: permission.label,
            description: permission.description,
            group: normalized.group,
            is_wildcard: normalized.is_wildcard,
        };
        state.permissions.insert(id, stored.clone());

        Ok(stored)
    }

    fn update_permission(&self, permission: &Permission) -> Result<Permission> {
        let mut state = self.state()?;

        if !state.permissions.contains_key(&permission.id) {
            return Err(Error::not_found("permission", permission.id));
        }

        if state
            .permissions
            .values()
            .any(|existing| existing.name == permission.name && existing.id != permission.id)
        {
            return Err(Error::Duplicate {
                model: "permission",
                name: permission.name.clone(),
            });
        }

        let is_wildcard = permission.name.ends_with('*');
        let group = match &permission.group {
            Some(group) if !group.is_empty() => Some(group.clone()),
            _ => Some(
                permission
                    .name
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .to_string(),
            ),
        };

        let stored = Permission {
            group,
            is_wildcard,
            ..permission.clone()
        };
        state.permissions.insert(stored.id, stored.clone());

        Ok(stored)
    }

    fn find_permission(&self, id: i64) -> Result<Option<Permission>> {
        Ok(self.state()?.permissions.get(&id).cloned())
    }

    fn find_permission_by_name(&self, name: &str) -> Result<Option<Permission>> {
        let state = self.state()?;
        Ok(Self::permission_by_name(&state, name).cloned())
    }

    fn permissions(&self) -> Result<Vec<Permission>> {
        let mut permissions: Vec<Permission> =
            self.state()?.permissions.values().cloned().collect();
        permissions.sort_by(|left, right| {
            left.name
                .cmp(&right.name)
                .then_with(|| left.id.cmp(&right.id))
        });
        Ok(permissions)
    }

    fn permissions_by_group(&self, group: &str) -> Result<Vec<Permission>> {
        let prefix = format!("{group}.");

        let mut permissions: Vec<Permission> = self
            .state()?
            .permissions
            .values()
            .filter(|permission| starts_with_ignore_ascii_case(&permission.name, &prefix))
            .cloned()
            .collect();
        permissions.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(permissions)
    }

    fn wildcard_permissions(&self) -> Result<Vec<Permission>> {
        let mut permissions: Vec<Permission> = self
            .state()?
            .permissions
            .values()
            .filter(|permission| permission.name.ends_with('*'))
            .cloned()
            .collect();
        permissions.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(permissions)
    }

    fn delete_permission(&self, id: i64) -> Result<DeletedPermission> {
        let mut state = self.state()?;

        let Some(permission) = state.permissions.remove(&id) else {
            return Err(Error::not_found("permission", id));
        };

        let mut role_ids = Vec::new();
        for (role_id, permissions) in &mut state.role_permissions {
            if permissions.remove(&id) {
                role_ids.push(*role_id);
            }
        }
        role_ids.sort_unstable();

        Ok(DeletedPermission {
            permission,
            role_ids,
        })
    }

    fn attach_role(&self, subject_id: i64, role_id: i64) -> Result<bool> {
        let mut state = self.state()?;

        if !state.roles.contains_key(&role_id) {
            return Err(Error::not_found("role", role_id));
        }

        let inserted = state
            .role_subjects
            .entry(role_id)
            .or_default()
            .insert(subject_id);

        Ok(inserted)
    }

    fn detach_role(&self, subject_id: i64, role_id: i64) -> Result<bool> {
        let mut state = self.state()?;

        Ok(state
            .role_subjects
            .get_mut(&role_id)
            .is_some_and(|subjects| subjects.remove(&subject_id)))
    }

    fn sync_roles(&self, subject_id: i64, role_ids: &[i64]) -> Result<SyncResult> {
        let target: BTreeSet<i64> = role_ids.iter().copied().collect();
        let mut state = self.state()?;

        for role_id in &target {
            if !state.roles.contains_key(role_id) {
                return Err(Error::not_found("role", role_id));
            }
        }

        let mut existing = BTreeSet::new();
        for (role_id, subjects) in &state.role_subjects {
            if subjects.contains(&subject_id) {
                existing.insert(*role_id);
            }
        }

        let attached: Vec<i64> = target.difference(&existing).copied().collect();
        let detached: Vec<i64> = existing.difference(&target).copied().collect();

        for role_id in &detached {
            if let Some(subjects) = state.role_subjects.get_mut(role_id) {
                subjects.remove(&subject_id);
            }
        }
        for role_id in &attached {
            state
                .role_subjects
                .entry(*role_id)
                .or_default()
                .insert(subject_id);
        }

        Ok(SyncResult { attached, detached })
    }

    fn detach_all_roles(&self, subject_id: i64) -> Result<Vec<i64>> {
        let mut state = self.state()?;
        let mut role_ids = Vec::new();

        for (role_id, subjects) in &mut state.role_subjects {
            if subjects.remove(&subject_id) {
                role_ids.push(*role_id);
            }
        }
        role_ids.sort_unstable();

        Ok(role_ids)
    }

    fn role_ids_of_subject(&self, subject_id: i64) -> Result<Vec<i64>> {
        let state = self.state()?;
        let mut role_ids: Vec<i64> = state
            .role_subjects
            .iter()
            .filter(|(_, subjects)| subjects.contains(&subject_id))
            .map(|(role_id, _)| *role_id)
            .collect();
        role_ids.sort_unstable();
        Ok(role_ids)
    }

    fn roles_of_subject(&self, subject_id: i64) -> Result<Vec<Role>> {
        let state = self.state()?;
        let mut roles: Vec<Role> = state
            .role_subjects
            .iter()
            .filter(|(_, subjects)| subjects.contains(&subject_id))
            .filter_map(|(role_id, _)| state.roles.get(role_id).cloned())
            .collect();
        roles.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(roles)
    }

    fn subject_ids_with_role(&self, role_id: i64) -> Result<Vec<i64>> {
        Ok(self
            .state()?
            .role_subjects
            .get(&role_id)
            .map(|subjects| subjects.iter().copied().collect())
            .unwrap_or_default())
    }

    fn attach_permission(&self, role_id: i64, permission_id: i64) -> Result<bool> {
        let mut state = self.state()?;

        if !state.roles.contains_key(&role_id) {
            return Err(Error::not_found("role", role_id));
        }
        if !state.permissions.contains_key(&permission_id) {
            return Err(Error::not_found("permission", permission_id));
        }

        Ok(state
            .role_permissions
            .entry(role_id)
            .or_default()
            .insert(permission_id))
    }

    fn detach_permission(&self, role_id: i64, permission_id: i64) -> Result<bool> {
        let mut state = self.state()?;

        Ok(state
            .role_permissions
            .get_mut(&role_id)
            .is_some_and(|permissions| permissions.remove(&permission_id)))
    }

    fn sync_permissions(&self, role_id: i64, permission_ids: &[i64]) -> Result<SyncResult> {
        let target: BTreeSet<i64> = permission_ids.iter().copied().collect();
        let mut state = self.state()?;

        if !state.roles.contains_key(&role_id) {
            return Err(Error::not_found("role", role_id));
        }
        for permission_id in &target {
            if !state.permissions.contains_key(permission_id) {
                return Err(Error::not_found("permission", permission_id));
            }
        }

        let existing: BTreeSet<i64> = state
            .role_permissions
            .get(&role_id)
            .cloned()
            .unwrap_or_default();

        let attached: Vec<i64> = target.difference(&existing).copied().collect();
        let detached: Vec<i64> = existing.difference(&target).copied().collect();

        let entry = state.role_permissions.entry(role_id).or_default();
        for permission_id in &detached {
            entry.remove(permission_id);
        }
        for permission_id in &attached {
            entry.insert(*permission_id);
        }

        Ok(SyncResult { attached, detached })
    }

    fn detach_all_permissions(&self, role_id: i64) -> Result<Vec<i64>> {
        let mut state = self.state()?;
        let mut permission_ids: Vec<i64> = state
            .role_permissions
            .remove(&role_id)
            .map(|permissions| permissions.into_iter().collect())
            .unwrap_or_default();
        permission_ids.sort_unstable();
        Ok(permission_ids)
    }

    fn permission_ids_of_role(&self, role_id: i64) -> Result<Vec<i64>> {
        let mut permission_ids: Vec<i64> = self
            .state()?
            .role_permissions
            .get(&role_id)
            .map(|permissions| permissions.iter().copied().collect())
            .unwrap_or_default();
        permission_ids.sort_unstable();
        Ok(permission_ids)
    }

    fn permissions_of_role(&self, role_id: i64) -> Result<Vec<Permission>> {
        let state = self.state()?;
        let mut permissions: Vec<Permission> = state
            .role_permissions
            .get(&role_id)
            .map(|ids| {
                ids.iter()
                    .filter_map(|permission_id| state.permissions.get(permission_id).cloned())
                    .collect()
            })
            .unwrap_or_default();
        permissions.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(permissions)
    }

    fn role_ids_of_permission(&self, permission_id: i64) -> Result<Vec<i64>> {
        let state = self.state()?;
        let mut role_ids: Vec<i64> = state
            .role_permissions
            .iter()
            .filter(|(_, permissions)| permissions.contains(&permission_id))
            .map(|(role_id, _)| *role_id)
            .collect();
        role_ids.sort_unstable();
        Ok(role_ids)
    }

    fn role_has_permission(&self, role_id: i64, permission_id: i64) -> Result<bool> {
        Ok(self
            .state()?
            .role_permissions
            .get(&role_id)
            .is_some_and(|permissions| permissions.contains(&permission_id)))
    }
}
