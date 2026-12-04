//! Role and permission domain models.

use crate::permission_type::PermissionType;

/// A role that can be assigned to subjects and hold permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    /// Database identifier.
    pub id: i64,
    /// Unique role name.
    pub name: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Protected roles cannot be deleted.
    pub is_protected: bool,
}

impl Role {
    /// The role name (parity with `Role::getName()`).
    #[must_use]
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// The role label.
    #[must_use]
    pub fn get_label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// The role description.
    #[must_use]
    pub fn get_description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Whether this role is protected from deletion.
    #[must_use]
    pub const fn is_protected_role(&self) -> bool {
        self.is_protected
    }

    /// Label, falling back to the name.
    #[must_use]
    pub fn display_label(&self) -> &str {
        self.label.as_deref().unwrap_or(&self.name)
    }
}

/// Data used to create a role.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewRole {
    /// Unique role name.
    pub name: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Whether the role is protected from deletion.
    pub is_protected: bool,
}

impl NewRole {
    /// Start a new role.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Set the label.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Set the description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Mark the role as protected.
    #[must_use]
    pub const fn protected(mut self, protected: bool) -> Self {
        self.is_protected = protected;
        self
    }
}

/// A permission that can be granted to roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permission {
    /// Database identifier.
    pub id: i64,
    /// Unique permission name (`users.create`, `posts.*`).
    pub name: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Group derived from the first name segment (`users`), unless set explicitly.
    pub group: Option<String>,
    /// Whether the permission ends in `*`.
    pub is_wildcard: bool,
}

impl Permission {
    /// The permission name.
    #[must_use]
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// The permission label.
    #[must_use]
    pub fn get_label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// The permission description.
    #[must_use]
    pub fn get_description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Derived flag: the name ends with `*`.
    #[must_use]
    pub fn is_wildcard(&self) -> bool {
        self.name.ends_with('*')
    }

    /// The permission group, derived from the first dotted segment.
    #[must_use]
    pub fn group_name(&self) -> &str {
        self.name.split('.').next().unwrap_or_default()
    }

    /// The permission group, derived from the first name segment.
    ///
    /// The stored `group` column is ignored here; read the
    /// [`group`](Self::group) field when you need the persisted value.
    #[must_use]
    pub fn get_group(&self) -> &str {
        self.group_name()
    }

    /// The action type from the last dotted segment, if it is a known action.
    #[must_use]
    pub fn get_type(&self) -> Option<PermissionType> {
        self.name.rsplit('.').next().and_then(PermissionType::parse)
    }
}

/// Data used to create a permission.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewPermission {
    /// Unique permission name.
    pub name: String,
    /// Optional display label.
    pub label: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Optional explicit group; derived from the name when empty.
    pub group: Option<String>,
}

impl NewPermission {
    /// Start a new permission.
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    /// Set the label.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Set the description.
    #[must_use]
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    /// Set an explicit group.
    #[must_use]
    pub fn group(mut self, group: impl Into<String>) -> Self {
        self.group = Some(group.into());
        self
    }

    /// Derive `is_wildcard` and `group` exactly like `Permission::booted()`.
    #[must_use]
    pub fn normalized(&self) -> NormalizedPermission {
        let is_wildcard = self.name.ends_with('*');
        let group = match &self.group {
            Some(group) if !group.is_empty() => Some(group.clone()),
            _ => Some(self.name.split('.').next().unwrap_or_default().to_string()),
        };

        NormalizedPermission { is_wildcard, group }
    }
}

/// Values derived from a permission name on save.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPermission {
    /// Whether the name ends with `*`.
    pub is_wildcard: bool,
    /// Group derived from the name, unless one was supplied.
    pub group: Option<String>,
}
