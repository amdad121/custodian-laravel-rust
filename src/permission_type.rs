//! Type-safe permission actions.

use std::fmt;

/// The action part of a dotted permission name (`posts.delete` -> `Delete`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionType {
    /// `read`
    Read,
    /// `write`
    Write,
    /// `delete`
    Delete,
    /// `manage`
    Manage,
    /// `view_any`
    ViewAny,
    /// `view`
    View,
    /// `create`
    Create,
    /// `update`
    Update,
    /// `restore`
    Restore,
    /// `force_delete`
    ForceDelete,
}

impl PermissionType {
    /// All variants.
    pub const ALL: [Self; 10] = [
        Self::Read,
        Self::Write,
        Self::Delete,
        Self::Manage,
        Self::ViewAny,
        Self::View,
        Self::Create,
        Self::Update,
        Self::Restore,
        Self::ForceDelete,
    ];

    /// The raw string value stored in the permission name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Delete => "delete",
            Self::Manage => "manage",
            Self::ViewAny => "view_any",
            Self::View => "view",
            Self::Create => "create",
            Self::Update => "update",
            Self::Restore => "restore",
            Self::ForceDelete => "force_delete",
        }
    }

    /// Parse a permission action.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|variant| variant.as_str() == value)
    }

    /// Human readable label (`view_any` -> `View any`).
    #[must_use]
    pub fn label(self) -> String {
        let value = self.as_str();
        let mut chars = value.chars();
        match chars.next() {
            Some(first) => {
                format!("{}{}", first.to_ascii_uppercase(), chars.as_str()).replace('_', " ")
            }
            None => String::new(),
        }
    }
}

impl fmt::Display for PermissionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
