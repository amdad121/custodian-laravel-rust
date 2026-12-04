//! Identifiers accepted by the service: a numeric ID or a name.

/// A role or permission reference.
///
/// Digit-only names are resolved as IDs first and then as names, matching
/// the ID-first lookup. This keeps
/// numeric names such as `2024` usable while preferring the primary key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Identifier {
    /// Primary key.
    Id(i64),
    /// Unique name.
    Name(String),
}

impl Identifier {
    /// Reference by ID.
    #[must_use]
    pub const fn id(id: i64) -> Self {
        Self::Id(id)
    }

    /// Reference by name.
    #[must_use]
    pub fn name(name: impl Into<String>) -> Self {
        Self::Name(name.into())
    }
}

impl From<i64> for Identifier {
    fn from(id: i64) -> Self {
        Self::Id(id)
    }
}

impl From<&str> for Identifier {
    fn from(name: &str) -> Self {
        Self::Name(name.to_string())
    }
}

impl From<String> for Identifier {
    fn from(name: String) -> Self {
        Self::Name(name)
    }
}

impl From<&String> for Identifier {
    fn from(name: &String) -> Self {
        Self::Name(name.clone())
    }
}

impl From<&Identifier> for Identifier {
    fn from(identifier: &Identifier) -> Self {
        identifier.clone()
    }
}

impl From<&crate::model::Role> for Identifier {
    fn from(role: &crate::model::Role) -> Self {
        Self::Id(role.id)
    }
}

impl From<&crate::model::Permission> for Identifier {
    fn from(permission: &crate::model::Permission) -> Self {
        Self::Id(permission.id)
    }
}

/// True when the string is non-empty and consists only of ASCII digits.
#[must_use]
pub fn looks_like_id(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}
