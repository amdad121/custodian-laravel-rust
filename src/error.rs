//! Error types shared by the store backends and the [`Custodian`](crate::Custodian) service.

use std::fmt;

/// Errors returned by Custodian.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A role or permission could not be resolved from an identifier.
    NotFound {
        /// `"role"` or `"permission"`.
        model: &'static str,
        /// The identifier that was looked up.
        identifier: String,
    },
    /// A protected role was about to be deleted.
    ProtectedRole(String),
    /// A role or permission name is already taken.
    Duplicate {
        /// `"role"` or `"permission"`.
        model: &'static str,
        /// The duplicate name.
        name: String,
    },
    /// An HTTP-style authorization failure (401/403).
    Http {
        /// HTTP status code.
        status: u16,
        /// Human readable message.
        message: String,
    },
    /// The storage backend failed.
    Storage(String),
}

impl Error {
    /// Build a not-found error.
    #[must_use]
    pub fn not_found(model: &'static str, identifier: impl fmt::Display) -> Self {
        Self::NotFound {
            model,
            identifier: identifier.to_string(),
        }
    }

    /// Build an HTTP error.
    #[must_use]
    pub fn http(status: u16, message: impl Into<String>) -> Self {
        Self::Http {
            status,
            message: message.into(),
        }
    }

    /// The HTTP status code for [`Error::Http`] variants, if applicable.
    #[must_use]
    pub const fn status(&self) -> Option<u16> {
        match self {
            Self::Http { status, .. } => Some(*status),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { model, identifier } => {
                write!(f, "No query results for model [{model}] {identifier}")
            }
            Self::ProtectedRole(role) => write!(f, "Cannot delete protected role: {role}"),
            Self::Duplicate { model, name } => {
                write!(f, "A {model} named already exists: {name}")
            }
            Self::Http { message, .. } | Self::Storage(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

impl From<rusqlite::Error> for Error {
    fn from(error: rusqlite::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

/// Convenience result type.
pub type Result<T> = std::result::Result<T, Error>;
