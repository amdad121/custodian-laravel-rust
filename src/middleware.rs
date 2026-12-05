//! Framework-neutral route middleware helpers.
//!
//! These are the Rust equivalents of `RoleMiddleware`,
//! `PermissionMiddleware` and `RoleOrPermissionMiddleware`:
//!
//! * unauthenticated requests fail with **401**;
//! * an authenticated principal that cannot hold roles, or lacks access, fails
//!   with **403**;
//! * parameters may be comma- or pipe-separated (`role:admin,editor`);
//! * all three middleware types accept **any** one of the listed values,
//!   matching the PHP package.

use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::store::Store;

/// The authenticated principal for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    /// No authenticated user: middleware returns 401.
    Unauthenticated,
    /// An authenticated user that can hold roles.
    Roleable(i64),
    /// An authenticated user that cannot hold roles (another guard): 403.
    Other,
}

impl Principal {
    /// A principal holding roles.
    #[must_use]
    pub const fn roleable(subject_id: i64) -> Self {
        Self::Roleable(subject_id)
    }
}

/// A middleware access check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Middleware {
    /// Any one of the roles is required.
    Role,
    /// All of the permissions are required.
    Permission,
    /// Any one role or permission is required.
    RoleOrPermission,
}

impl Middleware {
    /// Run the check for a principal and its raw parameters.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] with status 401 or 403 when access is denied.
    pub fn check<S: Store>(
        self,
        custodian: &Custodian<S>,
        principal: Principal,
        parameters: &[String],
    ) -> Result<()> {
        let subject_id = match principal {
            Principal::Unauthenticated => {
                return Err(Error::http(401, "Unauthenticated."));
            }
            Principal::Other => {
                let items = parse_parameters(parameters).join(", ");
                return Err(Error::http(403, denied_message(self, &items)));
            }
            Principal::Roleable(subject_id) => subject_id,
        };

        let items = parse_parameters(parameters);

        match self {
            Self::Role => {
                let roles = items.iter().map(String::as_str);
                if custodian.has_any_role(subject_id, roles)? {
                    Ok(())
                } else {
                    Err(Error::http(
                        403,
                        format!("User does not have role: {}", items.join(", ")),
                    ))
                }
            }
            Self::Permission => {
                // An empty permission list cannot be satisfied.
                if items.is_empty() {
                    return Err(Error::http(403, "User does not have permission: "));
                }

                if custodian.has_any_permission(subject_id, items.iter().map(String::as_str))? {
                    Ok(())
                } else {
                    Err(Error::http(
                        403,
                        format!("User does not have permission: {}", items.join(", ")),
                    ))
                }
            }
            Self::RoleOrPermission => {
                let roles = items.iter().map(String::as_str);
                let permissions = items.iter().map(String::as_str);

                if custodian.has_any_role(subject_id, roles)?
                    || custodian.has_any_permission(subject_id, permissions)?
                {
                    Ok(())
                } else {
                    Err(Error::http(
                        403,
                        format!(
                            "User does not have role or permission: {}",
                            items.join(", ")
                        ),
                    ))
                }
            }
        }
    }
}

fn denied_message(middleware: Middleware, items: &str) -> String {
    match middleware {
        Middleware::Role => format!("User does not have role: {items}"),
        Middleware::Permission => format!("User does not have permission: {items}"),
        Middleware::RoleOrPermission => format!("User does not have role or permission: {items}"),
    }
}

/// Flatten comma- or pipe-separated middleware parameters.
///
/// Empty fragments and surrounding whitespace are removed, matching
/// the package middleware parameter parsing.
#[must_use]
pub fn parse_parameters<I, T>(parameters: I) -> Vec<String>
where
    I: IntoIterator<Item = T>,
    T: AsRef<str>,
{
    parameters
        .into_iter()
        .flat_map(|parameter| {
            parameter
                .as_ref()
                .split([',', '|'])
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .collect()
}
