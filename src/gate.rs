//! Gate-style ability checks.
//!
//! The `Gate::before` hook grants an ability when the user holds the matching
//! permission or role, and returns `null` otherwise so application-defined
//! gates and policies still run.
//!
//! Abilities checked with arguments (for example `update`, `$post`) are left to
//! policies. The single exception is a literal `*` super-admin permission,
//! which passes every check.

use crate::custodian::Custodian;
use crate::error::{Error, Result};
use crate::store::Store;

/// A gate view over one subject.
///
/// ```
/// use custodian_laravel::{Custodian, Gate, MemoryStore};
///
/// # fn main() -> custodian_laravel::Result<()> {
/// let custodian = Custodian::new(MemoryStore::new());
/// custodian.create_role_named("admin")?;
/// custodian.assign_role_names(7, ["admin"])?;
///
/// let gate = Gate::new(&custodian, 7);
/// assert!(gate.allows("admin")?);
/// assert_eq!(gate.before("admin", 0)?, Some(true));
/// // An ability that is neither a permission nor a role abstains.
/// assert_eq!(gate.before("posts.edit", 0)?, None);
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Copy)]
pub struct Gate<'a, S: Store> {
    custodian: &'a Custodian<S>,
    subject_id: i64,
}

impl<'a, S: Store> Gate<'a, S> {
    /// Build a gate for a subject.
    #[must_use]
    pub const fn new(custodian: &'a Custodian<S>, subject_id: i64) -> Self {
        Self {
            custodian,
            subject_id,
        }
    }

    /// The subject this gate checks.
    #[must_use]
    pub const fn subject_id(&self) -> i64 {
        self.subject_id
    }

    /// The `Gate::before` hook.
    ///
    /// `argument_count` is the number of arguments passed to the ability
    /// check. Pass `0` for a plain `can('ability')`.
    ///
    /// Returns `Some(true)` when Custodian grants the ability, and `None` when
    /// the check should fall through to application gates and policies.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn before(&self, ability: &str, argument_count: usize) -> Result<Option<bool>> {
        if argument_count > 0 {
            return if self.custodian.is_super_admin(self.subject_id)? {
                Ok(Some(true))
            } else {
                Ok(None)
            };
        }

        let granted = self.custodian.has_permission(self.subject_id, ability)?
            || self.custodian.has_role(self.subject_id, ability)?;

        Ok(granted.then_some(true))
    }

    /// Resolve an ability using a fallback when the hook abstains.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn resolve<F>(&self, ability: &str, fallback: F) -> Result<bool>
    where
        F: FnOnce() -> bool,
    {
        Ok(self.before(ability, 0)?.unwrap_or_else(fallback))
    }

    /// Whether the subject is granted an ability. An abstaining hook denies.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn allows(&self, ability: &str) -> Result<bool> {
        Ok(self.before(ability, 0)?.unwrap_or(false))
    }

    /// Whether the subject is denied an ability.
    ///
    /// # Errors
    ///
    /// Returns an error when the store fails.
    pub fn denies(&self, ability: &str) -> Result<bool> {
        self.allows(ability).map(|allowed| !allowed)
    }

    /// Require an ability, returning a 403 [`Error::Http`] otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] with status 403 when the ability is not granted.
    pub fn authorize(&self, ability: &str) -> Result<()> {
        if self.allows(ability)? {
            Ok(())
        } else {
            Err(Error::http(
                403,
                format!("User does not have permission: {ability}"),
            ))
        }
    }

    /// Require any one of the given abilities.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Http`] with status 403 when none are granted.
    pub fn authorize_any(&self, abilities: &[&str]) -> Result<()> {
        for ability in abilities {
            if self.allows(ability)? {
                return Ok(());
            }
        }

        Err(Error::http(
            403,
            format!("User does not have permission: {}", abilities.join(", ")),
        ))
    }
}
