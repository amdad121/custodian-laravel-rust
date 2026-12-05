//! Laravel Rust integration.
//!
//! Enable it with the `laravel` feature:
//!
//! ```toml
//! custodian-laravel = { version = "0.1", features = ["laravel"] }
//! ```
//!
//! Add [`CustodianServiceProvider`] to the application's providers. The provider
//! registers a [`Custodian`] singleton, the package migrations, and the
//! `custodian:*` commands. It reads these settings from the environment:
//!
//! | Environment variable             | Default                 |
//! |----------------------------------|-------------------------|
//! | `CUSTODIAN_WILDCARD_ENABLED`     | `true`                  |
//! | `CUSTODIAN_TABLE_ROLES`          | `roles`                 |
//! | `CUSTODIAN_TABLE_PERMISSIONS`    | `permissions`           |
//! | `CUSTODIAN_TABLE_PERMISSION_ROLE`| `permission_role`       |
//! | `CUSTODIAN_TABLE_ROLE_USER`      | `role_user`             |
//! | `CUSTODIAN_DATABASE`             | `database/database.sqlite` |
//!
//! The engine is synchronous and backed by SQLite through `rusqlite`.
//! Laravel's migrations create the same tables in the application's SQLite
//! database, so the application must use SQLite for the Custodian connection.

use std::marker::PhantomData;
use std::path::Path;
use std::sync::Arc;

use laravel::auth::{Access, Authenticatable};
use laravel::config::{Config, Env};
use laravel::console::Console;
use laravel::container::{Container, Inject, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::http::{Middleware, Next, Request, Response};
use rusqlite::Connection;

use crate::custodian::Custodian;
use crate::error::Error as CustodianError;
use crate::events::EventSink;
use crate::model::{NewPermission, NewRole};
use crate::sqlite::{SqliteStore, Tables};

laravel::db::migrations!(fn custodian_migrations = "database/migrations");

/// Configuration read from the environment by [`CustodianServiceProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodianConfig {
    /// When true, a held `posts.*` permission grants `posts.edit`.
    pub wildcard_enabled: bool,
    /// Table names used by the SQLite store and the migrations.
    pub tables: Tables,
    /// Path to the SQLite database, or `:memory:`.
    pub database: String,
}

impl Default for CustodianConfig {
    fn default() -> Self {
        Self {
            wildcard_enabled: true,
            tables: Tables::default(),
            database: "database/database.sqlite".to_string(),
        }
    }
}

impl CustodianConfig {
    /// Read the package settings from the environment, keeping defaults for
    /// variables that are not set.
    #[must_use]
    pub fn from_env(env: &Env) -> Self {
        let defaults = Self::default();

        Self {
            wildcard_enabled: env
                .get("CUSTODIAN_WILDCARD_ENABLED")
                .unwrap_or(defaults.wildcard_enabled),
            tables: Tables {
                roles: env
                    .get("CUSTODIAN_TABLE_ROLES")
                    .unwrap_or(defaults.tables.roles),
                permissions: env
                    .get("CUSTODIAN_TABLE_PERMISSIONS")
                    .unwrap_or(defaults.tables.permissions),
                permission_role: env
                    .get("CUSTODIAN_TABLE_PERMISSION_ROLE")
                    .unwrap_or(defaults.tables.permission_role),
                role_user: env
                    .get("CUSTODIAN_TABLE_ROLE_USER")
                    .unwrap_or(defaults.tables.role_user),
            },
            database: env.get("CUSTODIAN_DATABASE").unwrap_or(defaults.database),
        }
    }

    /// Validate the table identifiers so none can break out of a query.
    ///
    /// # Errors
    ///
    /// Returns an error when a table name is empty or contains anything other
    /// than ASCII letters, digits, and underscores.
    pub fn validate(&self) -> crate::Result<()> {
        self.tables.validate()
    }
}

/// A concrete store type for the Laravel singleton.
pub type LaravelStore = SqliteStore;

/// The service type resolved from Laravel's container.
pub type LaravelCustodian = Custodian<LaravelStore>;

/// Registers Custodian in a Laravel Rust application.
///
/// ```ignore
/// laravel::Application::configure()
///     .with_providers([CustodianServiceProvider::new()])
///     .create();
/// ```
pub struct CustodianServiceProvider {
    config: Option<CustodianConfig>,
    events: Option<Arc<dyn EventSink>>,
}

impl CustodianServiceProvider {
    /// Create a provider that reads its settings from the environment.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            config: None,
            events: None,
        }
    }

    /// Create a provider with explicit settings, such as in tests.
    #[must_use]
    pub fn with_config(config: CustodianConfig) -> Self {
        Self {
            config: Some(config),
            events: None,
        }
    }

    /// Install an audit event sink for the registered service.
    #[must_use]
    pub fn with_events(mut self, events: Arc<dyn EventSink>) -> Self {
        self.events = Some(events);
        self
    }

    fn config_from(&self, env: &Env) -> CustodianConfig {
        self.config
            .clone()
            .unwrap_or_else(|| CustodianConfig::from_env(env))
    }
}

impl Default for CustodianServiceProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceProvider for CustodianServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.set(self.config_from(env));
    }

    fn register(&self, app: &mut Registrar) {
        let events = self.events.clone();

        app.singleton(move |app: Container| {
            let events = events.clone();

            async move {
                let config = app
                    .config()
                    .get::<CustodianConfig>()
                    .cloned()
                    .unwrap_or_default();
                config.validate()?;

                let store = if config.database == ":memory:" {
                    // The application migrations run on laravel-rust's own
                    // connection, which is a different in-memory database, so
                    // migrate this store directly.
                    let store = SqliteStore::from_connection(
                        Connection::open_in_memory()?,
                        config.tables.clone(),
                    )?;
                    store.migrate()?;
                    store
                } else {
                    let path = Path::new(&config.database);
                    if let Some(parent) = path.parent() {
                        if !parent.as_os_str().is_empty() {
                            std::fs::create_dir_all(parent)?;
                        }
                    }
                    SqliteStore::from_connection(Connection::open(path)?, config.tables.clone())?
                };

                let custodian = Custodian::new(store).with_wildcards(config.wildcard_enabled);

                Ok(match events {
                    Some(events) => custodian.with_events(events),
                    None => custodian,
                })
            }
        });

        app.migrations().add(custodian_migrations());
        app.discover(env!("CARGO_CRATE_NAME"));
    }

    async fn boot(&self, _app: &Container) -> laravel::Result<()> {
        std::future::ready(()).await;

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Error mapping
// ---------------------------------------------------------------------------

fn map_error(error: CustodianError) -> laravel::Error {
    match error {
        CustodianError::Http { status, message } => laravel::abort_with(status, message),
        other => laravel::Error::msg(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Authorization helpers
// ---------------------------------------------------------------------------

/// A user model that maps to a Custodian subject ID.
pub trait CustodianSubject {
    /// The subject ID used in the `role_user` pivot table.
    fn custodian_id(&self) -> i64;
}

/// The equivalent of Laravel's global `Gate::before` hook, for an
/// argument-less check.
///
/// Put it in a policy's `before` method:
///
/// ```ignore
/// #[laravel::auth::policy]
/// impl PostPolicy {
///     async fn before(user: &User, ability: &str) -> laravel::Result<Option<bool>> {
///         custodian_before(user, ability).await
///     }
/// }
/// ```
///
/// Returns `Some(true)` when the user holds the permission or role, and `None`
/// when the policy should decide.
///
/// # Errors
///
/// Returns an error when the service fails or is not registered.
pub async fn custodian_before<U: CustodianSubject>(
    user: &U,
    ability: &str,
) -> laravel::Result<Option<bool>> {
    let custodian = laravel::container::resolve::<LaravelCustodian>().await?;

    // Match the PHP gate hook: if the permissions table has not been
    // migrated yet, abstain instead of failing the request.
    if !custodian
        .store()
        .table_exists(&custodian.store().tables().permissions)
        .map_err(map_error)?
    {
        return Ok(None);
    }

    let subject = user.custodian_id();
    let granted = custodian
        .has_permission(subject, ability)
        .map_err(map_error)?
        || custodian.has_role(subject, ability).map_err(map_error)?;

    Ok(granted.then_some(true))
}

/// The equivalent of the `Gate::before` hook for a check that carries
/// arguments, such as `update($post)`.
///
/// Checks with arguments are left to policies unless the user holds the
/// literal `*` permission. Put this in the policy's `before` when its methods take
/// arguments:
///
/// ```ignore
/// async fn before(user: &User) -> laravel::Result<Option<bool>> {
///     custodian_before_with_arguments(user).await
/// }
/// ```
///
/// # Errors
///
/// Returns an error when the service fails or is not registered.
pub async fn custodian_before_with_arguments<U: CustodianSubject>(
    user: &U,
) -> laravel::Result<Option<bool>> {
    let custodian = laravel::container::resolve::<LaravelCustodian>().await?;

    if !custodian
        .store()
        .table_exists(&custodian.store().tables().permissions)
        .map_err(map_error)?
    {
        return Ok(None);
    }

    let super_admin = custodian
        .is_super_admin(user.custodian_id())
        .map_err(map_error)?;

    Ok(super_admin.then_some(true))
}

/// Build a Laravel policy closure that grants an ability when the user holds
/// the matching permission or role.
///
/// The closure implements Laravel's `Ability`, so pass it to `can` or
/// `authorize` directly:
///
/// ```ignore
/// let ability = custodian_ability_with::<User>(custodian.clone(), "posts.edit");
/// request.authorize(ability, ()).await?;
/// ```
pub fn custodian_ability_with<'a, U: CustodianSubject>(
    custodian: &'a LaravelCustodian,
    ability: &'static str,
) -> impl Fn(&U) -> laravel::Result<Access> + Copy + 'a {
    move |user: &U| -> laravel::Result<Access> {
        let subject = user.custodian_id();
        let allowed = custodian
            .has_permission(subject, ability)
            .map_err(map_error)?
            || custodian.has_role(subject, ability).map_err(map_error)?;

        Ok(if allowed {
            Access::allow()
        } else {
            Access::deny(format!("User does not have permission: {ability}"))
        })
    }
}

/// Build an ability that requires any one of the given roles.
pub fn custodian_role_ability_with<'a, U: CustodianSubject>(
    custodian: &'a LaravelCustodian,
    roles: &'static [&'static str],
) -> impl Fn(&U) -> laravel::Result<Access> + Copy + 'a {
    move |user: &U| -> laravel::Result<Access> {
        let allowed = custodian
            .has_any_role(user.custodian_id(), roles.iter().copied())
            .map_err(map_error)?;

        Ok(if allowed {
            Access::allow()
        } else {
            Access::deny(format!("User does not have role: {}", roles.join(", ")))
        })
    }
}

/// Build an ability that requires every one of the given permissions.
///
/// An empty list denies.
pub fn custodian_permission_ability_with<'a, U: CustodianSubject>(
    custodian: &'a LaravelCustodian,
    permissions: &'static [&'static str],
) -> impl Fn(&U) -> laravel::Result<Access> + Copy + 'a {
    move |user: &U| -> laravel::Result<Access> {
        let allowed = custodian
            .has_all_permissions(user.custodian_id(), permissions.iter().copied())
            .map_err(map_error)?;

        Ok(if allowed {
            Access::allow()
        } else {
            Access::deny(format!(
                "User does not have permission: {}",
                permissions.join(", ")
            ))
        })
    }
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

enum GuardKind {
    Role,
    Permission,
    RoleOrPermission,
}

/// Middleware requiring any one of the given roles.
///
/// Laravel Rust attaches middleware by value, so the roles are a field rather
/// than a `role:admin` route string:
///
/// ```ignore
/// route.get("/admin", handler).middleware(RequireRole::<User>::new(["admin"]));
/// ```
pub struct RequireRole<U>(Guard<U>);

impl<U: Authenticatable + CustodianSubject> RequireRole<U> {
    /// Build the middleware.
    #[must_use]
    pub fn new<I, S>(roles: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(Guard::new(GuardKind::Role, roles))
    }
}

/// Middleware requiring any one of the given permissions.
pub struct RequirePermission<U>(Guard<U>);

impl<U: Authenticatable + CustodianSubject> RequirePermission<U> {
    /// Build the middleware.
    #[must_use]
    pub fn new<I, S>(permissions: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(Guard::new(GuardKind::Permission, permissions))
    }
}

/// Middleware requiring any one of the given roles or permissions.
pub struct RequireRoleOrPermission<U>(Guard<U>);

impl<U: Authenticatable + CustodianSubject> RequireRoleOrPermission<U> {
    /// Build the middleware.
    #[must_use]
    pub fn new<I, S>(items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self(Guard::new(GuardKind::RoleOrPermission, items))
    }
}

struct Guard<U> {
    kind: GuardKind,
    items: Vec<String>,
    marker: PhantomData<fn() -> U>,
}

impl<U: Authenticatable + CustodianSubject> Guard<U> {
    fn new<I, S>(kind: GuardKind, items: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            kind,
            items: items.into_iter().map(Into::into).collect(),
            marker: PhantomData,
        }
    }

    async fn check(&self, request: &Request) -> laravel::Result<()> {
        let user = match request.user::<U>().await {
            Ok(Some(user)) => user,
            Ok(None) => return Err(laravel::abort_with(401, "Unauthenticated.")),
            Err(error) => {
                // A user authenticated as another type cannot hold Custodian
                // roles. The PHP package returns 403 for that case, so check
                // whether anyone is authenticated before propagating the error.
                if matches!(request.authenticated().await, Ok(true)) {
                    return Err(laravel::abort_with(
                        403,
                        denied_message(&self.kind, &self.items.join(", ")),
                    ));
                }

                return Err(error);
            }
        };

        let custodian = laravel::container::resolve::<LaravelCustodian>().await?;
        let subject = user.custodian_id();
        let allowed = match self.kind {
            GuardKind::Role => custodian
                .has_any_role(subject, self.items.iter().map(String::as_str))
                .map_err(map_error)?,
            GuardKind::Permission => {
                if self.items.is_empty() {
                    false
                } else {
                    custodian
                        .has_any_permission(subject, self.items.iter().map(String::as_str))
                        .map_err(map_error)?
                }
            }
            GuardKind::RoleOrPermission => {
                let roles = self.items.iter().map(String::as_str);
                let permissions = self.items.iter().map(String::as_str);

                custodian.has_any_role(subject, roles).map_err(map_error)?
                    || custodian
                        .has_any_permission(subject, permissions)
                        .map_err(map_error)?
            }
        };

        if allowed {
            Ok(())
        } else {
            Err(laravel::abort_with(
                403,
                denied_message(&self.kind, &self.items.join(", ")),
            ))
        }
    }
}

fn denied_message(kind: &GuardKind, items: &str) -> String {
    match kind {
        GuardKind::Role => format!("User does not have role: {items}"),
        GuardKind::Permission => format!("User does not have permission: {items}"),
        GuardKind::RoleOrPermission => format!("User does not have role or permission: {items}"),
    }
}

macro_rules! guard_middleware {
    ($type:ident) => {
        impl<U: Authenticatable + CustodianSubject> Middleware for $type<U> {
            async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
                self.0.check(&request).await?;

                Ok(next.run(request).await)
            }
        }
    };
}

guard_middleware!(RequireRole);
guard_middleware!(RequirePermission);
guard_middleware!(RequireRoleOrPermission);

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

/// Create a role.
///
/// ```text
/// custodian:create-role admin "Administrator" 1
/// ```
#[laravel::console::command("custodian:create-role")]
async fn create_role(
    /// The name of the role.
    name: String,
    /// The display label.
    label: Option<String>,
    /// ID of a user to assign the role to.
    user: Option<i64>,
    custodian: Inject<LaravelCustodian>,
    console: &mut Console,
) -> laravel::Result<()> {
    let custodian = &*custodian;
    let mut role = NewRole::new(name);
    if let Some(label) = label {
        role = role.label(label);
    }

    let role = match custodian.create_role(role) {
        Ok(role) => {
            console.success(format!(
                "Role created successfully. ID of the role is #{}.",
                role.id
            ));
            role
        }
        Err(CustodianError::Duplicate { name, .. }) => {
            let existing = custodian
                .find_role_by_name(&name)
                .map_err(map_error)?
                .ok_or_else(|| map_error(CustodianError::not_found("role", name)))?;
            console.info(format!(
                "Role already exists. ID of the role is #{}.",
                existing.id
            ));
            existing
        }
        Err(error) => return Err(map_error(error)),
    };

    if let Some(user) = user {
        custodian
            .assign_role_names(user, [role.name.as_str()])
            .map_err(map_error)?;
        console.info(format!("Assigned to the user ID of #{user}."));
    }

    Ok(())
}

/// Create a permission.
///
/// ```text
/// custodian:create-permission posts.edit "Edit posts" admin
/// ```
#[laravel::console::command("custodian:create-permission")]
async fn create_permission(
    /// The name of the permission.
    name: String,
    /// The display label.
    label: Option<String>,
    /// ID or name of a role to grant the permission to.
    role: Option<String>,
    custodian: Inject<LaravelCustodian>,
    console: &mut Console,
) -> laravel::Result<()> {
    let custodian = &*custodian;
    let mut permission = NewPermission::new(name);
    if let Some(label) = label {
        permission = permission.label(label);
    }

    let permission = match custodian.create_permission(permission) {
        Ok(permission) => {
            console.success(format!(
                "Permission created successfully. ID of the permission is #{}.",
                permission.id
            ));
            permission
        }
        Err(CustodianError::Duplicate { name, .. }) => {
            let existing = custodian
                .find_permission_by_name(&name)
                .map_err(map_error)?
                .ok_or_else(|| map_error(CustodianError::not_found("permission", name)))?;
            console.info(format!(
                "Permission already exists. ID of the permission is #{}.",
                existing.id
            ));
            existing
        }
        Err(error) => return Err(map_error(error)),
    };

    if let Some(role) = role {
        let role = custodian.resolve_role(&role).map_err(map_error)?;
        custodian
            .give_permission_names(&role.name, [permission.name.as_str()])
            .map_err(map_error)?;
        console.info(format!("Permission given to the role ID of #{}.", role.id));
    }

    Ok(())
}

/// Check the Custodian configuration and tables.
#[laravel::console::command("custodian:doctor")]
async fn doctor(custodian: Inject<LaravelCustodian>, console: &mut Console) -> laravel::Result<()> {
    let custodian = &*custodian;
    console.info("Custodian configuration");
    console.line(format!(
        "  wildcard.enabled: {}",
        custodian.config().wildcard_enabled
    ));

    let tables = custodian.store().tables();
    let mut missing = Vec::new();

    for (label, table) in [
        ("roles", tables.roles.as_str()),
        ("permissions", tables.permissions.as_str()),
        ("permission_role", tables.permission_role.as_str()),
        ("role_user", tables.role_user.as_str()),
    ] {
        if custodian.store().table_exists(table).map_err(map_error)? {
            console.success(format!("Table [{table}] ({label}): ok"));
        } else {
            console.error(format!("Table [{table}] ({label}): missing"));
            missing.push(table.to_string());
        }
    }

    if !missing.is_empty() {
        return Err(laravel::Error::msg(format!(
            "Missing Custodian table(s): {}",
            missing.join(", ")
        )));
    }

    match custodian.roles() {
        Ok(roles) => console.success(format!("Roles table: {} row(s)", roles.len())),
        Err(error) => return Err(map_error(error)),
    }
    match custodian.permissions() {
        Ok(permissions) => {
            console.success(format!("Permissions table: {} row(s)", permissions.len()));
        }
        Err(error) => return Err(map_error(error)),
    }

    Ok(())
}

/// List roles and permissions.
#[laravel::console::command("custodian:list")]
async fn list(custodian: Inject<LaravelCustodian>, console: &mut Console) -> laravel::Result<()> {
    let custodian = &*custodian;
    let roles = custodian.roles().map_err(map_error)?;
    let permissions = custodian.permissions().map_err(map_error)?;

    console.line("Roles");
    let rows = roles
        .iter()
        .map(|role| {
            [
                role.id.to_string(),
                role.name.clone(),
                role.display_label().to_string(),
                if role.is_protected { "yes" } else { "no" }.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    console.table(["ID", "NAME", "LABEL", "PROTECTED"], rows);

    console.line("Permissions");
    let rows = permissions
        .iter()
        .map(|permission| {
            [
                permission.id.to_string(),
                permission.name.clone(),
                permission
                    .group
                    .clone()
                    .unwrap_or_else(|| permission.name.clone()),
                permission.is_wildcard.to_string(),
            ]
        })
        .collect::<Vec<_>>();
    console.table(["ID", "NAME", "GROUP", "WILDCARD"], rows);

    Ok(())
}
