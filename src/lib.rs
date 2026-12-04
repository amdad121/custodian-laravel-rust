//! Roles and permissions for Laravel Rust applications.
//!
//! Custodian provides:
//!
//! * subjects receive permissions **only through roles**;
//! * every mutation is validated strictly — an unknown name is an error,
//!   never a silent no-op;
//! * `posts.*` / `posts*` / `*` wildcard matching;
//! * protected roles cannot be deleted;
//! * audit events are dispatched only after the mutation succeeded.
//!
//! # Quick start
//!
//! ```
//! use custodian_laravel::{Custodian, MemoryStore};
//!
//! # fn main() -> custodian_laravel::Result<()> {
//! let custodian = Custodian::new(MemoryStore::new());
//!
//! custodian.create_role_named("admin")?;
//! custodian.create_permission_named("posts.edit")?;
//!
//! custodian.give_permission_names("admin", ["posts.edit"])?;
//! custodian.assign_role_names(1, ["admin"])?;
//!
//! assert!(custodian.has_role(1, "admin")?);
//! assert!(custodian.has_permission(1, "posts.edit")?);
//! # Ok(())
//! # }
//! ```
//!
//! The [`Store`] trait is the only persistence boundary. [`MemoryStore`] ships
//! with the crate and [`SqliteStore`] is available with the default `sqlite`
//! feature.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod custodian;
pub mod error;
pub mod events;
pub mod gate;
pub mod identifier;
pub mod memory;
pub mod middleware;
pub mod model;
pub mod permission_type;
#[cfg(feature = "sqlite")]
pub mod sqlite;
pub mod store;
pub mod wildcard;

/// Optional integration with the [Laravel Rust](https://laravel.com/rust)
/// framework, enabled with the `laravel` feature.
#[cfg(feature = "laravel")]
pub mod laravel;

pub use custodian::{Config, Custodian};
pub use error::{Error, Result};
pub use events::{Event, EventSink, NoopEventSink, RecordingEventSink};
pub use gate::Gate;
pub use identifier::Identifier;
pub use memory::MemoryStore;
pub use middleware::{Middleware, Principal};
pub use model::{NewPermission, NewRole, Permission, Role};
pub use permission_type::PermissionType;
#[cfg(feature = "sqlite")]
pub use sqlite::{SqliteStore, Tables};
pub use store::{DeletedPermission, DeletedRole, Store, SyncResult};
pub use wildcard::{matches_one as matches_wildcard_permission, matches_wildcard};
