# Custodian for Laravel Rust

Roles and permissions for Laravel Rust applications.

- Subjects receive permissions **only through roles**.
- Every mutation is strict: an unknown name is an error, never a silent no-op.
- `posts.*`, `posts*`, and `*` wildcards are supported.
- Protected roles cannot be deleted.
- Audit events are dispatched only after a mutation succeeds.
- Middleware returns **401** for guests and **403** for authenticated users
  without access. All middleware accepts **any** of the listed values,
  matching the PHP package.

## Install

```toml
[dependencies]
custodian-laravel = { version = "0.1", features = ["laravel"] }
```

Without the `laravel` feature, the crate is a framework-neutral engine backed by
an in-memory or SQLite store.

## Setup

```rust
use custodian_laravel::laravel::CustodianServiceProvider;
use laravel::Application;

let app = Application::configure()
    .with_providers(|providers| {
        providers.add(CustodianServiceProvider::new());
    })
    .create();
```

The provider:

- reads the package settings from the environment;
- registers a `Custodian<SqliteStore>` singleton;
- registers the package migrations;
- registers the `custodian:*` commands;
- discovers the package's command functions.

Run the application's migrations (`cargo run -- migrate`) before using the
commands or the service.

## Configuration

| Environment variable              | Default                    |
|-----------------------------------|----------------------------|
| `CUSTODIAN_WILDCARD_ENABLED`      | `true`                     |
| `CUSTODIAN_TABLE_ROLES`           | `roles`                    |
| `CUSTODIAN_TABLE_PERMISSIONS`     | `permissions`              |
| `CUSTODIAN_TABLE_PERMISSION_ROLE` | `permission_role`          |
| `CUSTODIAN_TABLE_ROLE_USER`       | `role_user`                |
| `CUSTODIAN_DATABASE`              | `database/database.sqlite` |

`CUSTODIAN_DATABASE` points at the application's SQLite database. The engine is
synchronous (`rusqlite`); the migrations use Laravel's schema builder.

## Commands

The crate ships a standalone CLI behind the `cli` feature:

```bash
cargo run --features cli -- migrate
cargo run --features cli -- create-role admin --label "Administrator"
cargo run --features cli -- create-permission posts.edit --label "Edit posts"
cargo run --features cli -- assign-role 1 admin
cargo run --features cli -- list-roles
cargo run --features cli -- list-permissions
cargo run --features cli -- doctor
```

Inside a Laravel Rust application the provider registers Laravel-style console
commands instead:

```bash
cargo run -- custodian:create-role admin "Administrator" 1
cargo run -- custodian:create-permission posts.edit "Edit posts" admin
cargo run -- custodian:doctor
cargo run -- custodian:list
```

## Authorization

Laravel Rust authorizes through policies. Put the Custodian check in a policy's
`before` method:

```rust
use custodian_laravel::laravel::{custodian_before, CustodianSubject};

struct User { id: i64 }

impl CustodianSubject for User {
    fn custodian_id(&self) -> i64 { self.id }
}

#[laravel::auth::policy]
impl PostPolicy {
    async fn before(user: &User, ability: &str) -> laravel::Result<Option<bool>> {
        custodian_before(user, ability).await
    }
}
```

Standalone checks can use `custodian_ability_with`,
`custodian_role_ability_with`, and `custodian_permission_ability_with`.

## Middleware

Middleware carries its roles or permissions as constructor arguments:

```rust
use custodian_laravel::laravel::{RequirePermission, RequireRole};

router.get("/admin", handler).middleware(RequireRole::<User>::new(["admin"]));
router.get("/posts", handler).middleware(RequirePermission::<User>::new(["posts.edit"]));
```

The guard returns `401` for guests and `403` for authenticated users without
access, including users authenticated as another model type. All three
middleware types accept **any** of the listed values, matching the PHP
package. Permission checks are wildcard-aware.

## Gate semantics

`Gate::before(ability, argument_count)` returns:

- `Some(true)` when the subject holds the permission or role;
- `None` when the check should fall through to application policies;
- `Some(true)` for a check **with arguments** only when the subject holds the
  literal `*` super-admin permission.

For policies whose methods take arguments, use
`custodian_before_with_arguments(user)` in the policy's `before`.

> Laravel Rust has no global `Gate::before`. Every policy that should honour
> Custodian must call `custodian_before` (or use an ability helper); omitting
> it leaves that policy to the application.

## Standalone engine

```rust
use custodian_laravel::{Custodian, MemoryStore};

let custodian = Custodian::new(MemoryStore::new());
custodian.create_role_named("admin")?;
custodian.create_permission_named("posts.*")?;
custodian.give_permission_names("admin", ["posts.*"])?;
custodian.assign_role_names(1, ["admin"])?;

assert!(custodian.has_permission(1, "posts.edit")?);
```

`SqliteStore` is available with the default `sqlite` feature. Implement the
`Store` trait to use another database.

## Events

`EventSink` is the extension point for audit logging:

```rust
use std::sync::Arc;
use custodian_laravel::events::RecordingEventSink;

let sink = Arc::new(RecordingEventSink::new());
let custodian = Custodian::new(MemoryStore::new()).with_events(sink.clone());
```

The Laravel provider accepts the same sink:

```rust
let provider = CustodianServiceProvider::new().with_events(sink.clone());
```

## Notes

- Storage is SQLite through the synchronous engine; migrations use Laravel's
  schema builder.
- The store opens its own SQLite connection with a five-second
  `busy_timeout` and WAL when the filesystem supports it. Custodian writes
  commit independently of laravel-rust transactions, so an application
  rollback does not undo a role/permission mutation.
- When the Custodian tables have not been migrated, `custodian_before` and
  `custodian_before_with_arguments` abstain and return `None`, matching the
  PHP package; policy checks keep working. `:memory:` databases are migrated
  automatically by the provider.
- Subject, role and permission IDs are `i64`. UUID or string user keys are
  not supported; map them to integers or use a separate table.
- Authorization is policy-based. Use `custodian_before` or the ability helpers.
- Middleware is attached by value, so roles and permissions are constructor
  arguments.
- Audit events go to an `EventSink`; implement it to forward events elsewhere.
- `custodian:create-role` accepts a numeric user ID.
- `custodian:doctor` checks the configured store and all four tables.

## License

MIT
