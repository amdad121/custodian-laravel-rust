//! Command-line interface for Custodian.
//!
//! Provides the Custodian commands (`custodian:create-role`,
//! `custodian:create-permission`, `custodian:doctor`) and the day-to-day
//! assignment helpers you would otherwise call from application code.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use custodian_laravel::{Custodian, Error, NewPermission, NewRole, Result, SqliteStore};

#[derive(Debug, Parser)]
#[command(
    name = "custodian",
    version,
    about = "Role and permission management",
    long_about = "Manage roles and permissions stored in SQLite.\n\n\
                  The database is migrated automatically on first use."
)]
struct Cli {
    /// Path to the SQLite database.
    #[arg(
        long,
        global = true,
        default_value = "database/database.sqlite",
        env = "CUSTODIAN_DATABASE"
    )]
    database: PathBuf,

    /// Disable wildcard permission matching.
    #[arg(long, global = true)]
    no_wildcards: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the roles, permissions and pivot tables.
    Migrate,

    /// Create a role.
    CreateRole {
        /// Unique role name.
        name: String,
        /// Display label.
        #[arg(long)]
        label: Option<String>,
        /// Description.
        #[arg(long)]
        description: Option<String>,
        /// Prevent the role from being deleted.
        #[arg(long)]
        protected: bool,
    },

    /// List roles.
    ListRoles {
        /// Only protected roles.
        #[arg(long, conflicts_with = "unprotected")]
        protected: bool,
        /// Only unprotected roles.
        #[arg(long)]
        unprotected: bool,
    },

    /// Delete a role by ID or name.
    DeleteRole {
        /// Role ID or name.
        role: String,
    },

    /// Create a permission.
    CreatePermission {
        /// Unique permission name, for example `posts.edit` or `posts.*`.
        name: String,
        /// Display label.
        #[arg(long)]
        label: Option<String>,
        /// Description.
        #[arg(long)]
        description: Option<String>,
        /// Explicit group. Derived from the first name segment by default.
        #[arg(long)]
        group: Option<String>,
    },

    /// List permissions.
    ListPermissions {
        /// Only permissions in this group (`users`).
        #[arg(long)]
        group: Option<String>,
        /// Only wildcard permissions.
        #[arg(long, conflicts_with = "group")]
        wildcards: bool,
    },

    /// Delete a permission by ID or name.
    DeletePermission {
        /// Permission ID or name.
        permission: String,
    },

    /// Assign roles to a subject.
    AssignRole {
        /// Subject (user) ID.
        subject: i64,
        /// Role IDs or names.
        #[arg(required = true, num_args = 1..)]
        roles: Vec<String>,
    },

    /// Revoke one role from a subject.
    RevokeRole {
        /// Subject (user) ID.
        subject: i64,
        /// Role ID or name.
        role: String,
    },

    /// Revoke every role from a subject.
    RevokeRoles {
        /// Subject (user) ID.
        subject: i64,
    },

    /// Grant permissions to a role.
    GivePermission {
        /// Role ID or name.
        role: String,
        /// Permission IDs or names.
        #[arg(required = true, num_args = 1..)]
        permissions: Vec<String>,
    },

    /// Revoke one permission from a role.
    RevokePermission {
        /// Role ID or name.
        role: String,
        /// Permission ID or name.
        permission: String,
    },

    /// List the roles assigned to a subject.
    UserRoles {
        /// Subject (user) ID.
        subject: i64,
    },

    /// List the permissions a subject inherits through roles.
    UserPermissions {
        /// Subject (user) ID.
        subject: i64,
    },

    /// Check whether a subject has a permission or role.
    Check {
        /// Subject (user) ID.
        subject: i64,
        /// Permission or role name.
        ability: String,
    },

    /// Check configured tables and wildcard settings.
    Doctor,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run(cli: Cli) -> Result<()> {
    if let Some(parent) = cli.database.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|error| Error::Storage(error.to_string()))?;
        }
    }

    let store = SqliteStore::open(&cli.database)?;
    let custodian = Custodian::new(store).with_wildcards(!cli.no_wildcards);

    // `doctor` must be able to report a missing schema, so it does not
    // migrate first. Every other command migrates on demand.
    if !matches!(&cli.command, Command::Doctor) {
        custodian.store().migrate()?;
    }

    match cli.command {
        Command::Migrate => {
            println!("Migrated {}.", cli.database.display());
        }
        Command::CreateRole {
            name,
            label,
            description,
            protected,
        } => {
            let mut new_role = NewRole::new(name).protected(protected);
            if let Some(label) = label {
                new_role = new_role.label(label);
            }
            if let Some(description) = description {
                new_role = new_role.description(description);
            }

            let role = custodian.create_role(new_role)?;
            println!("Created role #{} {}.", role.id, role.name);
        }
        Command::ListRoles {
            protected,
            unprotected,
        } => {
            let roles = if protected {
                custodian.protected_roles()?
            } else if unprotected {
                custodian.unprotected_roles()?
            } else {
                custodian.roles()?
            };

            for role in roles {
                let protection = if role.is_protected {
                    " [protected]"
                } else {
                    ""
                };
                println!("#{}\t{}{}", role.id, role.display_label(), protection);
            }
        }
        Command::DeleteRole { role } => {
            let deleted = custodian.delete_role(role.as_str())?;
            println!(
                "Deleted role #{} {} ({} permissions, {} subjects).",
                deleted.role.id,
                deleted.role.name,
                deleted.permission_ids.len(),
                deleted.subject_ids.len()
            );
        }
        Command::CreatePermission {
            name,
            label,
            description,
            group,
        } => {
            let mut new_permission = NewPermission::new(name);
            if let Some(label) = label {
                new_permission = new_permission.label(label);
            }
            if let Some(description) = description {
                new_permission = new_permission.description(description);
            }
            if let Some(group) = group {
                new_permission = new_permission.group(group);
            }

            let permission = custodian.create_permission(new_permission)?;
            println!(
                "Created permission #{} {} (group: {}).",
                permission.id,
                permission.name,
                permission.get_group()
            );
        }
        Command::ListPermissions { group, wildcards } => {
            let permissions = if wildcards {
                custodian.wildcard_permissions()?
            } else if let Some(group) = group {
                custodian.permissions_by_group(&group)?
            } else {
                custodian.permissions()?
            };

            for permission in permissions {
                let wildcard = if permission.is_wildcard() {
                    " [wildcard]"
                } else {
                    ""
                };
                println!(
                    "#{}\t{}\t({}){}",
                    permission.id,
                    permission.name,
                    permission.get_group(),
                    wildcard
                );
            }
        }
        Command::DeletePermission { permission } => {
            let deleted = custodian.delete_permission(permission.as_str())?;
            println!(
                "Deleted permission #{} {} (held by {} roles).",
                deleted.permission.id,
                deleted.permission.name,
                deleted.role_ids.len()
            );
        }
        Command::AssignRole { subject, roles } => {
            let attached = custodian.assign_role_names(subject, &roles)?;
            println!("Attached {} role(s) to subject {subject}.", attached.len());
        }
        Command::RevokeRole { subject, role } => {
            let detached = custodian.revoke_role(subject, role.as_str())?;
            println!(
                "{}",
                if detached {
                    "Role revoked."
                } else {
                    "Subject did not hold that role."
                }
            );
        }
        Command::RevokeRoles { subject } => {
            println!(
                "Revoked {} role(s) from subject {subject}.",
                custodian.revoke_roles(subject)?
            );
        }
        Command::GivePermission { role, permissions } => {
            let attached = custodian.give_permission_names(role.as_str(), &permissions)?;
            println!("Granted {} permission(s) to role {role}.", attached.len());
        }
        Command::RevokePermission { role, permission } => {
            let detached = custodian.revoke_permission_to(role.as_str(), permission.as_str())?;
            println!(
                "{}",
                if detached {
                    "Permission revoked."
                } else {
                    "Role did not hold that permission."
                }
            );
        }
        Command::UserRoles { subject } => {
            for name in custodian.get_role_names(subject)? {
                println!("{name}");
            }
        }
        Command::UserPermissions { subject } => {
            for name in custodian.get_permission_names(subject)? {
                println!("{name}");
            }
        }
        Command::Check { subject, ability } => {
            let has_permission = custodian.has_permission(subject, &ability)?;
            let has_role = custodian.has_role(subject, &ability)?;

            println!(
                "{}",
                if has_permission || has_role {
                    "granted"
                } else {
                    "denied"
                }
            );
        }
        Command::Doctor => {
            let tables = custodian.store().tables();
            let mut missing = Vec::new();

            println!("Database: {}", cli.database.display());

            for (label, table) in [
                ("roles", tables.roles.as_str()),
                ("permissions", tables.permissions.as_str()),
                ("permission_role", tables.permission_role.as_str()),
                ("role_user", tables.role_user.as_str()),
            ] {
                if custodian.store().table_exists(table)? {
                    println!("{label} table [{table}]: ok");
                } else {
                    println!("{label} table [{table}]: MISSING");
                    missing.push(table.to_string());
                }
            }

            println!(
                "Wildcard matching: {}",
                if custodian.config().wildcard_enabled {
                    "enabled"
                } else {
                    "disabled"
                }
            );

            if !missing.is_empty() {
                return Err(Error::Storage(format!(
                    "missing table(s): {}",
                    missing.join(", ")
                )));
            }

            let roles = custodian.roles()?;
            let permissions = custodian.permissions()?;
            let wildcards = custodian.wildcard_permissions()?;

            println!("Roles table: ok ({} rows)", roles.len());
            println!("Permissions table: ok ({} rows)", permissions.len());
            println!("Wildcards: ok ({} rows)", wildcards.len());
        }
    }

    Ok(())
}
