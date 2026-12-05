//! Creates the `permissions` table and the permission/role pivot table.

use laravel::db::AnyTransaction;

use crate::laravel::CustodianConfig;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let config = laravel::config()
        .get::<CustodianConfig>()
        .cloned()
        .unwrap_or_default();
    config
        .validate()
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    let tables = &config.tables;

    tx.schema()
        .create(&tables.permissions, |table| {
            table.id();
            table.string("name").unique();
            table.string("label").nullable();
            table.text("description").nullable();
            table.string("group").nullable().index();
            table.boolean("is_wildcard").default(false);
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create(&tables.permission_role, |table| {
            table
                .foreign_id("permission_id")
                .references(&tables.permissions)
                .cascade_on_delete();
            table
                .foreign_id("role_id")
                .references(&tables.roles)
                .cascade_on_delete();
            table.primary(["permission_id", "role_id"]);
            table.index("role_id");
        })
        .await?;

    Ok(())
}
