//! Creates the `roles` table and the role/subject pivot table.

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
        .create(&tables.roles, |table| {
            table.id();
            table.string("name").unique();
            table.string("label").nullable();
            table.text("description").nullable();
            table.boolean("is_protected").default(false);
            table.timestamps();
        })
        .await?;

    tx.schema()
        .create(&tables.role_user, |table| {
            table
                .foreign_id("role_id")
                .references(&tables.roles)
                .cascade_on_delete();
            table.foreign_id("user_id");
            table.primary(["role_id", "user_id"]);
            table.index("user_id");
        })
        .await?;

    Ok(())
}
