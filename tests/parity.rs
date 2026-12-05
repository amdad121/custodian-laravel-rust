//! Behavioural parity tests for the custodian-laravel port.
//!
//! Every rule in these tests mirrors a test in the PHP package:
//! `tests/Unit/UserHasRolesTest.php`, `RoleTest.php`, `PermissionTest.php`,
//! `MiddlewareTest.php`, and `GateTest.php`.

use std::sync::Arc;

use custodian_laravel::events::{Event, RecordingEventSink};
use custodian_laravel::middleware::{Middleware, Principal};
use custodian_laravel::{
    Custodian, Error, Gate, Identifier, MemoryStore, NewPermission, NewRole, SqliteStore,
};

fn service() -> Custodian<MemoryStore> {
    let store = MemoryStore::new();
    let custodian = Custodian::new(store);
    custodian.create_role_named("admin").unwrap();
    custodian.create_role_named("editor").unwrap();
    custodian.create_permission_named("posts.edit").unwrap();
    custodian.create_permission_named("posts.delete").unwrap();
    custodian
        .give_permission_names("admin", ["posts.edit", "posts.delete"])
        .unwrap();
    custodian
        .give_permission_names("editor", ["posts.edit"])
        .unwrap();
    custodian
}

#[test]
fn assign_role_attaches_without_detaching() {
    let c = service();
    c.assign_role_names(1, ["admin"]).unwrap();
    c.assign_role_names(1, ["editor"]).unwrap();

    assert!(c.has_role(1, "admin").unwrap());
    assert!(c.has_role(1, "editor").unwrap());
    assert_eq!(c.get_role_names(1).unwrap().len(), 2);
}

#[test]
fn assigning_the_same_role_twice_is_idempotent() {
    let c = service();
    assert_eq!(c.assign_role_names(1, ["admin"]).unwrap().len(), 1);
    assert_eq!(
        c.assign_role_names(1, ["admin"]).unwrap(),
        Vec::<i64>::new()
    );
    assert_eq!(c.get_role_names(1).unwrap(), vec!["admin"]);
}

#[test]
fn sync_roles_replaces_the_set_and_reports_changes() {
    let c = service();
    c.assign_role_names(1, ["admin"]).unwrap();

    let result = c
        .sync_roles(1, &Identifier::names(["editor"]), true)
        .unwrap();
    assert_eq!(result.detached, vec![1]);
    assert_eq!(result.attached, vec![2]);
    assert!(!c.has_role(1, "admin").unwrap());
    assert!(c.has_role(1, "editor").unwrap());
}

#[test]
fn sync_roles_without_detaching_keeps_existing_roles() {
    let c = service();
    c.assign_role_names(1, ["admin"]).unwrap();
    c.sync_roles_without_detaching(1, &Identifier::names(["editor"]))
        .unwrap();

    assert!(c.has_role(1, "admin").unwrap());
    assert!(c.has_role(1, "editor").unwrap());
}

#[test]
fn revoke_role_and_revoke_roles() {
    let c = service();
    c.assign_role_names(1, ["admin", "editor"]).unwrap();

    assert!(c.revoke_role(1, "admin").unwrap());
    assert!(!c.has_role(1, "admin").unwrap());
    assert!(c.has_role(1, "editor").unwrap());

    assert_eq!(c.revoke_roles(1).unwrap(), 1);
    assert_eq!(c.get_role_names(1).unwrap(), Vec::<String>::new());
}

#[test]
fn has_role_means_any_and_empty_lists_are_false() {
    let c = service();
    c.assign_role_names(1, ["admin"]).unwrap();

    assert!(c.has_role(1, "admin").unwrap());
    assert!(c.has_any_role(1, ["admin", "editor"]).unwrap());
    assert!(!c.has_any_role(1, ["editor"]).unwrap());
    assert!(!c.has_any_role(1, Vec::<String>::new()).unwrap());
    assert!(!c.has_all_roles(1, Vec::<String>::new()).unwrap());
    assert!(c.has_all_roles(1, ["admin"]).unwrap());
    assert!(!c.has_all_roles(1, ["admin", "editor"]).unwrap());
}

#[test]
fn unknown_role_names_throw_instead_of_silently_doing_nothing() {
    let c = service();

    let error = c.assign_role_names(1, ["missing"]).unwrap_err();
    assert!(matches!(error, Error::NotFound { model: "role", .. }));
    assert_eq!(c.get_role_names(1).unwrap(), Vec::<String>::new());

    let error = c.revoke_role(1, "missing").unwrap_err();
    assert!(matches!(error, Error::NotFound { model: "role", .. }));
}

#[test]
fn numeric_names_resolve_after_the_id_lookup() {
    let c = Custodian::new(MemoryStore::new());
    let role = c.create_role_named("2024").unwrap();
    assert_eq!(role.id, 1);

    // "2024" is not an ID, so it falls back to the name.
    assert_eq!(c.resolve_role("2024").unwrap().id, role.id);
    // "1e0" is a name, not an ID.
    c.create_role_named("1e0").unwrap();
    assert_eq!(c.resolve_role("1e0").unwrap().name, "1e0");
}

#[test]
fn permissions_are_inherited_only_through_roles() {
    let c = service();

    assert!(!c.has_permission(1, "posts.edit").unwrap());
    c.assign_role_names(1, ["editor"]).unwrap();

    assert!(c.has_permission(1, "posts.edit").unwrap());
    assert!(!c.has_permission(1, "posts.delete").unwrap());
    assert_eq!(c.get_permission_names(1).unwrap(), vec!["posts.edit"]);
}

#[test]
fn permissions_from_multiple_roles_are_deduplicated() {
    let c = service();
    c.create_permission_named("posts.publish").unwrap();
    c.give_permission_names("editor", ["posts.publish"])
        .unwrap();
    c.give_permission_names("admin", ["posts.publish"]).unwrap();

    c.assign_role_names(1, ["admin", "editor"]).unwrap();

    let mut names = c.get_permission_names(1).unwrap();
    names.sort();
    assert_eq!(names, vec!["posts.delete", "posts.edit", "posts.publish"]);
}

#[test]
fn wildcard_permissions_match_the_php_rules() {
    let c = Custodian::new(MemoryStore::new());
    c.create_permission_named("posts.*").unwrap();
    c.create_role_named("admin").unwrap();
    c.give_permission_names("admin", ["posts.*"]).unwrap();
    c.assign_role_names(1, ["admin"]).unwrap();

    assert!(c.has_permission(1, "posts.edit").unwrap());
    assert!(c.has_permission(1, "posts.delete").unwrap());
    assert!(!c.has_permission(1, "posts").unwrap());
    assert!(!c.has_permission(1, "users.edit").unwrap());
}

#[test]
fn undotted_and_bare_wildcards() {
    let c = Custodian::new(MemoryStore::new());
    c.create_permission_named("*").unwrap();
    c.create_role_named("super").unwrap();
    c.give_permission_names("super", ["*"]).unwrap();
    c.assign_role_names(1, ["super"]).unwrap();
    assert!(c.has_permission(1, "anything.at.all").unwrap());

    let c = Custodian::new(MemoryStore::new());
    c.create_permission_named("posts*").unwrap();
    c.create_role_named("writer").unwrap();
    c.give_permission_names("writer", ["posts*"]).unwrap();
    c.assign_role_names(1, ["writer"]).unwrap();
    assert!(c.has_permission(1, "posts").unwrap());
    assert!(c.has_permission(1, "posts.edit").unwrap());
    assert!(!c.has_permission(1, "postsx").unwrap());
}

#[test]
fn repeated_trailing_stars_match_like_the_php_rtrim() {
    assert!(custodian_laravel::matches_wildcard_permission(
        "anything", "**"
    ));
    assert!(custodian_laravel::matches_wildcard_permission(
        "posts.edit",
        "posts**"
    ));
    assert!(!custodian_laravel::matches_wildcard_permission(
        "postsx", "posts**"
    ));
}

#[test]
fn role_has_permission_returns_false_for_unknown_permissions() {
    let c = service();
    assert!(
        !c.role_has_permission("admin", "missing.permission")
            .unwrap()
    );
    assert!(c.role_has_permission("admin", "posts.edit").unwrap());
}

#[test]
fn revoking_one_permission_reports_its_id() {
    let sink = Arc::new(RecordingEventSink::new());
    let c = Custodian::new(MemoryStore::new()).with_events(sink.clone());
    c.create_role_named("admin").unwrap();
    c.create_permission_named("posts.edit").unwrap();
    c.give_permission_names("admin", ["posts.edit"]).unwrap();
    sink.clear();

    c.revoke_permission_to("admin", "posts.edit").unwrap();

    let events = sink.events();
    let Some(Event::PermissionRevoked {
        permission_ids,
        permission,
        ..
    }) = events.first()
    else {
        panic!("expected PermissionRevoked, got {events:?}");
    };
    assert_eq!(permission_ids, &vec![1]);
    assert_eq!(
        permission.as_ref().map(|p| p.name.as_str()),
        Some("posts.edit")
    );
}

#[test]
fn wildcards_can_be_disabled() {
    let c = Custodian::new(MemoryStore::new()).with_wildcards(false);
    c.create_permission_named("posts.*").unwrap();
    c.create_role_named("admin").unwrap();
    c.give_permission_names("admin", ["posts.*"]).unwrap();
    c.assign_role_names(1, ["admin"]).unwrap();

    assert!(c.has_permission(1, "posts.*").unwrap());
    assert!(!c.has_permission(1, "posts.edit").unwrap());
    assert!(!c.is_super_admin(1).unwrap());
}

#[test]
fn protected_roles_cannot_be_deleted() {
    let c = Custodian::new(MemoryStore::new());
    c.create_role(NewRole::new("root").protected(true)).unwrap();

    let error = c.delete_role("root").unwrap_err();
    assert_eq!(error, Error::ProtectedRole("root".to_string()));
    assert!(c.resolve_role("root").is_ok());
}

#[test]
fn deleting_a_role_emits_permission_and_role_revoked_events() {
    let sink = Arc::new(RecordingEventSink::new());
    let c = Custodian::new(MemoryStore::new()).with_events(sink.clone());
    c.create_role_named("admin").unwrap();
    c.create_permission_named("posts.edit").unwrap();
    c.give_permission_names("admin", ["posts.edit"]).unwrap();
    c.assign_role_names(7, ["admin"]).unwrap();
    sink.clear();

    c.delete_role("admin").unwrap();

    let events = sink.events();
    assert!(matches!(
        events.first(),
        Some(Event::PermissionRevoked { .. })
    ));
    assert!(matches!(
        events.last(),
        Some(Event::RoleRevoked { subject_id: 7, .. })
    ));
}

#[test]
fn deleting_a_permission_emits_an_event_per_holding_role() {
    let sink = Arc::new(RecordingEventSink::new());
    let c = Custodian::new(MemoryStore::new()).with_events(sink.clone());
    c.create_role_named("admin").unwrap();
    c.create_role_named("editor").unwrap();
    c.create_permission_named("posts.edit").unwrap();
    c.give_permission_names("admin", ["posts.edit"]).unwrap();
    c.give_permission_names("editor", ["posts.edit"]).unwrap();
    sink.clear();

    c.delete_permission("posts.edit").unwrap();

    let events = sink.events();
    assert_eq!(events.len(), 2);
    assert!(
        events
            .iter()
            .all(|event| matches!(event, Event::PermissionRevoked { .. }))
    );
}

#[test]
fn permission_derives_group_and_wildcard_but_keeps_an_explicit_group() {
    let c = Custodian::new(MemoryStore::new());

    let permission = c
        .create_permission(NewPermission::new("users.create"))
        .unwrap();
    assert_eq!(permission.group.as_deref(), Some("users"));
    assert!(!permission.is_wildcard);

    let wildcard = c.create_permission_named("posts.*").unwrap();
    assert!(wildcard.is_wildcard);
    assert_eq!(wildcard.group.as_deref(), Some("posts"));

    let explicit = c
        .create_permission(NewPermission::new("users.delete").group("people"))
        .unwrap();
    // The stored group is preserved, but get_group() derives from the name.
    assert_eq!(explicit.group.as_deref(), Some("people"));
    assert_eq!(explicit.get_group(), "users");
}

#[test]
fn by_group_filters_on_the_name_prefix_not_the_stored_group() {
    let c = Custodian::new(MemoryStore::new());
    c.create_permission_named("posts.edit").unwrap();
    c.create_permission_named("posts.delete").unwrap();
    c.create_permission_named("users.edit").unwrap();
    c.create_permission(NewPermission::new("reports.view").group("posts"))
        .unwrap();

    let posts = c.permissions_by_group("posts").unwrap();
    assert_eq!(
        posts.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(),
        vec!["posts.delete", "posts.edit"]
    );
}

#[test]
fn duplicate_permission_names_are_rejected() {
    let c = Custodian::new(MemoryStore::new());
    c.create_permission_named("posts.edit").unwrap();

    let error = c.create_permission_named("posts.edit").unwrap_err();
    assert_eq!(
        error,
        Error::Duplicate {
            model: "permission",
            name: "posts.edit".to_string()
        }
    );
}

#[test]
fn gate_before_abstains_for_unknown_abilities_and_passes_super_admin() {
    let c = service();
    c.assign_role_names(1, ["admin"]).unwrap();

    let gate = Gate::new(&c, 1);
    assert_eq!(gate.before("posts.edit", 0).unwrap(), Some(true));
    assert_eq!(gate.before("admin", 0).unwrap(), Some(true));
    assert_eq!(gate.before("unknown", 0).unwrap(), None);
    assert_eq!(gate.before("posts.edit", 1).unwrap(), None);
    assert!(!gate.allows("unknown").unwrap());

    let c = Custodian::new(MemoryStore::new());
    c.create_permission_named("*").unwrap();
    c.create_role_named("super").unwrap();
    c.give_permission_names("super", ["*"]).unwrap();
    c.assign_role_names(1, ["super"]).unwrap();
    assert_eq!(Gate::new(&c, 1).before("anything", 1).unwrap(), Some(true));
}

#[test]
fn middleware_returns_401_for_guests_and_403_for_missing_access() {
    let c = service();
    let params = vec!["admin".to_string()];

    let error = Middleware::Role
        .check(&c, Principal::Unauthenticated, &params)
        .unwrap_err();
    assert_eq!(error.status(), Some(401));

    let error = Middleware::Role
        .check(&c, Principal::Other, &params)
        .unwrap_err();
    assert_eq!(error.status(), Some(403));

    let error = Middleware::Role
        .check(&c, Principal::roleable(1), &params)
        .unwrap_err();
    assert_eq!(error.status(), Some(403));

    c.assign_role_names(1, ["admin"]).unwrap();
    assert!(
        Middleware::Role
            .check(&c, Principal::roleable(1), &params)
            .is_ok()
    );
}

#[test]
fn permission_middleware_requires_any_permission() {
    let c = service();
    c.assign_role_names(1, ["editor"]).unwrap();

    // `editor` holds posts.edit only; any one match is enough (PHP parity).
    assert!(
        Middleware::Permission
            .check(
                &c,
                Principal::roleable(1),
                &["posts.edit".to_string(), "posts.delete".to_string()],
            )
            .is_ok()
    );

    let error = Middleware::Permission
        .check(&c, Principal::roleable(1), &["users.create".to_string()])
        .unwrap_err();
    assert_eq!(error.status(), Some(403));
}

#[test]
fn permission_middleware_denies_an_empty_list() {
    let c = service();
    c.assign_role_names(1, ["admin"]).unwrap();

    let error = Middleware::Permission
        .check(&c, Principal::roleable(1), &[])
        .unwrap_err();
    assert_eq!(error.status(), Some(403));
}

#[test]
fn role_or_permission_middleware_accepts_either() {
    let c = service();
    c.assign_role_names(1, ["editor"]).unwrap();

    assert!(
        Middleware::RoleOrPermission
            .check(
                &c,
                Principal::roleable(1),
                &["admin,posts.edit".to_string()]
            )
            .is_ok()
    );
}

#[test]
fn middleware_parameters_are_comma_or_pipe_separated_and_trimmed() {
    let parsed =
        custodian_laravel::middleware::parse_parameters(["admin, editor", "writer|author", ""]);
    assert_eq!(parsed, vec!["admin", "editor", "writer", "author"]);
}

#[test]
fn sqlite_store_persists_and_migrates() {
    let store = SqliteStore::in_memory().unwrap();
    store.migrate().unwrap();
    let c = Custodian::new(store);

    c.create_role_named("admin").unwrap();
    c.create_permission_named("posts.*").unwrap();
    c.give_permission_names("admin", ["posts.*"]).unwrap();
    c.assign_role_names(42, ["admin"]).unwrap();

    assert!(c.has_permission(42, "posts.edit").unwrap());
    assert_eq!(c.get_role_names(42).unwrap(), vec!["admin"]);

    let deleted = c.delete_role("admin").unwrap();
    assert_eq!(deleted.subject_ids, vec![42]);
    assert!(!c.has_role(42, "admin").unwrap());
}

#[test]
fn failed_multi_role_assignment_attaches_nothing_and_emits_nothing() {
    let sink = Arc::new(RecordingEventSink::new());
    let c = Custodian::new(MemoryStore::new()).with_events(sink.clone());
    c.create_role_named("admin").unwrap();

    let error = c.assign_role_names(1, ["admin", "missing"]).unwrap_err();

    assert!(matches!(error, Error::NotFound { model: "role", .. }));
    assert_eq!(c.get_role_names(1).unwrap(), Vec::<String>::new());
    assert_eq!(sink.events(), Vec::new());
}

#[test]
fn failed_multi_permission_grant_attaches_nothing_and_emits_nothing() {
    let sink = Arc::new(RecordingEventSink::new());
    let c = Custodian::new(MemoryStore::new()).with_events(sink.clone());
    c.create_role_named("admin").unwrap();
    c.create_permission_named("posts.edit").unwrap();

    let error = c
        .give_permission_names("admin", ["posts.edit", "missing"])
        .unwrap_err();

    assert!(matches!(
        error,
        Error::NotFound {
            model: "permission",
            ..
        }
    ));
    assert_eq!(c.permissions_of_role("admin").unwrap(), Vec::new());
    assert_eq!(sink.events(), Vec::new());
}

fn assert_role_duplicate_update<S: custodian_laravel::Store>(c: &Custodian<S>) {
    c.create_role_named("a").unwrap();
    let b = c.create_role_named("b").unwrap();
    let mut renamed = b.clone();
    renamed.name = "a".to_string();

    assert!(matches!(
        c.update_role(&renamed).unwrap_err(),
        Error::Duplicate { model: "role", .. }
    ));
}

#[test]
fn duplicate_role_updates_are_duplicate_errors_in_both_stores() {
    assert_role_duplicate_update(&Custodian::new(MemoryStore::new()));

    let store = SqliteStore::in_memory().unwrap();
    store.migrate().unwrap();
    assert_role_duplicate_update(&Custodian::new(store));
}

fn assert_permission_duplicate_update<S: custodian_laravel::Store>(c: &Custodian<S>) {
    c.create_permission_named("posts.edit").unwrap();
    let other = c.create_permission_named("posts.delete").unwrap();
    let mut renamed = other.clone();
    renamed.name = "posts.edit".to_string();

    assert!(matches!(
        c.update_permission(&renamed).unwrap_err(),
        Error::Duplicate {
            model: "permission",
            ..
        }
    ));
}

#[test]
fn duplicate_permission_updates_are_duplicate_errors_in_both_stores() {
    assert_permission_duplicate_update(&Custodian::new(MemoryStore::new()));

    let store = SqliteStore::in_memory().unwrap();
    store.migrate().unwrap();
    assert_permission_duplicate_update(&Custodian::new(store));
}

#[test]
fn by_group_is_ascii_case_insensitive_in_both_stores() {
    let memory = Custodian::new(MemoryStore::new());
    memory.create_permission_named("posts.edit").unwrap();
    assert_eq!(memory.permissions_by_group("POSTS").unwrap().len(), 1);

    let store = SqliteStore::in_memory().unwrap();
    store.migrate().unwrap();
    let sqlite = Custodian::new(store);
    sqlite.create_permission_named("posts.edit").unwrap();
    assert_eq!(sqlite.permissions_by_group("POSTS").unwrap().len(), 1);
}

#[test]
fn permission_checks_load_names_once_and_accept_any_or_all() {
    let c = service();
    c.assign_role_names(1, ["editor"]).unwrap(); // holds posts.edit

    assert!(
        c.has_any_permission(1, ["posts.delete", "posts.edit"])
            .unwrap()
    );
    assert!(!c.has_any_permission(1, ["posts.delete"]).unwrap());
    assert!(c.has_all_permissions(1, ["posts.edit"]).unwrap());
    assert!(
        !c.has_all_permissions(1, ["posts.edit", "posts.delete"])
            .unwrap()
    );
    assert!(!c.has_any_permission(1, Vec::<String>::new()).unwrap());
    assert!(!c.has_all_permissions(1, Vec::<String>::new()).unwrap());
}

#[test]
fn table_exists_reports_schema_state() {
    let store = SqliteStore::in_memory().unwrap();
    assert!(!store.table_exists("permissions").unwrap());

    store.migrate().unwrap();

    assert!(store.table_exists("permissions").unwrap());
    assert!(store.table_exists("role_user").unwrap());
    assert!(!store.table_exists("missing").unwrap());
}

#[test]
fn invalid_table_identifiers_are_rejected() {
    assert!(
        custodian_laravel::Tables::new("bad name", "permissions", "permission_role", "role_user")
            .is_err()
    );
    assert!(
        custodian_laravel::Tables::new("roles", "permissions", "permission_role", "x;y").is_err()
    );
}

#[test]
fn name_only_lookup_ignores_numeric_ids() {
    let c = Custodian::new(MemoryStore::new());
    let named = c.create_role_named("2").unwrap(); // id 1, name "2"
    let other = c.create_role_named("other").unwrap(); // id 2

    assert_eq!(c.find_role_by_name("2").unwrap().unwrap().id, named.id);
    // The generic resolver prefers the numeric ID.
    assert_eq!(c.resolve_role("2").unwrap().id, other.id);
    assert!(c.find_role_by_name("missing").unwrap().is_none());

    let permission = c.create_permission_named("2").unwrap(); // id 1, name "2"
    c.create_permission_named("other").unwrap(); // id 2
    assert_eq!(
        c.find_permission_by_name("2").unwrap().unwrap().id,
        permission.id
    );
}

#[cfg(feature = "laravel")]
#[test]
fn ability_helper_grants_through_roles() {
    use custodian_laravel::laravel::{CustodianSubject, custodian_ability_with};

    struct User(i64);

    impl CustodianSubject for User {
        fn custodian_id(&self) -> i64 {
            self.0
        }
    }

    let store = SqliteStore::in_memory().unwrap();
    store.migrate().unwrap();
    let c = Custodian::new(store);
    c.create_role_named("admin").unwrap();
    c.assign_role_names(1, ["admin"]).unwrap();

    let ability = custodian_ability_with::<User>(&c, "admin");

    assert!(ability(&User(1)).unwrap().allowed());
    assert!(!ability(&User(2)).unwrap().allowed());
}

#[cfg(feature = "laravel")]
#[test]
fn provider_accepts_an_event_sink() {
    use custodian_laravel::laravel::CustodianServiceProvider;

    let provider = CustodianServiceProvider::new().with_events(Arc::new(RecordingEventSink::new()));
    drop(provider);
}

#[cfg(feature = "laravel")]
#[test]
fn provider_config_validation_rejects_bad_tables() {
    use custodian_laravel::laravel::CustodianConfig;

    let mut config = CustodianConfig::default();
    config.tables.roles = "bad name".to_string();

    assert!(config.validate().is_err());
}

#[cfg(feature = "laravel")]
#[test]
fn laravel_provider_registers_config() {
    use custodian_laravel::laravel::{CustodianConfig, CustodianServiceProvider};
    use laravel::config::{Config, Env};

    let provider = CustodianServiceProvider::new();
    let mut config = Config::default();
    let env = Env::default();
    laravel::foundation::ServiceProvider::config(&provider, &mut config, &env);

    let section = config.section::<CustodianConfig>();
    assert!(section.wildcard_enabled);
    assert_eq!(section.tables.roles, "roles");
}
