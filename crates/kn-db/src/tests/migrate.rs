//! Kn-dev spec p9/03 R6: `migrate` gives the root role `kn_org_root` exactly the app role's
//! privileges (`mirror_app_grants`, after every run's migrations) and protects every history
//! table from both roles.

use super::*;
use crate::migrate::run;

/// Runs `sql` as the database's superuser, after `SET ROLE kn_platform`: objects it creates are
/// `kn_platform`'s, and nothing is mirrored (unlike `TestDatabase::run_as_platform`).
async fn unmirrored(tdb: &TestDatabase, sql: &str) {
    let mut admin = tdb.admin().await;
    admin
        .execute(AssertSqlSafe(format!("SET ROLE kn_platform; {sql}; RESET ROLE")))
        .await
        .unwrap();
    admin.close().await.unwrap();
}

/// `has_<kind>_privilege(role, object, privilege)` for each role.
async fn holds(tdb: &TestDatabase, kind: &str, object: &str, privilege: &str) -> (bool, bool) {
    let mut admin = tdb.admin().await;
    // `kind` is one of the literal names the tests pass.
    let held = sqlx::query_as(AssertSqlSafe(format!(
        "SELECT has_{kind}_privilege($1, $2, $3), has_{kind}_privilege('kn_org_root', $2, $3)"
    )))
    .bind(tdb.app_role())
    .bind(object)
    .bind(privilege)
    .fetch_one(&mut admin)
    .await
    .unwrap();
    admin.close().await.unwrap();
    held
}

/// The default privileges `kn_platform` grants `role` in schema `mirrored`.
async fn default_privileges(tdb: &TestDatabase, role: &str) -> Vec<String> {
    let mut admin = tdb.admin().await;
    let held = sqlx::query_scalar(
        "SELECT d.defaclobjtype::text || ':' || a.privilege_type FROM pg_default_acl d, aclexplode(d.defaclacl) a \
         WHERE d.defaclrole = 'kn_platform'::regrole AND d.defaclnamespace = 'mirrored'::regnamespace \
           AND a.grantee = (SELECT oid FROM pg_roles WHERE rolname = $1) ORDER BY 1",
    )
    .bind(role)
    .fetch_all(&mut admin)
    .await
    .unwrap();
    admin.close().await.unwrap();
    held
}

/// The step grants the root role what the app role holds and revokes what it does not, on a
/// schema, a table, a sequence and a function, and on `kn_platform`'s default privileges.
#[sqlx::test(migrations = false)]
async fn mirror_app_grants_grants_and_revokes(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let app = quote_identifier(tdb.app_role());
    unmirrored(
        &tdb,
        &format!(
            "CREATE SCHEMA mirrored; \
             CREATE TABLE mirrored.t (id uuid PRIMARY KEY); \
             CREATE SEQUENCE mirrored.s; \
             CREATE FUNCTION mirrored.f() RETURNS int LANGUAGE sql AS 'SELECT 1'; \
             REVOKE ALL ON FUNCTION mirrored.f() FROM PUBLIC; \
             GRANT USAGE ON SCHEMA mirrored TO {app}; \
             GRANT SELECT, INSERT ON mirrored.t TO {app}; \
             GRANT USAGE ON SEQUENCE mirrored.s TO {app}; \
             GRANT EXECUTE ON FUNCTION mirrored.f() TO {app}; \
             ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform IN SCHEMA mirrored GRANT SELECT ON TABLES TO {app}; \
             GRANT CREATE ON SCHEMA mirrored TO kn_org_root; \
             GRANT DELETE ON mirrored.t TO kn_org_root; \
             GRANT UPDATE ON SEQUENCE mirrored.s TO kn_org_root; \
             ALTER DEFAULT PRIVILEGES FOR ROLE kn_platform IN SCHEMA mirrored GRANT TRUNCATE ON TABLES TO kn_org_root"
        ),
    )
    .await;
    assert_eq!(holds(&tdb, "schema", "mirrored", "USAGE").await, (true, false));
    assert_eq!(holds(&tdb, "table", "mirrored.t", "SELECT").await, (true, false));
    assert_eq!(holds(&tdb, "function", "mirrored.f()", "EXECUTE").await, (true, false));

    run(&tdb.database(), &[], &[], &DbOptions::default()).await.unwrap();

    for (kind, object, privilege, both) in [
        ("schema", "mirrored", "USAGE", true),
        ("schema", "mirrored", "CREATE", false),
        ("table", "mirrored.t", "SELECT", true),
        ("table", "mirrored.t", "INSERT", true),
        ("table", "mirrored.t", "DELETE", false),
        ("sequence", "mirrored.s", "USAGE", true),
        ("sequence", "mirrored.s", "UPDATE", false),
        ("function", "mirrored.f()", "EXECUTE", true),
    ] {
        assert_eq!(
            holds(&tdb, kind, object, privilege).await,
            (both, both),
            "{privilege} on {kind} {object}"
        );
    }
    assert_eq!(default_privileges(&tdb, tdb.app_role()).await, ["r:SELECT"]);
    assert_eq!(default_privileges(&tdb, "kn_org_root").await, ["r:SELECT"]);

    // A table kn_platform creates from now on is the root role's too, and a rerun changes nothing.
    unmirrored(&tdb, "CREATE TABLE mirrored.later (id uuid PRIMARY KEY)").await;
    assert_eq!(holds(&tdb, "table", "mirrored.later", "SELECT").await, (true, true));
    run(&tdb.database(), &[], &[], &DbOptions::default()).await.unwrap();
    assert_eq!(holds(&tdb, "table", "mirrored.t", "DELETE").await, (false, false));
}

/// A write a migration revokes from the app role (kn-core's `0077` on a view) is revoked from the
/// root role by the same run.
#[sqlx::test(migrations = false)]
async fn mirror_keeps_a_revoked_write_revoked(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let grants = MigrationsDir::new(&[
        DEFAULT_GRANTS,
        (
            "0002_view.sql",
            "CREATE TABLE gauge (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now()); \
             CREATE VIEW gauge_view AS SELECT id FROM gauge;",
        ),
    ]);
    let set = grants.set("test").await;
    run(&tdb.database(), std::slice::from_ref(&set), &[], &DbOptions::default())
        .await
        .unwrap();
    for privilege in ["SELECT", "INSERT", "UPDATE", "DELETE"] {
        assert_eq!(
            holds(&tdb, "table", "gauge_view", privilege).await,
            (true, true),
            "{privilege}"
        );
    }
    let revoked = MigrationsDir::new(&[
        DEFAULT_GRANTS,
        (
            "0002_view.sql",
            "CREATE TABLE gauge (id uuid PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now()); \
             CREATE VIEW gauge_view AS SELECT id FROM gauge;",
        ),
        (
            "0003_revoke.sql",
            "DO $$ BEGIN \
                 EXECUTE format('REVOKE INSERT, UPDATE, DELETE ON gauge_view FROM %I', session_user); \
             END $$;",
        ),
    ]);
    let set = revoked.set("test").await;
    for _ in 0..2 {
        run(&tdb.database(), std::slice::from_ref(&set), &[], &DbOptions::default())
            .await
            .unwrap();
        assert_eq!(holds(&tdb, "table", "gauge_view", "SELECT").await, (true, true));
        for privilege in ["INSERT", "UPDATE", "DELETE"] {
            assert_eq!(
                holds(&tdb, "table", "gauge_view", privilege).await,
                (false, false),
                "{privilege} stays revoked from both"
            );
        }
    }
}

/// Neither role holds any privilege on a history table: not one created after the default
/// privileges grant both roles every new table, and not one granted by hand in between runs.
#[sqlx::test(migrations = false)]
async fn protect_history_revokes_both_roles(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let options = DbOptions::default();
    let core_dir = MigrationsDir::new(&[DEFAULT_GRANTS]);
    let core = core_dir.set("core").await;
    // The first run mirrors the default privileges to kn_org_root ...
    run(&tdb.database(), std::slice::from_ref(&core), &[], &options)
        .await
        .unwrap();
    // ... so a history table created by a later run gets both roles' grants, then loses them.
    let module_dir = MigrationsDir::new(&[WIDGET]);
    let sets = [core, module_dir.set("module").await];
    run(&tdb.database(), &sets, &[], &options).await.unwrap();
    let privileges = "SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER";
    assert_eq!(holds(&tdb, "table", "widget", "SELECT").await, (true, true));
    for table in ["_kn_migrations_core", "_kn_migrations_module"] {
        assert_eq!(holds(&tdb, "table", table, privileges).await, (false, false), "{table}");
    }
    let mut admin = tdb.admin().await;
    admin
        .execute(AssertSqlSafe(format!(
            "GRANT ALL ON _kn_migrations_module TO {}, kn_org_root",
            quote_identifier(tdb.app_role())
        )))
        .await
        .unwrap();
    admin.close().await.unwrap();
    assert_eq!(
        holds(&tdb, "table", "_kn_migrations_module", privileges).await,
        (true, true)
    );
    run(&tdb.database(), &sets, &[], &options).await.unwrap();
    assert_eq!(
        holds(&tdb, "table", "_kn_migrations_module", privileges).await,
        (false, false)
    );
}

/// Kn-dev spec p10/19 R28: a column-level `UPDATE` the app role holds (kn-core's audit tables,
/// sealing's `block_no`) reaches the root role on that column and no other, and a column grant the
/// app role does not hold is taken from the root role: the mirror never widens an audit table.
#[sqlx::test(migrations = false)]
async fn mirror_does_not_widen_audit_privileges(pool: PgPoolOptions, connect: PgConnectOptions) {
    let tdb = TestDatabase::provision(pool, connect).await;
    let app = quote_identifier(tdb.app_role());
    unmirrored(
        &tdb,
        &format!(
            "CREATE SCHEMA mirrored; \
             CREATE TABLE mirrored.ledger (id uuid PRIMARY KEY, details text, block_no bigint, block_pos int); \
             GRANT USAGE ON SCHEMA mirrored TO {app}; \
             GRANT SELECT, INSERT ON mirrored.ledger TO {app}; \
             GRANT UPDATE (block_no, block_pos) ON mirrored.ledger TO {app}; \
             GRANT UPDATE (details) ON mirrored.ledger TO kn_org_root"
        ),
    )
    .await;
    run(&tdb.database(), &[], &[], &DbOptions::default()).await.unwrap();
    let mut admin = tdb.admin().await;
    for (column, privilege, both) in [
        ("block_no", "UPDATE", true),
        ("block_pos", "UPDATE", true),
        ("details", "UPDATE", false),
        ("id", "UPDATE", false),
        ("details", "SELECT", true),
    ] {
        let held: (bool, bool) = sqlx::query_as(
            "SELECT has_column_privilege($1, 'mirrored.ledger', $2, $3), \
                    has_column_privilege('kn_org_root', 'mirrored.ledger', $2, $3)",
        )
        .bind(tdb.app_role())
        .bind(column)
        .bind(privilege)
        .fetch_one(&mut admin)
        .await
        .unwrap();
        assert_eq!(held, (both, both), "{privilege} on {column}");
    }
    // Neither holds a table-level UPDATE or DELETE.
    assert_eq!(holds(&tdb, "table", "mirrored.ledger", "DELETE").await, (false, false));
    assert_eq!(holds(&tdb, "table", "mirrored.ledger", "UPDATE").await, (false, false));
    admin.close().await.unwrap();
}
