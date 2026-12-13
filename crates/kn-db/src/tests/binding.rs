//! Kn-dev spec p9/03 R1–R4: the node in the binding message and the role it picks.

use super::reach::{CLOSURE, reach, tree};
use super::*;
use crate::binding_role;

#[derive(Debug, PartialEq, Eq)]
struct Bound {
    tenant: String,
    node: String,
    role: String,
}

async fn bound<'c>(conn: impl Executor<'c, Database = Postgres>) -> Bound {
    let (tenant, node, role): (String, String, String) = sqlx::query_as(
        "SELECT current_setting('app.current_tenant_id'), current_setting('app.current_org_node'), current_user::text",
    )
    .fetch_one(conn)
    .await
    .unwrap();
    Bound { tenant, node, role }
}

#[sqlx::test(migrations = false)]
async fn node_is_set_in_the_binding_message(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let node = Uuid::now_v7();
    let mut tx = f.db.begin_tenant(&f.a, NodeBinding::node(node)).await.unwrap();
    let b = bound(tx.conn()).await;
    assert_eq!(b.tenant, f.a.id().to_string());
    assert_eq!(b.node, node.to_string());
    tx.rollback().await.unwrap();
    let mut tx = f.db.begin_tenant_read(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(bound(tx.conn()).await.node, f.a.id().to_string());
    tx.rollback().await.unwrap();
    // Transaction-local: the next session carries nothing.
    let single = f.single();
    single
        .begin_tenant(&f.a, NodeBinding::node(node))
        .await
        .unwrap()
        .commit()
        .await
        .unwrap();
    let mut conn = single.raw_pool().acquire().await.unwrap();
    let left: Option<String> = sqlx::query_scalar("SELECT current_setting('app.current_org_node', true)")
        .fetch_one(&mut *conn)
        .await
        .unwrap();
    assert!(matches!(left.as_deref(), None | Some("")), "{left:?}");
}

#[sqlx::test(migrations = false)]
async fn node_and_is_root_answer_the_binding(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let node = Uuid::now_v7();
    let tx = f.db.begin_tenant(&f.a, NodeBinding::node(node)).await.unwrap();
    assert_eq!(tx.node(), node);
    assert!(!tx.is_root());
    tx.rollback().await.unwrap();
    let tx = f.db.begin_tenant(&f.a, NodeBinding::root("test")).await.unwrap();
    assert_eq!(tx.node(), f.a.id().as_uuid());
    assert!(tx.is_root());
    tx.rollback().await.unwrap();
    let tx =
        f.db.begin_tenant(&f.a, NodeBinding::node(f.a.id().as_uuid()))
            .await
            .unwrap();
    assert!(tx.is_root(), "the tenant's own id is its root");
    tx.rollback().await.unwrap();
    let error =
        f.db.begin_tenant(&f.a, NodeBinding::node(Uuid::nil()))
            .await
            .unwrap_err();
    assert!(matches!(error, DbError::InvalidTenantId(_)), "{error:?}");
}

#[sqlx::test(migrations = false)]
async fn root_binding_takes_the_root_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    for binding in [NodeBinding::root("test"), NodeBinding::node(f.a.id().as_uuid())] {
        let mut tx = f.db.begin_tenant(&f.a, binding).await.unwrap();
        assert_eq!(bound(tx.conn()).await.role, crate::ROOT_ROLE);
        tx.rollback().await.unwrap();
    }
}

#[sqlx::test(migrations = false)]
async fn other_binding_keeps_the_app_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let mut tx =
        f.db.begin_tenant(&f.a, NodeBinding::node(Uuid::now_v7()))
            .await
            .unwrap();
    assert_eq!(bound(tx.conn()).await.role, f.tdb.app_role());
    tx.rollback().await.unwrap();
}

#[test]
fn role_is_picked_from_the_ids_alone() {
    let tenant = TenantId::generate();
    assert_eq!(binding_role(tenant, tenant.as_uuid()), Some(crate::ROOT_ROLE));
    assert_eq!(binding_role(tenant, Uuid::now_v7()), None);
}

/// R4: a DDL session gives back the bound role, not the app role.
#[sqlx::test(migrations = false)]
async fn ddl_finish_restores_the_root_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    for (binding, expected) in [
        (NodeBinding::root("test"), crate::ROOT_ROLE.to_owned()),
        (NodeBinding::node(Uuid::now_v7()), f.tdb.app_role().to_owned()),
    ] {
        let mut tx = f.db.begin_tenant(&f.a, binding).await.unwrap();
        let ddl = tx.ddl(Duration::from_secs(5)).await.unwrap();
        ddl.finish().await.unwrap();
        assert_eq!(bound(tx.conn()).await.role, expected);
        tx.rollback().await.unwrap();
    }
}

/// The bindings R4's tests narrow to, each with the role it must leave the transaction in:
/// `kn_org_root` for the root (by label and by the tenant's own id), the app role for a node.
fn bindings(f: &Fixture) -> [(NodeBinding, Uuid, String); 3] {
    let node = Uuid::now_v7();
    [
        (
            NodeBinding::root("test"),
            f.a.id().as_uuid(),
            crate::ROOT_ROLE.to_owned(),
        ),
        (
            NodeBinding::node(f.a.id().as_uuid()),
            f.a.id().as_uuid(),
            crate::ROOT_ROLE.to_owned(),
        ),
        (NodeBinding::node(node), node, f.tdb.app_role().to_owned()),
    ]
}

#[track_caller]
fn assert_bound(b: &Bound, f: &Fixture, node: Uuid, role: &str) {
    assert_eq!(b.tenant, f.a.id().to_string());
    assert_eq!(b.node, node.to_string());
    assert_eq!(b.role, role, "{b:?}");
}

/// R4: a security preparation (`kn_platform`) narrows to the bound node and its role.
#[sqlx::test(migrations = false)]
async fn narrow_restores_the_bound_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let authority = f.db.security_preparation_for_testing();
    for (binding, node, role) in bindings(&f) {
        let mut prepared = authority
            .begin(&f.a, &[f.a.id()], tokio::time::Instant::now() + Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(bound_role(prepared.conn()).await, crate::PLATFORM_ROLE);
        let mut tx = prepared.narrow(binding).await.unwrap();
        assert_eq!(tx.node(), node);
        assert_bound(&bound(tx.conn()).await, &f, node, &role);
        tx.rollback().await.unwrap();
    }
}

/// R4: an apply preparation narrows with DDL kept, to the bound role, and a DDL session on it
/// gives that role back.
#[sqlx::test(migrations = false)]
async fn narrow_for_apply_restores_the_bound_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let authority = f.db.security_preparation_for_testing();
    for (binding, node, role) in bindings(&f) {
        let mut preparing = authority
            .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(60)))
            .await
            .unwrap();
        assert_eq!(bound_role(preparing.conn()).await, crate::PLATFORM_ROLE);
        let mut tx = preparing.narrow_for_apply(binding).await.unwrap();
        assert_bound(&bound(tx.conn()).await, &f, node, &role);
        tx.ddl(Duration::from_secs(5)).await.unwrap().finish().await.unwrap();
        assert_bound(&bound(tx.conn()).await, &f, node, &role);
        tx.rollback().await.unwrap();
    }
}

/// R4: `reset_to_tenant`, the reset every security preparation's narrowing runs, through the
/// view runtime's read and write preparations (its other callers).
#[sqlx::test(migrations = false)]
async fn reset_to_tenant_restores_the_bound_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    let authority = f.db.security_preparation_for_testing();
    let (read, write) = authority.view_authorities();
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(10);
    for (binding, node, role) in bindings(&f) {
        let mut prepared = read.begin(&f.a, deadline()).await.unwrap();
        assert_eq!(bound_role(prepared.conn()).await, crate::PLATFORM_ROLE);
        let mut tx = prepared.narrow(binding).await.unwrap();
        assert_bound(&bound(tx.conn()).await, &f, node, &role);
        tx.rollback().await.unwrap();

        let mut prepared = write.begin(&f.a, &[f.a.id()], deadline()).await.unwrap();
        assert_eq!(bound_role(prepared.conn()).await, crate::PLATFORM_ROLE);
        let mut tx = prepared.narrow(binding).await.unwrap();
        assert_bound(&bound(tx.conn()).await, &f, node, &role);
        tx.rollback().await.unwrap();
    }
}

/// R4: an export snapshot (`kn_platform`, RO-RR) narrows to the bound node and its role.
#[sqlx::test(migrations = false)]
async fn export_narrow_restores_the_bound_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let (_, authority) = f.db.security_preparation_for_testing().with_export_snapshot();
    for (binding, node, role) in bindings(&f) {
        let mut prepared = authority
            .begin(&f.a, tokio::time::Instant::now() + Duration::from_secs(10))
            .await
            .unwrap();
        assert_eq!(bound_role(prepared.conn()).await, crate::PLATFORM_ROLE);
        prepared.security_metadata_shared().await.unwrap();
        let mut tx = prepared.narrow(binding).await.unwrap();
        assert_eq!(tx.node(), node);
        assert_bound(&bound(tx.conn()).await, &f, node, &role);
        tx.rollback().await.unwrap();
    }
}

/// R1: every path that ends in a `TenantTx` without `begin_tenant` (a security preparation, an
/// apply, a view read and write, an export snapshot) takes a `NodeBinding` and sets the node
/// setting from it: the narrowed transaction carries the node and reads only its reach.
#[sqlx::test(migrations = false)]
async fn preparation_and_export_bind_a_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let (f, t) = (&r.f, &r.t);
    f.tdb
        .run_as_platform(&format!(
            "CREATE TABLE public.kn_export_catalog_guard (); CREATE TABLE {}._kn_export_snapshot_guard ()",
            quote_identifier(f.a.data_schema().as_str())
        ))
        .await;
    for node in [t.root, t.a1, t.a11, t.a2] {
        r.insert(NodeBinding::root("test"), "docs", node).await.unwrap();
    }
    let mut a1_reach = vec![t.a1, t.a11];
    a1_reach.sort();
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(10);
    let docs = r.qualified("docs");
    let check = async |mut tx: TenantTx<'_>, path: &str| {
        assert_eq!(tx.node(), t.a1, "{path}");
        assert!(!tx.is_root(), "{path}");
        let b = bound(tx.conn()).await;
        assert_eq!((b.tenant, b.node), (f.a.id().to_string(), t.a1.to_string()), "{path}");
        let mut nodes: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!("SELECT org_node_id FROM {docs}")))
            .fetch_all(tx.conn())
            .await
            .unwrap();
        nodes.sort();
        assert_eq!(nodes, a1_reach, "{path} reads a1's reach");
        tx.rollback().await.unwrap();
    };

    let authority = f.db.security_preparation_for_testing();
    let prepared = authority.begin(&f.a, &[f.a.id()], deadline()).await.unwrap();
    check(prepared.narrow(NodeBinding::node(t.a1)).await.unwrap(), "preparation").await;
    let preparing = authority
        .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(60)))
        .await
        .unwrap();
    check(
        preparing.narrow_for_apply(NodeBinding::node(t.a1)).await.unwrap(),
        "apply",
    )
    .await;
    let (read, write) = authority.view_authorities();
    let prepared = read.begin(&f.a, deadline()).await.unwrap();
    check(prepared.narrow(NodeBinding::node(t.a1)).await.unwrap(), "view read").await;
    let prepared = write.begin(&f.a, &[f.a.id()], deadline()).await.unwrap();
    check(prepared.narrow(NodeBinding::node(t.a1)).await.unwrap(), "view write").await;
    let (_, export) = f.db.security_preparation_for_testing().with_export_snapshot();
    let mut prepared = export.begin(&f.a, deadline()).await.unwrap();
    prepared.security_metadata_shared().await.unwrap();
    check(prepared.narrow(NodeBinding::node(t.a1)).await.unwrap(), "export").await;
}

/// R4: after the reset, narrowing compares `current_user` with the bound role: the app role the
/// preparation began as for a node binding, `kn_org_root` for the root. With the expected app
/// role changed under it, a node binding is refused and the root binding still narrows.
#[sqlx::test(migrations = false)]
async fn narrow_check_compares_the_bound_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let f = fixture(pool, connect).await;
    export_guards_fixture(&f).await;
    let authority = f.db.security_preparation_for_testing();
    let (_, export) = f.db.security_preparation_for_testing().with_export_snapshot();
    let deadline = || tokio::time::Instant::now() + Duration::from_secs(10);
    // A refused narrowing drops its transaction; an accepted one is rolled back before the next
    // path begins, since each holds the tenant's guards.
    let judge = async |result: Result<TenantTx<'_>, DbError>, accepted: bool, path: &str| match result {
        Ok(mut tx) if accepted => {
            assert_eq!(bound(tx.conn()).await.role, crate::ROOT_ROLE, "{path}");
            tx.rollback().await.unwrap();
        }
        Err(DbError::SecurityBoundary(reason)) if !accepted => {
            assert!(reason.contains("verification failed"), "{path}: {reason}");
        }
        other => panic!("{path}: accepted {accepted}, got {other:?}"),
    };
    for (binding, accepted) in [
        (NodeBinding::node(Uuid::now_v7()), false),
        (NodeBinding::root("test"), true),
    ] {
        let mut prepared = authority.begin(&f.a, &[f.a.id()], deadline()).await.unwrap();
        prepared.expect_application_role("not_the_app_role");
        judge(prepared.narrow(binding).await, accepted, "narrow").await;
        let mut preparing = authority
            .begin_apply(&f.a, Duration::from_secs(2), soon(Duration::from_secs(60)))
            .await
            .unwrap();
        preparing.expect_application_role("not_the_app_role");
        judge(preparing.narrow_for_apply(binding).await, accepted, "narrow_for_apply").await;
        let mut snapshot = export.begin(&f.a, deadline()).await.unwrap();
        snapshot.security_metadata_shared().await.unwrap();
        snapshot.expect_application_role("not_the_app_role");
        judge(snapshot.narrow(binding).await, accepted, "export narrow").await;
    }
}

async fn bound_role<'c>(conn: impl Executor<'c, Database = Postgres>) -> String {
    sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(conn)
        .await
        .unwrap()
}

/// R7 through a binding on a closure that holds the tree (the reach fixture's helpers).
#[sqlx::test(migrations = false)]
async fn a_node_binding_reads_its_reach(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let other = tree(&r.f, &r.f.b).await;
    let _ = (CLOSURE, other);
    r.insert(NodeBinding::root("test"), "docs", r.t.a11).await.unwrap();
    assert_eq!(r.read(NodeBinding::node(r.t.a1), "docs").await, vec![r.t.a11]);
}
