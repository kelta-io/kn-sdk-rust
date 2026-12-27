//! Kn-dev spec p9/03 R7–R11: the reach policies on tables a DDL session made tree-scoped, as a
//! root binding and as node bindings, and spike 00's cases on kn-db's own policy texts.

use super::*;
use crate::{TreeScope, UniqueScope};

/// The closure table the policies read: kn-core's `0128` shape, without the `org_node` keys.
pub(super) const CLOSURE: &str = r#"
CREATE TABLE org_node_closure (
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    ancestor_id uuid NOT NULL,
    descendant_id uuid NOT NULL,
    depth smallint NOT NULL,
    PRIMARY KEY (tenant_id, ancestor_id, descendant_id)
);
ALTER TABLE org_node_closure ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY org_node_closure FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_node_closure FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
-- The two tables the extra-nodes branch reads (kn-dev spec p10/10 R12, R14): a node's status and an
-- assignment's extra nodes, in the shape of kn-core's migrations without their keys.
CREATE TABLE org_node (
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    id uuid NOT NULL,
    status text NOT NULL DEFAULT 'ACTIVE',
    PRIMARY KEY (tenant_id, id)
);
ALTER TABLE org_node ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY org_node FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_node FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
CREATE TABLE org_assignment_node (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES tenant (id) ON DELETE RESTRICT,
    assignment_id uuid NOT NULL,
    node_id uuid NOT NULL,
    access text NOT NULL DEFAULT 'read' CHECK (access IN ('read', 'write')),
    expires_at timestamptz,
    org_node_id uuid NOT NULL,
    UNIQUE (tenant_id, id)
);
ALTER TABLE org_assignment_node ENABLE ROW LEVEL SECURITY;
ALTER TABLE ONLY org_assignment_node FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON org_assignment_node FOR ALL
    USING (tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))
    WITH CHECK (tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)));
"#;

/// A tenant's tree: the root, two siblings `a1` and `a2`, and `a11` below `a1`.
pub(super) struct Tree {
    pub root: Uuid,
    pub a1: Uuid,
    pub a2: Uuid,
    pub a11: Uuid,
}

/// Writes `scope`'s tree into the closure (as kn_platform: a fixture, not core-org-tree).
pub(super) async fn tree(f: &Fixture, scope: &TenantScope) -> Tree {
    let t = Tree {
        root: scope.id().as_uuid(),
        a1: Uuid::now_v7(),
        a2: Uuid::now_v7(),
        a11: Uuid::now_v7(),
    };
    let tenant = t.root;
    let pairs = [
        (t.root, t.root, 0),
        (t.a1, t.a1, 0),
        (t.a2, t.a2, 0),
        (t.a11, t.a11, 0),
        (t.root, t.a1, 1),
        (t.root, t.a2, 1),
        (t.root, t.a11, 2),
        (t.a1, t.a11, 1),
    ];
    let values: Vec<String> = pairs
        .iter()
        .map(|(a, d, depth)| format!("('{tenant}', '{a}', '{d}', {depth})"))
        .collect();
    f.tdb
        .run_as_platform(&format!(
            "INSERT INTO org_node_closure (tenant_id, ancestor_id, descendant_id, depth) VALUES {}",
            values.join(", ")
        ))
        .await;
    t
}

/// Creates `table` in `scope`'s data schema with `org_node_id`, `no_<t>` and `tree`'s policies:
/// the ops kn-core's reconcile runs (kn-dev spec p9/03 C9, C10).
pub(super) async fn tree_table(db: &Db, scope: &TenantScope, table: &str, tree: TreeScope) {
    let mut tx = db.begin_tenant(scope, NodeBinding::root("test")).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(5)).await.unwrap();
    for op in [
        DdlOp::CreateSchema,
        DdlOp::CreateTable { table: table.into() },
        DdlOp::EnableRls { table: table.into() },
        DdlOp::CreatePolicy { table: table.into() },
        DdlOp::AddColumn {
            table: table.into(),
            column: "title".into(),
            column_type: ColumnType::Text,
        },
        DdlOp::AddOrgNodeColumn { table: table.into() },
        DdlOp::CreateNodeOrderIndex { table: table.into() },
        DdlOp::ReplaceTreePolicies {
            table: table.into(),
            scope: tree,
        },
    ] {
        ddl.apply(&op).await.unwrap();
    }
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
}

pub(super) struct Reach {
    pub f: Fixture,
    pub t: Tree,
}

/// The fixture, the closure, `a`'s tree, and three tables in `a`'s data schema: `docs` (node,
/// down), `notes` (node, down-and-up), `shared` (tenant).
pub(super) async fn reach(pool: PgPoolOptions, connect: PgConnectOptions) -> Reach {
    let f = fixture(pool, connect).await;
    f.tdb.run_as_platform(CLOSURE).await;
    let t = tree(&f, &f.a).await;
    tree_table(&f.db, &f.a, "docs", TreeScope::Node { up: false }).await;
    tree_table(&f.db, &f.a, "notes", TreeScope::Node { up: true }).await;
    tree_table(&f.db, &f.a, "shared", TreeScope::Tenant).await;
    Reach { f, t }
}

impl Reach {
    pub(super) fn qualified(&self, table: &str) -> String {
        format!("{}.{}", self.f.a.data_schema().quoted(), quote_identifier(table))
    }

    /// Inserts a row of `table` at `node`, in a transaction bound to `binding`.
    pub(super) async fn insert(&self, binding: NodeBinding, table: &str, node: Uuid) -> Result<Uuid, DbError> {
        let mut tx = self.f.db.begin_tenant(&self.f.a, binding).await?;
        let id = Uuid::now_v7();
        sqlx::query(AssertSqlSafe(format!(
            "INSERT INTO {} (id, tenant_id, updated_at, title, org_node_id) VALUES ($1, $2, now(), 't', $3)",
            self.qualified(table)
        )))
        .bind(id)
        .bind(self.f.a.id().as_uuid())
        .bind(node)
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(id)
    }

    /// The `org_node_id` of every row of `table` `binding` reads, sorted.
    pub(super) async fn read(&self, binding: NodeBinding, table: &str) -> Vec<Uuid> {
        let mut tx = self.f.db.begin_tenant(&self.f.a, binding).await.unwrap();
        let mut nodes: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT org_node_id FROM {}",
            self.qualified(table)
        )))
        .fetch_all(tx.conn())
        .await
        .unwrap();
        tx.commit().await.unwrap();
        nodes.sort();
        nodes
    }

    /// Rows `binding` changes with `statement` (`UPDATE … SET title = 'x'` or `DELETE`) on row `id`.
    pub(super) async fn write(
        &self,
        binding: NodeBinding,
        table: &str,
        statement: &str,
        id: Uuid,
    ) -> Result<u64, DbError> {
        let mut tx = self.f.db.begin_tenant(&self.f.a, binding).await?;
        let sql = match statement {
            "update" => format!("UPDATE {} SET title = 'x' WHERE id = $1", self.qualified(table)),
            _ => format!("DELETE FROM {} WHERE id = $1", self.qualified(table)),
        };
        let done = sqlx::query(AssertSqlSafe(sql)).bind(id).execute(tx.conn()).await?;
        tx.commit().await?;
        Ok(done.rows_affected())
    }

    /// Moves row `id` of `table` to `node`, bound to `binding`.
    pub(super) async fn move_to(
        &self,
        binding: NodeBinding,
        table: &str,
        id: Uuid,
        node: Uuid,
    ) -> Result<u64, DbError> {
        let mut tx = self.f.db.begin_tenant(&self.f.a, binding).await?;
        let done = sqlx::query(AssertSqlSafe(format!(
            "UPDATE {} SET org_node_id = $2 WHERE id = $1",
            self.qualified(table)
        )))
        .bind(id)
        .bind(node)
        .execute(tx.conn())
        .await?;
        tx.commit().await?;
        Ok(done.rows_affected())
    }
}

fn root() -> NodeBinding {
    NodeBinding::root("test")
}

fn at(node: Uuid) -> NodeBinding {
    NodeBinding::node(node)
}

#[sqlx::test(migrations = false)]
async fn sibling_rows_are_hidden(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    for node in [t.root, t.a1, t.a2, t.a11] {
        r.insert(root(), "docs", node).await.unwrap();
    }
    let mut a1_reach = vec![t.a1, t.a11];
    a1_reach.sort();
    assert_eq!(r.read(at(t.a1), "docs").await, a1_reach, "a1 reads its subtree");
    assert_eq!(r.read(at(t.a2), "docs").await, vec![t.a2], "a2 reads only itself");
    assert_eq!(r.read(at(t.a11), "docs").await, vec![t.a11]);
}

#[sqlx::test(migrations = false)]
async fn ancestor_rows_are_hidden(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let at_root = r.insert(root(), "docs", t.root).await.unwrap();
    let at_a1 = r.insert(root(), "docs", t.a1).await.unwrap();
    assert!(r.read(at(t.a11), "docs").await.is_empty());
    assert_eq!(r.write(at(t.a11), "docs", "update", at_a1).await.unwrap(), 0);
    assert_eq!(r.write(at(t.a1), "docs", "delete", at_root).await.unwrap(), 0);
}

#[sqlx::test(migrations = false)]
async fn write_outside_reach_is_refused(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let error = r.insert(at(t.a1), "docs", t.a2).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    let error = r.insert(at(t.a1), "docs", t.root).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    r.insert(at(t.a1), "docs", t.a11).await.unwrap();
    let sibling = r.insert(root(), "docs", t.a2).await.unwrap();
    assert_eq!(r.write(at(t.a1), "docs", "update", sibling).await.unwrap(), 0);
    assert_eq!(r.write(at(t.a1), "docs", "delete", sibling).await.unwrap(), 0);
}

#[sqlx::test(migrations = false)]
async fn move_out_of_reach_is_refused(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let id = r.insert(at(t.a1), "docs", t.a11).await.unwrap();
    assert_eq!(
        r.move_to(at(t.a1), "docs", id, t.a1).await.unwrap(),
        1,
        "a move within reach"
    );
    let error = r.move_to(at(t.a1), "docs", id, t.a2).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    // A sibling's row cannot be pulled into reach: it is not visible to update.
    let theirs = r.insert(root(), "docs", t.a2).await.unwrap();
    assert_eq!(r.move_to(at(t.a1), "docs", theirs, t.a1).await.unwrap(), 0);
}

#[sqlx::test(migrations = false)]
async fn root_reads_every_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    for node in [t.root, t.a1, t.a2, t.a11] {
        r.insert(root(), "docs", node).await.unwrap();
    }
    assert_eq!(r.read(root(), "docs").await.len(), 4);
    // A node binding of the root's own id is a root binding too (kn-dev spec p9/03 R3).
    assert_eq!(r.read(at(t.root), "docs").await.len(), 4);
}

#[sqlx::test(migrations = false)]
async fn root_cannot_write_a_node_of_another_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let theirs = tree(&r.f, &r.f.b).await;
    let error = r.insert(root(), "docs", theirs.a1).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    let id = r.insert(root(), "docs", r.t.a1).await.unwrap();
    let error = r.move_to(root(), "docs", id, theirs.root).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
}

#[sqlx::test(migrations = false)]
async fn root_cannot_write_a_missing_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let error = r.insert(root(), "docs", Uuid::now_v7()).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
}

#[sqlx::test(migrations = false)]
async fn down_and_up_reads_ancestors(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    for node in [t.root, t.a1, t.a2, t.a11] {
        r.insert(root(), "notes", node).await.unwrap();
    }
    let mut expected = vec![t.root, t.a1, t.a11];
    expected.sort();
    assert_eq!(
        r.read(at(t.a11), "notes").await,
        expected,
        "a11 reads its ancestors, not a2"
    );
    let mut expected = vec![t.root, t.a1, t.a11];
    expected.sort();
    assert_eq!(r.read(at(t.a1), "notes").await, expected);
}

#[sqlx::test(migrations = false)]
async fn down_and_up_cannot_update_or_delete_an_ancestors_row(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let theirs = r.insert(root(), "notes", t.a1).await.unwrap();
    assert_eq!(r.write(at(t.a11), "notes", "update", theirs).await.unwrap(), 0);
    assert_eq!(r.write(at(t.a11), "notes", "delete", theirs).await.unwrap(), 0);
    let mine = r.insert(root(), "notes", t.a11).await.unwrap();
    assert_eq!(r.write(at(t.a11), "notes", "update", mine).await.unwrap(), 1);
    assert_eq!(r.write(at(t.a11), "notes", "delete", mine).await.unwrap(), 1);
}

#[sqlx::test(migrations = false)]
async fn down_and_up_writes_down_only(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let error = r.insert(at(t.a11), "notes", t.a1).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    r.insert(at(t.a1), "notes", t.a11).await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn tenant_table_is_read_by_every_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    r.insert(root(), "shared", t.root).await.unwrap();
    for node in [t.a1, t.a2, t.a11] {
        assert_eq!(r.read(at(node), "shared").await, vec![t.root]);
    }
}

#[sqlx::test(migrations = false)]
async fn tenant_table_is_written_only_by_root(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let error = r.insert(at(t.a1), "shared", t.root).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    let id = r.insert(root(), "shared", t.root).await.unwrap();
    assert_eq!(r.write(at(t.a1), "shared", "update", id).await.unwrap(), 0);
    assert_eq!(r.write(at(t.a1), "shared", "delete", id).await.unwrap(), 0);
    assert_eq!(r.write(root(), "shared", "update", id).await.unwrap(), 1);
    assert_eq!(r.write(root(), "shared", "delete", id).await.unwrap(), 1);
}

#[sqlx::test(migrations = false)]
async fn tenant_table_rows_sit_at_the_root(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let error = r.insert(root(), "shared", r.t.a1).await.unwrap_err();
    assert_eq!(sqlstate(&error), "23514", "ck_shared_root: {error:?}");
}

/// Kn-dev spec p9/03 R1: an empty node matches no row; text that is not a UUID fails.
#[sqlx::test(migrations = false)]
async fn empty_node_matches_no_row(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    r.insert(root(), "docs", r.t.a1).await.unwrap();
    let mut tx = r.f.db.begin_tenant(&r.f.a, at(r.t.a1)).await.unwrap();
    sqlx::query("SELECT set_config('app.current_org_node', '', true)")
        .execute(tx.conn())
        .await
        .unwrap();
    let rows: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {}", r.qualified("docs"))))
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(rows, 0);
    tx.rollback().await.unwrap();
}

#[sqlx::test(migrations = false)]
async fn unparsable_node_fails_the_statement(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    // The node is an init plan, run at the first row: an empty table never casts it.
    r.insert(root(), "docs", r.t.a1).await.unwrap();
    let mut tx = r.f.db.begin_tenant(&r.f.a, at(r.t.a1)).await.unwrap();
    sqlx::query("SELECT set_config('app.current_org_node', 'not-a-node', true)")
        .execute(tx.conn())
        .await
        .unwrap();
    let error = sqlx::query_scalar::<_, i64>(AssertSqlSafe(format!("SELECT count(*) FROM {}", r.qualified("docs"))))
        .fetch_one(tx.conn())
        .await
        .map_err(DbError::from)
        .unwrap_err();
    assert_eq!(sqlstate(&error), "22P02", "{error:?}");
}

/// Kn-dev spec p9/03 R21: under the RLS-off double only the node predicate isolates.
#[sqlx::test(migrations = false)]
async fn node_predicate_alone_isolates(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    for node in [t.root, t.a1, t.a2, t.a11] {
        r.insert(root(), "docs", node).await.unwrap();
    }
    let mut tx = predicate_only_tx(&r.f.db, &r.f.a, at(t.a1)).await.unwrap();
    let predicate = tx.node_predicate().unwrap();
    let all: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {}", r.qualified("docs"))))
        .fetch_one(tx.conn())
        .await
        .unwrap();
    assert_eq!(all, 4, "RLS is off");
    let probe = predicate.probe_sql("d.org_node_id", 1, false);
    let reached: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM {} d WHERE {probe}",
        r.qualified("docs")
    )))
    .bind(predicate.tenant())
    .bind(predicate.node())
    .fetch_one(tx.conn())
    .await
    .unwrap();
    assert_eq!(reached, 2);
    tx.rollback().await.unwrap();
    let tx = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    assert!(tx.node_predicate().is_none(), "a root binding adds no condition (R20)");
    tx.rollback().await.unwrap();
}

/// Kn-dev spec p9/03 R12, C11: the tree tables pass convention 8; the closure is excepted.
#[sqlx::test(migrations = false)]
async fn tree_tables_pass_convention_8(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let schema = r.f.a.data_schema().as_str();
    let mut tx = r.f.db.begin_platform("test: catalog").await.unwrap();
    let mut exceptions = untreed(&[
        "item",
        "item_line",
        "org_node_closure",
        "org_node",
        "org_assignment_node",
    ]);
    for table in ["org_node_closure", "org_node", "org_assignment_node"] {
        exceptions.push(Exception::new(
            table,
            Convention::Types,
            "a fixture without audit columns",
        ));
    }
    check_catalog(&mut tx, &["public", schema], &exceptions).await.unwrap();
    tx.rollback().await.unwrap();

    // A tree policy dropped by hand is convention 8's violation.
    r.f.tdb
        .run_as_platform(&format!("DROP POLICY org_node_root_insert ON {}", r.qualified("docs")))
        .await;
    let mut tx = r.f.db.begin_platform("test: catalog").await.unwrap();
    let violations = check_catalog(&mut tx, &["public", schema], &exceptions)
        .await
        .unwrap_err();
    tx.rollback().await.unwrap();
    assert_eq!(violations.0.len(), 1, "{violations}");
    assert_eq!(violations.0[0].convention, Convention::TreeScoped);
    assert_eq!(violations.0[0].table, format!("{schema}.docs"));
}

/// Kn-dev spec p9/03 R11, C9: `ReplaceTreePolicies` swaps the set under the DDL lock; the catalog
/// reads each table's scope.
#[sqlx::test(migrations = false)]
async fn replace_tree_policies_swaps_under_the_lock(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let mut tx = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(5)).await.unwrap();
    let catalog = ddl.catalog().await.unwrap();
    assert_eq!(catalog.tables["docs"].tree("docs"), Some(TreeScope::Node { up: false }));
    assert_eq!(
        catalog.tables["notes"].tree("notes"),
        Some(TreeScope::Node { up: true })
    );
    assert_eq!(catalog.tables["shared"].tree("shared"), Some(TreeScope::Tenant));
    ddl.apply(&DdlOp::ReplaceTreePolicies {
        table: "docs".into(),
        scope: TreeScope::Node { up: true },
    })
    .await
    .unwrap();
    ddl.apply(&DdlOp::ReplaceTreePolicies {
        table: "shared".into(),
        scope: TreeScope::Node { up: false },
    })
    .await
    .unwrap();
    let catalog = ddl.catalog().await.unwrap();
    assert_eq!(catalog.tables["docs"].tree("docs"), Some(TreeScope::Node { up: true }));
    assert_eq!(
        catalog.tables["shared"].tree("shared"),
        Some(TreeScope::Node { up: false })
    );
    assert!(catalog.tables["shared"].constraint("ck_shared_root").is_none());
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();

    // Rows off the root refuse a change to tenant: ck_<t>_root validates them (R17).
    r.insert(root(), "docs", r.t.a1).await.unwrap();
    let mut tx = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(5)).await.unwrap();
    let error = ddl
        .apply(&DdlOp::ReplaceTreePolicies {
            table: "docs".into(),
            scope: TreeScope::Tenant,
        })
        .await
        .unwrap_err();
    assert_eq!(sqlstate(&error), "23514", "{error:?}");
}

/// Kn-dev spec p9/03 R31, C9: a node-scoped unique key holds per node.
#[sqlx::test(migrations = false)]
async fn unique_key_scope_holds_per_node(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let mut tx = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(5)).await.unwrap();
    ddl.apply(&DdlOp::CreateUniqueKey {
        table: "docs".into(),
        columns: vec!["title".into()],
        scope: UniqueScope::Node,
    })
    .await
    .unwrap();
    ddl.apply(&DdlOp::CreateIndex {
        table: "shared".into(),
        column: "title".into(),
        unique: true,
        scope: UniqueScope::Tenant,
    })
    .await
    .unwrap();
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
    r.insert(root(), "docs", r.t.a1).await.unwrap();
    r.insert(root(), "docs", r.t.a2).await.unwrap();
    let error = r.insert(root(), "docs", r.t.a1).await.unwrap_err();
    assert!(
        matches!(&error, DbError::UniqueViolation { constraint } if *constraint == names::unique_key_scoped("docs", &["title"], UniqueScope::Node)),
        "{error:?}"
    );
    r.insert(root(), "shared", r.t.root).await.unwrap();
    let error = r.insert(root(), "shared", r.t.root).await.unwrap_err();
    assert!(matches!(error, DbError::UniqueViolation { .. }), "{error:?}");
}

/// Kn-dev spec p9/03 R6: a table a DDL session creates later is granted to the root role, through
/// the default privileges `migrate` (here `run_as_platform`) mirrors.
#[sqlx::test(migrations = false)]
async fn new_data_schema_tables_are_granted_to_the_root_role(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let mut admin = r.f.tdb.admin().await;
    let (app, root): (bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege($1, $3::regclass, 'SELECT, INSERT, UPDATE, DELETE'), \
                has_table_privilege('kn_org_root', $3::regclass, 'SELECT, INSERT, UPDATE, DELETE')",
    )
    .bind(r.f.tdb.app_role())
    .bind(r.f.tdb.app_role())
    .bind(format!("{}.docs", r.f.a.data_schema().as_str()))
    .fetch_one(&mut admin)
    .await
    .unwrap();
    assert!(app && root);
}

// Spike 00's correctness cases R1–R16 (kn-dev spec p9/00 §2.5; the spike's
// `tests/correctness.rs`, `moves.rs` and `pgbouncer.rs` at f59a0b27), repeated on kn-db's own
// policy texts and bindings (kn-dev spec p9/03 R7). The spike's queries Q1–Q7 (pages, sorts,
// counts, sums, by id, search) become what a policy can tell apart here: a list, a count and a get
// by id. Its P, P+A1 and P+A2 configurations are the policy alone, the policy with kn-db's app
// predicate, and the predicate alone (`predicate_only_tx`). R8 (the 10-minute move stress) is not
// repeated: it checks core-org-tree's closure maintenance, which kn-db does not do.

/// One `docs` row at every node of `a`'s tree, written at the root: node → row id.
async fn one_row_per_node(r: &Reach) -> std::collections::BTreeMap<Uuid, Uuid> {
    let t = &r.t;
    let mut rows = std::collections::BTreeMap::new();
    for node in [t.root, t.a1, t.a2, t.a11] {
        rows.insert(node, r.insert(root(), "docs", node).await.unwrap());
    }
    rows
}

impl Tree {
    /// The oracle: the nodes of `node`'s reach (its subtree).
    fn reach_of(&self, node: Uuid) -> Vec<Uuid> {
        let mut reach = if node == self.root {
            vec![self.root, self.a1, self.a2, self.a11]
        } else if node == self.a1 {
            vec![self.a1, self.a11]
        } else {
            vec![node]
        };
        reach.sort();
        reach
    }
}

/// How a read is scoped besides the policy: the spike's P (`None`), P+A1 (the probe) and P+A2
/// (the subquery), each with kn-db's app predicate text.
#[derive(Clone, Copy, Debug)]
enum Scoping {
    None,
    Probe,
    Subquery,
}

impl Scoping {
    fn sql(self) -> String {
        match self {
            Scoping::None => "true".into(),
            Scoping::Probe => crate::policy::point_probe("d.org_node_id", "$1", "$2", false),
            Scoping::Subquery => crate::policy::reach_expression("d.org_node_id", "$1", "$2", false),
        }
    }
}

/// What `tx` lists, counts and gets by id of `docs`, under `predicate` (bound to `tx`'s tenant and
/// node): the row ids sorted, the count, and which of `ids` a get by id returns.
async fn observe(r: &Reach, tx: &mut TenantTx<'_>, predicate: Scoping, ids: &[Uuid]) -> (Vec<Uuid>, i64, Vec<Uuid>) {
    let tenant = r.f.a.id().as_uuid();
    let node = tx.node();
    let filter = predicate.sql();
    let table = r.qualified("docs");
    let mut listed: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT d.id FROM {table} d WHERE {filter} AND $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL ORDER BY d.created_at, d.id"
    )))
    .bind(tenant)
    .bind(node)
    .fetch_all(tx.conn())
    .await
    .unwrap();
    listed.sort();
    let counted: i64 = sqlx::query_scalar(AssertSqlSafe(format!(
        "SELECT count(*) FROM {table} d WHERE {filter} AND $1::uuid IS NOT NULL AND $2::uuid IS NOT NULL"
    )))
    .bind(tenant)
    .bind(node)
    .fetch_one(tx.conn())
    .await
    .unwrap();
    let mut got = Vec::new();
    for id in ids {
        let found: Option<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT d.id FROM {table} d WHERE d.tenant_id = $1 AND d.id = $3 AND {filter} AND $2::uuid IS NOT NULL"
        )))
        .bind(tenant)
        .bind(node)
        .bind(id)
        .fetch_optional(tx.conn())
        .await
        .unwrap();
        got.extend(found);
    }
    got.sort();
    (listed, counted, got)
}

/// The oracle's answer for a binding at `node`: the rows of its reach, listed, counted and got.
fn expected(rows: &std::collections::BTreeMap<Uuid, Uuid>, reach: &[Uuid]) -> (Vec<Uuid>, i64, Vec<Uuid>) {
    let mut ids: Vec<Uuid> = reach.iter().map(|n| rows[n]).collect();
    ids.sort();
    let count = i64::try_from(ids.len()).unwrap();
    (ids.clone(), count, ids)
}

#[track_caller]
fn refused_by_rls(result: Result<impl std::fmt::Debug, DbError>) {
    match result {
        Err(DbError::PermissionDenied(message)) => {
            assert!(message.contains("row-level security"), "{message}");
        }
        other => panic!("expected 42501 from a policy: {other:?}"),
    }
}

/// Spike R1: a node never sees a sibling's subtree, under the policy alone and with the app
/// predicate.
#[sqlx::test(migrations = false)]
async fn spike_r1_sibling_never_visible(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let all: Vec<Uuid> = rows.values().copied().collect();
    let t = &r.t;
    for (node, sibling) in [(t.a1, t.a2), (t.a2, t.a1), (t.a11, t.a2), (t.a2, t.a11)] {
        for predicate in [Scoping::None, Scoping::Probe, Scoping::Subquery] {
            let mut tx = r.f.db.begin_tenant(&r.f.a, at(node)).await.unwrap();
            let seen = observe(&r, &mut tx, predicate, &all).await;
            tx.rollback().await.unwrap();
            assert_eq!(seen, expected(&rows, &t.reach_of(node)), "{node} under {predicate:?}");
            for theirs in t.reach_of(sibling) {
                assert!(!seen.0.contains(&rows[&theirs]), "{node} sees its sibling's {theirs}");
            }
        }
    }
}

/// Spike R2: a leaf does not see its parent's record (nor the root's).
#[sqlx::test(migrations = false)]
async fn spike_r2_ancestor_not_visible_from_below(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let t = &r.t;
    for predicate in [Scoping::None, Scoping::Probe, Scoping::Subquery] {
        let mut tx = r.f.db.begin_tenant(&r.f.a, at(t.a11)).await.unwrap();
        let (listed, counted, got) = observe(&r, &mut tx, predicate, &[rows[&t.a1], rows[&t.root]]).await;
        tx.rollback().await.unwrap();
        assert_eq!(listed, vec![rows[&t.a11]], "{predicate:?}");
        assert_eq!(counted, 1);
        assert!(got.is_empty(), "the parent's and root's records by id: {got:?}");
    }
}

/// Spike R3: the root sees the whole tenant, bound by label or by the tenant's own id.
#[sqlx::test(migrations = false)]
async fn spike_r3_root_sees_the_tenant(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let all: Vec<Uuid> = rows.values().copied().collect();
    for binding in [root(), at(r.t.root)] {
        let mut tx = r.f.db.begin_tenant(&r.f.a, binding).await.unwrap();
        let seen = observe(&r, &mut tx, Scoping::None, &all).await;
        tx.rollback().await.unwrap();
        assert_eq!(seen, expected(&rows, &r.t.reach_of(r.t.root)), "{binding:?}");
    }
}

/// Spike R4: at `a1`, an insert at a sibling's node and a move into it fail 42501; an update and
/// a delete of the sibling's record by id affect no row.
#[sqlx::test(migrations = false)]
async fn spike_r4_out_of_reach_write_refused(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let t = &r.t;
    refused_by_rls(r.insert(at(t.a1), "docs", t.a2).await);
    refused_by_rls(r.move_to(at(t.a1), "docs", rows[&t.a11], t.a2).await);
    assert_eq!(r.write(at(t.a1), "docs", "update", rows[&t.a2]).await.unwrap(), 0);
    assert_eq!(r.write(at(t.a1), "docs", "delete", rows[&t.a2]).await.unwrap(), 0);
    assert_eq!(r.read(root(), "docs").await.len(), 4, "nothing was written");
}

/// Spike R5: another tenant's node is refused: the root cannot write it, and a binding of this
/// tenant to that node sees nothing.
#[sqlx::test(migrations = false)]
async fn spike_r5_other_tenant_node_refused(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let theirs = tree(&r.f, &r.f.b).await;
    one_row_per_node(&r).await;
    refused_by_rls(r.insert(root(), "docs", theirs.a1).await);
    refused_by_rls(r.insert(root(), "docs", theirs.root).await);
    for node in [theirs.a1, theirs.root] {
        let mut tx = r.f.db.begin_tenant(&r.f.a, at(node)).await.unwrap();
        let seen = observe(&r, &mut tx, Scoping::None, &[]).await;
        tx.rollback().await.unwrap();
        assert_eq!(seen, (vec![], 0, vec![]), "a's tenant bound at b's node {node}");
        refused_by_rls(r.insert(at(node), "docs", node).await);
    }
}

/// Spike R6: with the node unset (a session that never set it) or empty, every read is empty and
/// every insert fails 42501.
#[sqlx::test(migrations = false)]
async fn spike_r6_no_node_no_rows(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    one_row_per_node(&r).await;
    let t = &r.t;
    let table = r.qualified("docs");
    let insert =
        format!("INSERT INTO {table} (id, tenant_id, updated_at, title, org_node_id) VALUES ($1, $2, now(), 't', $3)");
    // Empty: a node binding whose node is cleared by hand.
    for node in [t.root, t.a1] {
        let mut tx = r.f.db.begin_tenant(&r.f.a, at(t.a1)).await.unwrap();
        sqlx::query("SELECT set_config('app.current_org_node', '', true)")
            .execute(tx.conn())
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(count, 0);
        let error = sqlx::query(AssertSqlSafe(insert.clone()))
            .bind(Uuid::now_v7())
            .bind(t.root)
            .bind(node)
            .execute(tx.conn())
            .await
            .map_err(DbError::from);
        refused_by_rls(error);
        let _ = tx.rollback().await;
    }
    // Unset: a fresh session of the app role with only the tenant set.
    let mut conn = r.f.tdb.app_connection().await;
    for node in [t.root, t.a1] {
        let mut tx = sqlx::Connection::begin(&mut conn).await.unwrap();
        sqlx::query("SELECT set_config('app.current_tenant_id', $1, true)")
            .bind(t.root.to_string())
            .execute(&mut *tx)
            .await
            .unwrap();
        let unset: Option<String> = sqlx::query_scalar("SELECT current_setting('app.current_org_node', true)")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert!(matches!(unset.as_deref(), None | Some("")), "{unset:?}");
        let ids: Vec<Uuid> = sqlx::query_scalar(AssertSqlSafe(format!("SELECT id FROM {table}")))
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        assert!(ids.is_empty(), "{ids:?}");
        let error = sqlx::query(AssertSqlSafe(insert.clone()))
            .bind(Uuid::now_v7())
            .bind(t.root)
            .bind(node)
            .execute(&mut *tx)
            .await
            .map_err(DbError::from);
        refused_by_rls(error);
        tx.rollback().await.unwrap();
    }
}

impl Reach {
    /// Moves the leaf `a11` from under `from` to under `to` in the closure, as core-org-tree's
    /// move does, in one platform transaction.
    async fn move_a11(&self, from: Uuid, to: Uuid) {
        let tenant = self.t.root;
        let a11 = self.t.a11;
        self.f
            .tdb
            .run_as_platform(&format!(
                "DELETE FROM org_node_closure WHERE tenant_id = '{tenant}' AND ancestor_id = '{from}' AND descendant_id = '{a11}'; \
                 INSERT INTO org_node_closure (tenant_id, ancestor_id, descendant_id, depth) VALUES ('{tenant}', '{to}', '{a11}', 1)"
            ))
            .await;
    }
}

/// Spike R7: a move is atomic to readers: a read snapshot taken before a move keeps the reach it
/// began with, its list and count agree, and the next transaction sees the move whole.
#[sqlx::test(migrations = false)]
async fn spike_r7_a_move_is_atomic_to_readers(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let t = &r.t;
    let mut reader = r.f.db.begin_tenant_read(&r.f.a, at(t.a1)).await.unwrap();
    let before = observe(&r, &mut reader, Scoping::None, &[]).await;
    assert_eq!(before.0, expected(&rows, &[t.a1, t.a11]).0);
    r.move_a11(t.a1, t.a2).await;
    let during = observe(&r, &mut reader, Scoping::Subquery, &[]).await;
    reader.commit().await.unwrap();
    assert_eq!(during, before, "the snapshot keeps the closure it began with");
    assert_eq!(
        i64::try_from(during.0.len()).unwrap(),
        during.1,
        "the list and the count agree"
    );
    let mut after = r.f.db.begin_tenant_read(&r.f.a, at(t.a1)).await.unwrap();
    assert_eq!(observe(&r, &mut after, Scoping::None, &[]).await.0, vec![rows[&t.a1]]);
    after.commit().await.unwrap();
    let mut a2 = r.f.db.begin_tenant_read(&r.f.a, at(t.a2)).await.unwrap();
    assert_eq!(
        observe(&r, &mut a2, Scoping::None, &[]).await.0,
        expected(&rows, &[t.a2, t.a11]).0
    );
    a2.commit().await.unwrap();
}

/// Spike R9: `WITH CHECK` has no fast path: the root cannot insert at an id that is no node of
/// its tree.
#[sqlx::test(migrations = false)]
async fn spike_r9_with_check_has_no_fast_path(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    for table in ["docs", "notes"] {
        refused_by_rls(r.insert(root(), table, Uuid::now_v7()).await);
    }
    let id = r.insert(root(), "docs", r.t.a1).await.unwrap();
    refused_by_rls(r.move_to(root(), "docs", id, Uuid::now_v7()).await);
}

/// Spike R10: the root's fast path (`kn_org_root`, no reach predicate) reads what the closure
/// gives the app role bound at the root.
#[sqlx::test(migrations = false)]
async fn spike_r10_fast_path_equals_closure(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let all: Vec<Uuid> = rows.values().copied().collect();
    let mut fast = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    let fast_seen = observe(&r, &mut fast, Scoping::None, &all).await;
    fast.rollback().await.unwrap();
    // The closure path: the app role (a node binding), its node then set to the root.
    let mut closure = r.f.db.begin_tenant(&r.f.a, at(r.t.a1)).await.unwrap();
    sqlx::query("SELECT set_config('app.current_org_node', $1, true)")
        .bind(r.t.root.to_string())
        .execute(closure.conn())
        .await
        .unwrap();
    let role: String = sqlx::query_scalar("SELECT current_user::text")
        .fetch_one(closure.conn())
        .await
        .unwrap();
    assert_eq!(role, r.f.tdb.app_role());
    let closure_seen = observe(&r, &mut closure, Scoping::None, &all).await;
    closure.rollback().await.unwrap();
    assert_eq!(fast_seen, closure_seen);
    assert_eq!(fast_seen, expected(&rows, &r.t.reach_of(r.t.root)));
}

/// Spike R11: a move against a write, both orders. A writer at `a1` whose insert at `a11` comes
/// after a move took `a11` out of `a1`'s subtree is refused, even in a transaction that began
/// before the move; an insert that commits first stands, at `a11`, now outside `a1`'s reach.
#[sqlx::test(migrations = false)]
async fn spike_r11_move_against_write_both_orders(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let table = r.qualified("docs");
    // Move, then write.
    let mut writer = r.f.db.begin_tenant(&r.f.a, at(t.a1)).await.unwrap();
    r.move_a11(t.a1, t.a2).await;
    let error = sqlx::query(AssertSqlSafe(format!(
        "INSERT INTO {table} (id, tenant_id, updated_at, title, org_node_id) VALUES ($1, $2, now(), 't', $3)"
    )))
    .bind(Uuid::now_v7())
    .bind(t.root)
    .bind(t.a11)
    .execute(writer.conn())
    .await
    .map_err(DbError::from);
    refused_by_rls(error);
    let _ = writer.rollback().await;
    r.move_a11(t.a2, t.a1).await;
    // Write, then move.
    let id = r.insert(at(t.a1), "docs", t.a11).await.unwrap();
    r.move_a11(t.a1, t.a2).await;
    assert_eq!(r.read(root(), "docs").await, vec![t.a11], "the insert stands at a11");
    assert!(r.read(at(t.a1), "docs").await.is_empty(), "now outside a1's reach");
    assert_eq!(r.read(at(t.a2), "docs").await, vec![t.a11]);
    assert_eq!(r.write(at(t.a1), "docs", "update", id).await.unwrap(), 0);
}

/// Spike R12: a concurrent update re-checks reach. T2 (the root) moves `r` out of `a1`'s reach;
/// T1 at `a1` updates `r`, waits for T2's row lock, and after T2 commits affects no row.
#[sqlx::test(migrations = false)]
async fn spike_r12_concurrent_update_rechecks_reach(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let id = r.insert(root(), "docs", t.a11).await.unwrap();
    let mut mover = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    sqlx::query(AssertSqlSafe(format!(
        "UPDATE {} SET org_node_id = $2 WHERE id = $1",
        r.qualified("docs")
    )))
    .bind(id)
    .bind(t.a2)
    .execute(mover.conn())
    .await
    .unwrap();
    let tdb = &r.f.tdb;
    let release = async move {
        let mut admin = tdb.admin().await;
        let stop = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() \
                 AND wait_event_type = 'Lock' AND query LIKE 'UPDATE %SET title%'",
            )
            .fetch_one(&mut admin)
            .await
            .unwrap();
            if waiting > 0 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < stop,
                "the update never waited for the move"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        mover.commit().await.unwrap();
    };
    let (updated, ()) = tokio::join!(r.write(at(t.a1), "docs", "update", id), release);
    assert_eq!(updated.unwrap(), 0, "the re-read row is outside a1's reach");
    assert_eq!(r.read(root(), "docs").await, vec![t.a2]);
}

/// Spike R13: the binding ends with the transaction, through PgBouncer too: the next transaction
/// on the same server connection, with a tenant and no node of its own, sees no row.
#[sqlx::test(migrations = false)]
async fn spike_r13_binding_ends_with_the_transaction(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    one_row_per_node(&r).await;
    let table = r.qualified("docs");
    for db in [r.f.single(), r.f.single_via_pgbouncer()] {
        let mut tx = db.begin_tenant(&r.f.a, at(r.t.a1)).await.unwrap();
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(tx.conn())
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(tx.conn())
            .await
            .unwrap();
        assert_eq!(count, 2);
        tx.commit().await.unwrap();
        let mut conn = db.raw_pool().acquire().await.unwrap();
        let mut next = sqlx::Connection::begin(&mut *conn).await.unwrap();
        let (same, node): (i32, Option<String>) = sqlx::query_as(
            "SELECT pg_backend_pid(), current_setting('app.current_org_node', true) \
             FROM (SELECT set_config('app.current_tenant_id', $1, true)) s",
        )
        .bind(r.t.root.to_string())
        .fetch_one(&mut *next)
        .await
        .unwrap();
        assert_eq!(same, pid, "the same server connection");
        assert!(matches!(node.as_deref(), None | Some("")), "{node:?}");
        let count: i64 = sqlx::query_scalar(AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
            .fetch_one(&mut *next)
            .await
            .unwrap();
        assert_eq!(count, 0, "never the previous node's rows");
        next.rollback().await.unwrap();
        drop(conn);
        db.close().await;
    }
    r.f.tdb.disconnect_others().await;
}

/// Spike R14: the app predicate isolates alone (RLS off, `predicate_only_tx`), in both forms;
/// negative control: without it the sibling's rows come back.
#[sqlx::test(migrations = false)]
async fn spike_r14_app_predicate_isolates_alone(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let all: Vec<Uuid> = rows.values().copied().collect();
    let t = &r.t;
    for node in [t.a1, t.a2, t.a11] {
        for predicate in [Scoping::Probe, Scoping::Subquery] {
            let mut tx = predicate_only_tx(&r.f.db, &r.f.a, at(node)).await.unwrap();
            let seen = observe(&r, &mut tx, predicate, &all).await;
            tx.rollback().await.unwrap();
            assert_eq!(seen, expected(&rows, &t.reach_of(node)), "{node} under {predicate:?}");
        }
        let mut tx = predicate_only_tx(&r.f.db, &r.f.a, at(node)).await.unwrap();
        let control = observe(&r, &mut tx, Scoping::None, &all).await;
        tx.rollback().await.unwrap();
        assert_eq!(control.1, 4, "RLS off and no predicate: the control sees every row");
    }
}

/// Spike R15: the policy isolates alone: with RLS on and no app predicate, every node reads its
/// reach exactly.
#[sqlx::test(migrations = false)]
async fn spike_r15_policy_isolates_alone(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let rows = one_row_per_node(&r).await;
    let all: Vec<Uuid> = rows.values().copied().collect();
    for node in [r.t.a1, r.t.a2, r.t.a11] {
        let mut tx = r.f.db.begin_tenant(&r.f.a, at(node)).await.unwrap();
        let seen = observe(&r, &mut tx, Scoping::None, &all).await;
        tx.rollback().await.unwrap();
        assert_eq!(seen, expected(&rows, &r.t.reach_of(node)), "{node}");
    }
}

/// Spike R16: the policy must be restrictive. Every tree policy kn-db creates is; negative
/// control: the same reach policy created permissive lets `tenant_isolation`'s rows through.
#[sqlx::test(migrations = false)]
async fn spike_r16_the_policy_must_be_restrictive(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    one_row_per_node(&r).await;
    let t = &r.t;
    let mut admin = r.f.tdb.admin().await;
    let permissive: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text || '.' || p.polname FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
         WHERE c.relnamespace = $1::regnamespace AND p.polname = ANY($2) AND p.polpermissive",
    )
    .bind(r.f.a.data_schema().as_str())
    .bind(crate::policy::TREE_POLICY_NAMES.map(str::to_owned).to_vec())
    .fetch_all(&mut admin)
    .await
    .unwrap();
    assert!(permissive.is_empty(), "{permissive:?}");

    let reach = &crate::policy::tree_policies(TreeScope::Node { up: false })[0];
    let create = reach
        .create(&r.qualified("docs"))
        .replace("AS RESTRICTIVE", "AS PERMISSIVE")
        .replace(
            "TO SESSION_USER",
            &format!("TO {}", quote_identifier(r.f.tdb.app_role())),
        );
    admin
        .execute(AssertSqlSafe(format!(
            "DROP POLICY org_node_reach ON {}; {create}",
            r.qualified("docs")
        )))
        .await
        .unwrap();
    assert_eq!(
        r.read(at(t.a1), "docs").await.len(),
        4,
        "a permissive reach policy leaks the tenant"
    );

    let mut tx = r.f.db.begin_tenant(&r.f.a, root()).await.unwrap();
    let mut ddl = tx.ddl(Duration::from_secs(5)).await.unwrap();
    ddl.apply(&DdlOp::ReplaceTreePolicies {
        table: "docs".into(),
        scope: TreeScope::Node { up: false },
    })
    .await
    .unwrap();
    ddl.finish().await.unwrap();
    tx.commit().await.unwrap();
    assert_eq!(r.read(at(t.a1), "docs").await, {
        let mut reach = vec![t.a1, t.a11];
        reach.sort();
        reach
    });
}

/// An assignment's extra node row, written as the platform (the fixture's stand-in for kn-core's
/// `org-assignment-nodes` writes).
async fn extra(r: &Reach, assignment: Uuid, node: Uuid, access: &str, expires: &str) {
    let tenant = r.f.a.id().as_uuid();
    r.f.tdb
        .run_as_platform(&format!(
            "INSERT INTO org_assignment_node (id, tenant_id, assignment_id, node_id, access, expires_at, org_node_id) \
             VALUES ('{}', '{tenant}', '{assignment}', '{node}', '{access}', {expires}, '{tenant}')",
            Uuid::now_v7()
        ))
        .await;
}

/// Kn-dev spec p10/10 R12–R14: a binding's reach is its node's subtree plus the subtrees of its
/// assignment's live extra nodes. A `read` extra reads and refuses every write (an insert, an
/// update, a delete); a `write` extra writes. An expired row, a suspended node, another
/// assignment's row and a binding with no assignment add nothing.
#[sqlx::test(migrations = false)]
async fn extras_widen_read_only_and_check_write(pool: PgPoolOptions, connect: PgConnectOptions) {
    let r = reach(pool, connect).await;
    let t = &r.t;
    let (mine, other) = (Uuid::now_v7(), Uuid::now_v7());
    let bound = NodeBinding::assigned(t.a11, mine);
    let at_a2 = r.insert(root(), "docs", t.a2).await.unwrap();
    let at_a1 = r.insert(root(), "docs", t.a1).await.unwrap();
    let at_a11 = r.insert(root(), "docs", t.a11).await.unwrap();
    let _ = at_a11;

    // No extra: a11 reads only itself.
    assert_eq!(r.read(bound, "docs").await, vec![t.a11]);

    // A read extra at a2: read, and no write of any kind.
    extra(&r, mine, t.a2, "read", "NULL").await;
    extra(&r, other, t.a1, "write", "NULL").await;
    let mut expected = vec![t.a11, t.a2];
    expected.sort();
    assert_eq!(r.read(bound, "docs").await, expected);
    assert_eq!(
        r.write(bound, "docs", "update", at_a2).await.unwrap(),
        0,
        "a read extra is read-only"
    );
    assert_eq!(r.write(bound, "docs", "delete", at_a2).await.unwrap(), 0);
    let error = r.insert(bound, "docs", t.a2).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    assert_eq!(
        r.read(bound, "docs").await,
        expected,
        "another assignment's row is not mine"
    );
    assert_eq!(r.write(bound, "docs", "update", at_a1).await.unwrap(), 0);
    // A binding with no assignment, or another's, has no extras.
    assert_eq!(r.read(NodeBinding::node(t.a11), "docs").await, vec![t.a11]);
    assert_eq!(
        r.read(NodeBinding::assigned(t.a11, Uuid::now_v7()), "docs").await,
        vec![t.a11]
    );

    // An expired row adds nothing; a live one with a future expiry does.
    r.f.tdb
        .run_as_platform(
            "UPDATE org_assignment_node SET expires_at = now() - interval '1 minute' WHERE access = 'read'",
        )
        .await;
    assert_eq!(r.read(bound, "docs").await, vec![t.a11]);
    r.f.tdb
        .run_as_platform("UPDATE org_assignment_node SET expires_at = now() + interval '1 day' WHERE access = 'read'")
        .await;
    assert_eq!(r.read(bound, "docs").await, expected);

    // A write extra writes: update, delete, insert under it, but not above or beside it.
    r.f.tdb
        .run_as_platform("UPDATE org_assignment_node SET access = 'write' WHERE access = 'read'")
        .await;
    assert_eq!(r.write(bound, "docs", "update", at_a2).await.unwrap(), 1);
    let created = r.insert(bound, "docs", t.a2).await.unwrap();
    assert_eq!(r.write(bound, "docs", "delete", created).await.unwrap(), 1);
    let error = r.insert(bound, "docs", t.a1).await.unwrap_err();
    assert!(matches!(error, DbError::PermissionDenied(_)), "{error:?}");
    // The extra node's suspension ends its extras.
    let tenant = r.f.a.id().as_uuid();
    r.f.tdb
        .run_as_platform(&format!(
            "INSERT INTO org_node (tenant_id, id, status) VALUES ('{tenant}', '{}', 'SUSPENDED')",
            t.a2
        ))
        .await;
    assert_eq!(
        r.read(bound, "docs").await,
        vec![t.a11],
        "a suspended extra node reaches nothing"
    );
}
