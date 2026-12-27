//! The one `tenant_isolation` policy text (spec p1/02 → Policy contract; kn-dev spec p9/01 C6).
//!
//! Every tenant table carries one permissive policy, `FOR ALL TO PUBLIC`, whose `USING` and
//! `WITH CHECK` are [`policy_expression`] on its tenant column. The binding is read once per
//! statement: the whole `COALESCE` is one scalar subquery, so Postgres plans it as an init plan
//! and compares the column against a constant. With a second, restrictive policy beside it (spec
//! p9/03), the older form `COALESCE((SELECT kn_pinned_tenant()), current_setting(…))` turned into
//! a per-row `current_setting()` call (spec p9/00's result → C6).
//!
//! This file is a security path: the text is the oracle `testing::check_catalog` compares every
//! table against, and the form [`crate::DdlOp::CreatePolicy`] renders for every user table.
//!
//! It also owns the org tree's reach policies (kn-dev spec p9/03 R7–R11): the setting
//! [`ORG_NODE_SETTING`] every binding carries, the root role [`ROOT_ROLE`], the policy set of each
//! [`TreeScope`] ([`tree_policies`]) and the reach texts ([`reach_expression`], [`point_probe`])
//! kn-core's app predicate renders too, so the policy and the predicate cannot drift.

use sqlx::{AssertSqlSafe, Executor as _};

use crate::error::{DbError, Result};
use crate::tenant::{SchemaName, quote_identifier};
use crate::tx::{BINDING, PlatformTx};

/// The policy's name on every tenant table.
pub const POLICY: &str = "tenant_isolation";

/// The setting the reach policies read: the node a [`crate::TenantTx`] is bound to (kn-dev spec
/// p9/03 R1). Set in the same message as [`crate::tx`]'s tenant binding.
pub const ORG_NODE_SETTING: &str = "app.current_org_node";

/// The setting `org_assignment`'s bound-user policy branch reads (kn-dev spec p9/07 R14): the
/// user of a binding below the root ([`crate::NodeBinding::node_of_user`]). Unset otherwise.
pub const USER_SETTING: &str = "app.current_user_id";

/// The setting `org_assignment`'s bound-assignment policy branch reads (kn-dev spec p9/06 R1,
/// R3): the assignment a binding below the root acts through ([`crate::NodeBinding::assigned`]).
/// Work at a node acts through an assignment that may sit above it, and its hops read that one
/// row (R3's check, R11's writer binding). Unset otherwise.
pub const ASSIGNMENT_SETTING: &str = "app.current_org_assignment";

/// The NOLOGIN, NOBYPASSRLS role a root binding takes with `SET LOCAL ROLE` (kn-dev spec p9/03
/// R3, R5; spike 00 C10). It holds the app role's grants and is not a member of it, so the reach
/// policies, which are `TO` the app role, do not apply to it; its own two write checks do.
pub const ROOT_ROLE: &str = "kn_org_root";

/// The system column of every tree-scoped table (kn-dev spec p9/03 R15).
pub const ORG_NODE_COLUMN: &str = "org_node_id";

/// The closure table every reach text reads (kn-dev spec p9/01).
pub const CLOSURE_TABLE: &str = "public.org_node_closure";

/// `<tenant>`: the bound tenant, read once per statement (spec p9/01 C6).
pub fn tenant_setting() -> String {
    format!("(SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('{BINDING}', true), '')::uuid))")
}

/// `<node>`: the bound node, read once per statement. Empty matches no row; text that is not a
/// UUID fails the statement (kn-dev spec p9/03 R1).
pub fn node_setting() -> String {
    format!("(SELECT {})", node_value())
}

/// Keep the stable node setting visible to the planner when choosing between a
/// point probe and a hashed reach. The executor still reads the current binding.
fn node_value() -> String {
    format!("NULLIF(current_setting('{ORG_NODE_SETTING}', true), '')::uuid")
}

/// A collection's tree settings (kn-dev spec p9/03 R13, R14), as the database sees them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TreeScope {
    /// Rows belong to nodes: a binding reaches its subtree; with `up`, also reads its ancestors'
    /// rows, read only (`treeReads: down-and-up`).
    Node {
        /// `treeReads: down-and-up`.
        up: bool,
    },
    /// Shared reference data: every binding reads it, only a root binding writes it, and every
    /// row sits at the root (`ck_<t>_root`).
    Tenant,
}

impl TreeScope {
    /// Every scope, in a fixed order (catalog reads compare against each).
    pub const ALL: [TreeScope; 3] = [
        TreeScope::Node { up: false },
        TreeScope::Node { up: true },
        TreeScope::Tenant,
    ];
}

/// The command a policy applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyCommand {
    /// `FOR ALL`.
    All,
    /// `FOR INSERT`.
    Insert,
    /// `FOR UPDATE`.
    Update,
    /// `FOR DELETE`.
    Delete,
}

impl PolicyCommand {
    /// The SQL keyword.
    pub fn sql(self) -> &'static str {
        match self {
            PolicyCommand::All => "ALL",
            PolicyCommand::Insert => "INSERT",
            PolicyCommand::Update => "UPDATE",
            PolicyCommand::Delete => "DELETE",
        }
    }

    /// `pg_policy.polcmd`.
    pub fn polcmd(self) -> &'static str {
        match self {
            PolicyCommand::All => "*",
            PolicyCommand::Insert => "a",
            PolicyCommand::Update => "w",
            PolicyCommand::Delete => "d",
        }
    }
}

/// Whom a tree policy applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyRole {
    /// The application role: the `session_user` of the session that creates the policy, the
    /// name the default privileges grant to (spec p1/02; kn-dev spec p9/03 R12a).
    App,
    /// [`ROOT_ROLE`].
    Root,
}

impl PolicyRole {
    /// The role specification in `CREATE POLICY … TO`.
    pub fn sql(self) -> &'static str {
        match self {
            PolicyRole::App => "SESSION_USER",
            PolicyRole::Root => ROOT_ROLE,
        }
    }
}

/// One restrictive tree policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDef {
    /// Its name.
    pub name: &'static str,
    /// Its command.
    pub command: PolicyCommand,
    /// Its role.
    pub to: PolicyRole,
    /// `USING`.
    pub using: Option<String>,
    /// `WITH CHECK`.
    pub check: Option<String>,
}

impl PolicyDef {
    /// `CREATE POLICY <name> ON <table> AS RESTRICTIVE FOR <command> TO <role> [USING (…)] [WITH CHECK (…)]`.
    pub fn create(&self, qualified_table: &str) -> String {
        let mut sql = format!(
            "CREATE POLICY {} ON {qualified_table} AS RESTRICTIVE FOR {} TO {}",
            self.name,
            self.command.sql(),
            self.to.sql()
        );
        if let Some(using) = &self.using {
            sql.push_str(&format!(" USING ({using})"));
        }
        if let Some(check) = &self.check {
            sql.push_str(&format!(" WITH CHECK ({check})"));
        }
        sql
    }
}

/// The reach policies' names (kn-dev spec p9/03 R7–R10): every policy a tree set can hold.
pub const TREE_POLICY_NAMES: [&str; 8] = [
    "org_node_reach",
    "org_node_reach_update",
    "org_node_reach_delete",
    "org_node_root_insert",
    "org_node_root_update",
    "org_node_tenant_insert",
    "org_node_tenant_update",
    "org_node_tenant_delete",
];

/// The `root-write` policies' names (kn-dev spec p9/05 R26), in name order: a system
/// collection's table that every binding reads and only a root binding writes, but for its
/// personal rows.
pub const ROOT_WRITE_POLICY_NAMES: [&str; 3] = [
    "org_root_write_delete",
    "org_root_write_insert",
    "org_root_write_update",
];

/// A `root-write` table's three restrictive policies on the application role (kn-dev spec p9/05
/// R26): a binding below the root (the application role; a root binding runs as [`ROOT_ROLE`])
/// inserts, updates and deletes only rows whose `personal` column is set, and none when the
/// collection has no personal field. Reads are not restricted.
pub fn root_write_policies(personal: Option<&str>) -> Vec<PolicyDef> {
    let rule = root_write_rule(personal);
    vec![
        PolicyDef {
            name: "org_root_write_insert",
            command: PolicyCommand::Insert,
            to: PolicyRole::App,
            using: None,
            check: Some(rule.clone()),
        },
        PolicyDef {
            name: "org_root_write_update",
            command: PolicyCommand::Update,
            to: PolicyRole::App,
            using: Some(rule.clone()),
            check: Some(rule.clone()),
        },
        PolicyDef {
            name: "org_root_write_delete",
            command: PolicyCommand::Delete,
            to: PolicyRole::App,
            using: Some(rule),
            check: None,
        },
    ]
}

/// The `root-write` policies' one expression, as Postgres deparses it: `(<personal> IS NOT
/// NULL)`, or `false` with no personal column. `personal` is a column name (snake_case).
pub fn root_write_rule(personal: Option<&str>) -> String {
    personal.map_or_else(|| "false".to_owned(), |column| format!("({column} IS NOT NULL)"))
}

/// E2 (spike 00): `<column> IN (SELECT c.descendant_id FROM public.org_node_closure c WHERE
/// c.tenant_id = <tenant> AND c.ancestor_id = <node>)`; with `up`, `OR` the node's ancestors.
/// `column`, `tenant` and `node` are SQL text: the policy passes the settings, kn-core's app
/// predicate a qualified column and two parameters.
pub fn reach_expression(column: &str, tenant: &str, node: &str, up: bool) -> String {
    let down = format!(
        "{column} IN (SELECT c.descendant_id FROM {CLOSURE_TABLE} c WHERE c.tenant_id = {tenant} AND c.ancestor_id = {node})"
    );
    if up {
        format!(
            "({down} OR {column} IN (SELECT c.ancestor_id FROM {CLOSURE_TABLE} c WHERE c.tenant_id = {tenant} AND c.descendant_id = {node}))"
        )
    } else {
        down
    }
}

/// E1 (spike 00 C7): `EXISTS (SELECT 1 FROM public.org_node_closure c WHERE c.tenant_id =
/// <tenant> AND c.ancestor_id = <node> AND c.descendant_id = <column>)`, one probe of the
/// closure's primary key; with `up`, `OR` the ancestor probe. The write check, and kn-core's
/// by-id predicate (kn-dev spec p9/03 C5).
pub fn point_probe(column: &str, tenant: &str, node: &str, up: bool) -> String {
    let down = format!(
        "EXISTS (SELECT 1 FROM {CLOSURE_TABLE} c WHERE c.tenant_id = {tenant} AND c.ancestor_id = {node} AND c.descendant_id = {column})"
    );
    if up {
        format!(
            "({down} OR EXISTS (SELECT 1 FROM {CLOSURE_TABLE} c WHERE c.tenant_id = {tenant} AND c.ancestor_id = {column} AND c.descendant_id = {node}))"
        )
    } else {
        down
    }
}

/// The table of an assignment's extra nodes (kn-dev spec p10/10 R10).
pub const ASSIGNMENT_NODE_TABLE: &str = "public.org_assignment_node";

/// The extra branch of a reach (kn-dev spec p10/10 R12, R14): `<column> IN (SELECT c.descendant_id
/// FROM public.org_node_closure c JOIN public.org_assignment_node x ON … WHERE c.tenant_id =
/// <tenant> AND x.assignment_id = <assignment> [AND x.access = 'write'] AND (x.expires_at IS NULL
/// OR x.expires_at > now()) AND NOT EXISTS (<the extra node or an ancestor is suspended>))`: the
/// subtrees of the live extra nodes of the bound assignment, with `write` only those that
/// grant write. `column`, `tenant` and `assignment` are SQL text, as in [`reach_expression`]; an
/// unset assignment (`NULL`) matches no row.
pub fn extras_expression(column: &str, tenant: &str, assignment: &str, write: bool) -> String {
    format!("{column} IN ({})", extras_subquery(tenant, assignment, write))
}

/// The subquery of [`extras_expression`]: the node ids the live extra nodes of `assignment` reach.
/// kn-core's reach read ([`kn-dev spec p10/10`] R15) selects the same text with parameters.
pub fn extras_subquery(tenant: &str, assignment: &str, write: bool) -> String {
    let access = if write { " AND x.access = 'write'" } else { "" };
    format!(
        "SELECT c.descendant_id FROM {CLOSURE_TABLE} c JOIN {ASSIGNMENT_NODE_TABLE} x \
         ON x.tenant_id = c.tenant_id AND x.node_id = c.ancestor_id \
         WHERE c.tenant_id = {tenant} AND x.assignment_id = {assignment}{access} \
         AND (x.expires_at IS NULL OR x.expires_at > now()) \
         AND NOT EXISTS (SELECT 1 FROM {CLOSURE_TABLE} k JOIN public.org_node s \
         ON s.tenant_id = k.tenant_id AND s.id = k.ancestor_id \
         WHERE k.tenant_id = c.tenant_id AND k.descendant_id = x.node_id AND s.status = 'SUSPENDED')"
    )
}

/// The policy set of `scope` (kn-dev spec p9/03 R7–R10, R11): every tree-scoped table carries
/// exactly one, beside `tenant_isolation`. A [`TreeScope::Tenant`] table also carries the
/// constraint `ck_<t>_root` ([`root_check`]), which is not a policy.
pub fn tree_policies(scope: TreeScope) -> Vec<PolicyDef> {
    let (tenant, node, assignment) = (tenant_setting(), node_setting(), assignment_setting());
    let e1 = point_probe(ORG_NODE_COLUMN, &tenant, &node, false);
    let e2 = reach_expression(ORG_NODE_COLUMN, &tenant, &node, false);
    // The node value is stable within a statement. Exposing it to PostgreSQL's planner
    // lets by-id reads and updates use a closure index probe rather than hashing the
    // entire subtree. Larger reads can still use a hashed subplan.
    let own = point_probe(ORG_NODE_COLUMN, &tenant, &node_value(), false);
    // Kn-dev spec p10/10 R14: the bound assignment's extra nodes widen the reach, read for a
    // `read` or `write` row, written for a `write` row only.
    let read_extras = extras_expression(ORG_NODE_COLUMN, &tenant, &assignment, false);
    let write_extras = extras_expression(ORG_NODE_COLUMN, &tenant, &assignment, true);
    let node_set = |down: String| {
        let mut set = vec![
            PolicyDef {
                name: "org_node_reach",
                command: PolicyCommand::All,
                to: PolicyRole::App,
                using: Some(format!("({down} OR {read_extras})")),
                check: Some(format!("({e1} OR {write_extras})")),
            },
            PolicyDef {
                name: "org_node_reach_update",
                command: PolicyCommand::Update,
                to: PolicyRole::App,
                using: Some(format!("({own} OR {write_extras})")),
                check: None,
            },
            PolicyDef {
                name: "org_node_reach_delete",
                command: PolicyCommand::Delete,
                to: PolicyRole::App,
                using: Some(format!("({e2} OR {write_extras})")),
                check: None,
            },
        ];
        set.extend(root_only_writes());
        set
    };
    match scope {
        TreeScope::Node { up: false } => node_set(own.clone()),
        TreeScope::Node { up: true } => node_set(point_probe(ORG_NODE_COLUMN, &tenant, &node_value(), true)),
        TreeScope::Tenant => vec![
            PolicyDef {
                name: "org_node_tenant_insert",
                command: PolicyCommand::Insert,
                to: PolicyRole::App,
                using: None,
                check: Some("false".into()),
            },
            PolicyDef {
                name: "org_node_tenant_update",
                command: PolicyCommand::Update,
                to: PolicyRole::App,
                using: Some("false".into()),
                check: None,
            },
            PolicyDef {
                name: "org_node_tenant_delete",
                command: PolicyCommand::Delete,
                to: PolicyRole::App,
                using: Some("false".into()),
                check: None,
            },
        ],
    }
}

/// The column of a table's bound-user branch (kn-dev spec p9/07 R14): `org_assignment.user_id`.
pub const BOUND_USER_COLUMN: &str = "user_id";

/// The column of a table's bound-assignment branch (kn-dev spec p9/06 R3): `org_assignment.id`.
pub const BOUND_ASSIGNMENT_COLUMN: &str = "id";

/// The column of a table's shared branch (kn-dev spec p9/07 R14): `org_assignment.service_principal`,
/// true on a service principal's root assignment (kn-core keeps it by trigger from the profile).
/// A module's or a connected app's principal runs in the write's own transaction at the caller's
/// binding (spec p9/03 R33), so its one assignment is read at every node; it is never written there.
pub const SHARED_ROW_COLUMN: &str = "service_principal";

/// `<user>`: the binding's user ([`USER_SETTING`]), read once per statement; unset matches no row.
pub fn user_setting() -> String {
    format!("(SELECT NULLIF(current_setting('{USER_SETTING}', true), '')::uuid)")
}

/// `<assignment>`: the binding's assignment ([`ASSIGNMENT_SETTING`]), read once per statement;
/// unset matches no row.
pub fn assignment_setting() -> String {
    format!("(SELECT NULLIF(current_setting('{ASSIGNMENT_SETTING}', true), '')::uuid)")
}

/// The bound-user tree set (kn-dev spec p9/07 R14): `org_assignment`'s, a [`TreeScope::Node`]
/// `down` set whose `org_node_reach` also reads the bound user's own rows at every node
/// (`<reach> OR user_id = <user>`), the binding's own assignment (`OR id = <assignment>`,
/// kn-dev spec p9/06 R3: a hop of work acting through an assignment above its node) and the
/// shared rows ([`SHARED_ROW_COLUMN`]), while every write
/// keeps the reach: an update and a delete need
/// the row in reach (`org_node_reach_update`, `org_node_reach_delete`), an insert and an update's
/// new row the point probe. A root binding takes [`ROOT_ROLE`] and the two root write checks.
pub fn bound_user_tree_policies() -> Vec<PolicyDef> {
    let (tenant, node) = (tenant_setting(), node_setting());
    let e1 = point_probe(ORG_NODE_COLUMN, &tenant, &node, false);
    let e2 = reach_expression(ORG_NODE_COLUMN, &tenant, &node, false);
    let mut set = vec![
        PolicyDef {
            name: "org_node_reach",
            command: PolicyCommand::All,
            to: PolicyRole::App,
            using: Some(format!(
                "({e2} OR {BOUND_USER_COLUMN} = {} OR {BOUND_ASSIGNMENT_COLUMN} = {} OR {SHARED_ROW_COLUMN})",
                user_setting(),
                assignment_setting()
            )),
            check: Some(e1.clone()),
        },
        PolicyDef {
            name: "org_node_reach_update",
            command: PolicyCommand::Update,
            to: PolicyRole::App,
            using: Some(e2.clone()),
            check: None,
        },
        PolicyDef {
            name: "org_node_reach_delete",
            command: PolicyCommand::Delete,
            to: PolicyRole::App,
            using: Some(e2),
            check: None,
        },
    ];
    set.extend(
        tree_policies(TreeScope::Node { up: false })
            .into_iter()
            .filter(|p| p.to == PolicyRole::Root),
    );
    set
}

/// The column of `org_assignment_node`'s bound-assignment branch (kn-dev spec p10/10 R14).
pub const BOUND_EXTRA_COLUMN: &str = "assignment_id";

/// `org_assignment_node`'s tree set (kn-dev spec p10/10 R14): a [`TreeScope::Node`] `down` set
/// whose `org_node_reach` also reads the rows of the binding's own assignment wherever they sit
/// (`<reach> OR assignment_id = <assignment>`, as `org_assignment` reads its own row), while
/// every write keeps the reach. It has no extras branch: the table is what the extras branch of
/// every other table reads, so a branch on itself would recurse.
pub fn assignment_node_tree_policies() -> Vec<PolicyDef> {
    let (tenant, node) = (tenant_setting(), node_setting());
    let e1 = point_probe(ORG_NODE_COLUMN, &tenant, &node, false);
    let e2 = reach_expression(ORG_NODE_COLUMN, &tenant, &node, false);
    let mut set = vec![
        PolicyDef {
            name: "org_node_reach",
            command: PolicyCommand::All,
            to: PolicyRole::App,
            using: Some(format!("({e2} OR {BOUND_EXTRA_COLUMN} = {})", assignment_setting())),
            check: Some(e1),
        },
        PolicyDef {
            name: "org_node_reach_update",
            command: PolicyCommand::Update,
            to: PolicyRole::App,
            using: Some(e2.clone()),
            check: None,
        },
        PolicyDef {
            name: "org_node_reach_delete",
            command: PolicyCommand::Delete,
            to: PolicyRole::App,
            using: Some(e2),
            check: None,
        },
    ];
    set.extend(root_only_writes());
    set
}

/// The two root write checks every node set ends with.
fn root_only_writes() -> Vec<PolicyDef> {
    let (tenant, node) = (tenant_setting(), node_setting());
    let e1 = point_probe(ORG_NODE_COLUMN, &tenant, &node, false);
    vec![
        PolicyDef {
            name: "org_node_root_insert",
            command: PolicyCommand::Insert,
            to: PolicyRole::Root,
            using: None,
            check: Some(e1.clone()),
        },
        PolicyDef {
            name: "org_node_root_update",
            command: PolicyCommand::Update,
            to: PolicyRole::Root,
            using: Some("true".into()),
            check: Some(e1),
        },
    ]
}

/// One tree policy as the catalog holds it: name, `polcmd`, role names, and `USING` and `WITH
/// CHECK` as `pg_get_expr` deparses them.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PolicyForm {
    /// The name.
    pub name: String,
    /// `pg_policy.polcmd`.
    pub command: String,
    /// Whether it is restrictive.
    pub restrictive: bool,
    /// The role names, sorted.
    pub roles: Vec<String>,
    /// `USING`, deparsed.
    pub using: Option<String>,
    /// `WITH CHECK`, deparsed.
    pub check: Option<String>,
}

/// The catalog's `SELECT` of a relation's tree policies, `$1` the relation's oid: name, command,
/// restrictive, role names, `USING`, `WITH CHECK`. The deparser qualifies the correlated
/// `org_node_id` with the relation's name; it is dropped, so two tables' sets compare equal.
pub(crate) const TREE_POLICY_QUERY: &str = "SELECT p.polname::text, p.polcmd::text, NOT p.polpermissive, \
     ARRAY(SELECT CASE WHEN r = 0 THEN 'public' ELSE pg_get_userbyid(r)::text END FROM unnest(p.polroles) r ORDER BY 1), \
     replace(replace(replace(replace(pg_get_expr(p.polqual, p.polrelid), quote_ident(c.relname) || '.org_node_id', 'org_node_id'), quote_ident(c.relname) || '.user_id', 'user_id'), quote_ident(c.relname) || '.service_principal', 'service_principal'), quote_ident(c.relname) || '.assignment_id', 'assignment_id'), \
     replace(replace(replace(replace(pg_get_expr(p.polwithcheck, p.polrelid), quote_ident(c.relname) || '.org_node_id', 'org_node_id'), quote_ident(c.relname) || '.user_id', 'user_id'), quote_ident(c.relname) || '.service_principal', 'service_principal'), quote_ident(c.relname) || '.assignment_id', 'assignment_id') \
     FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid \
     WHERE p.polrelid = $1::oid AND p.polname = ANY($2) ORDER BY p.polname";

/// One row of [`TREE_POLICY_QUERY`].
type PolicyRow = (String, String, bool, Vec<String>, Option<String>, Option<String>);

/// Reads the tree policies of the relation `oid`.
pub(crate) async fn read_tree_policies(
    conn: &mut sqlx::PgConnection,
    oid: u32,
) -> std::result::Result<Vec<PolicyForm>, sqlx::Error> {
    read_policies(conn, oid, &TREE_POLICY_NAMES).await
}

/// Reads the policies of the relation `oid` that `names` names (kn-dev spec p9/05 R26: the
/// `root-write` set).
pub(crate) async fn read_policies(
    conn: &mut sqlx::PgConnection,
    oid: u32,
    names: &[&str],
) -> std::result::Result<Vec<PolicyForm>, sqlx::Error> {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    let rows: Vec<PolicyRow> = sqlx::query_as(TREE_POLICY_QUERY)
        .bind(i64::from(oid))
        .bind(&names)
        .fetch_all(&mut *conn)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(name, command, restrictive, roles, using, check)| PolicyForm {
            name,
            command,
            restrictive,
            roles,
            using,
            check,
        })
        .collect())
}

/// Each [`TreeScope`]'s policy set as this server deparses it, for this session's app role:
/// written on scratch temp tables inside a savepoint that is rolled back (the form
/// [`crate::ddl::contract_policy`] uses for `tenant_isolation`). Empty when the probe cannot run
/// (no `kn_org_root`, no closure table): every tree-scoped table then fails the comparison.
pub(crate) async fn tree_policy_forms(
    conn: &mut sqlx::PgConnection,
) -> std::result::Result<Vec<(TreeScope, Vec<PolicyForm>)>, sqlx::Error> {
    conn.execute("SAVEPOINT kn_tree_probe").await?;
    let mut forms = Vec::new();
    // Kn-dev spec p9/07 R14: the bound-user set is a `node` (`down`) set too.
    let sets = TreeScope::ALL
        .into_iter()
        .map(|scope| (scope, tree_policies(scope)))
        .chain([
            (TreeScope::Node { up: false }, bound_user_tree_policies()),
            (TreeScope::Node { up: false }, assignment_node_tree_policies()),
        ]);
    for (i, (scope, set)) in sets.enumerate() {
        let table = format!("pg_temp.kn_tree_probe_{i}");
        let mut sql = format!(
            "CREATE TEMP TABLE kn_tree_probe_{i} (tenant_id uuid, org_node_id uuid, {BOUND_USER_COLUMN} uuid, {BOUND_ASSIGNMENT_COLUMN} uuid, {BOUND_EXTRA_COLUMN} uuid, {SHARED_ROW_COLUMN} boolean) ON COMMIT DROP"
        );
        for policy in set {
            sql.push_str("; ");
            sql.push_str(&policy.create(&table));
        }
        if conn.execute(AssertSqlSafe(sql)).await.is_err() {
            forms.clear();
            break;
        }
        let oid: i64 = sqlx::query_scalar("SELECT $1::regclass::oid::bigint")
            .bind(&table)
            .fetch_one(&mut *conn)
            .await?;
        let oid = u32::try_from(oid).unwrap_or_default();
        forms.push((scope, read_tree_policies(conn, oid).await?));
    }
    conn.execute("ROLLBACK TO SAVEPOINT kn_tree_probe; RELEASE SAVEPOINT kn_tree_probe")
        .await?;
    Ok(forms)
}

/// The scope whose set `found` is exactly, if any. A table with no tree policy answers `None`
/// too: [`tree_scope_of`] tells the two apart by `found.is_empty()`.
pub(crate) fn tree_scope_of(found: &[PolicyForm], forms: &[(TreeScope, Vec<PolicyForm>)]) -> Option<TreeScope> {
    forms
        .iter()
        .find(|(_, set)| set.as_slice() == found)
        .map(|(scope, _)| *scope)
}

/// `ck_<t>_root`'s expression on a [`TreeScope::Tenant`] table of `tenant`: every row at the root,
/// whose id is the tenant's (kn-dev spec p9/01 C2; p9/03 R10).
pub fn root_check(tenant: crate::TenantId) -> String {
    // A UUID's text is hex digits and hyphens only.
    format!("{ORG_NODE_COLUMN} = '{}'::uuid", tenant.as_uuid().hyphenated())
}

/// The contract's policy expression on `column`: `tenant_id` on every tenant table, `id` on the
/// `tenant` table itself.
pub fn policy_expression(column: &str) -> String {
    format!(
        "({column} = (SELECT COALESCE(kn_pinned_tenant(), \
         NULLIF(current_setting('{BINDING}', true), '')::uuid)))"
    )
}

impl PlatformTx<'_> {
    /// Rewrites, in place, every `tenant_isolation` policy on a `tenant_id` table of `schema` that
    /// is not in the contract form (kn-dev spec p9/01 C6: kn-core's step `rewrite-tenant-isolation`,
    /// one tenant data schema per transaction). A policy already in the form is left alone, so a
    /// repeat rewrites nothing. Answers the tables rewritten, in name order.
    pub async fn rewrite_tenant_isolation(&mut self, schema: &SchemaName) -> Result<Vec<String>> {
        let conn = self.raw();
        let contract = crate::ddl::contract_policy(conn)
            .await?
            .ok_or(DbError::Config("kn_pinned_tenant() is missing".into()))?;
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_policy p \
             JOIN pg_class c ON c.oid = p.polrelid \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND p.polname = $2 \
               AND EXISTS (SELECT 1 FROM pg_attribute a \
                           WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped) \
               AND (pg_get_expr(p.polqual, p.polrelid) IS DISTINCT FROM $3 \
                    OR pg_get_expr(p.polwithcheck, p.polrelid) IS DISTINCT FROM $3) \
             ORDER BY c.relname",
        )
        .bind(schema.as_str())
        .bind(POLICY)
        .bind(&contract)
        .fetch_all(&mut *conn)
        .await?;
        let expression = policy_expression("tenant_id");
        for table in &tables {
            let statement = format!(
                "ALTER POLICY {POLICY} ON {}.{} USING {expression} WITH CHECK {expression}",
                quote_identifier(schema.as_str()),
                quote_identifier(table)
            );
            conn.execute(AssertSqlSafe(statement)).await?;
        }
        Ok(tables)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kn-dev spec p9/03 R7–R10: each scope's set, by name, command and role.
    #[test]
    fn tree_policy_sets() {
        let shape = |scope| {
            tree_policies(scope)
                .into_iter()
                .map(|p| (p.name, p.command, p.to))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            shape(TreeScope::Node { up: false }),
            [
                ("org_node_reach", PolicyCommand::All, PolicyRole::App),
                ("org_node_reach_update", PolicyCommand::Update, PolicyRole::App),
                ("org_node_reach_delete", PolicyCommand::Delete, PolicyRole::App),
                ("org_node_root_insert", PolicyCommand::Insert, PolicyRole::Root),
                ("org_node_root_update", PolicyCommand::Update, PolicyRole::Root),
            ]
        );
        assert_eq!(shape(TreeScope::Node { up: true }).len(), 5);
        assert_eq!(
            shape(TreeScope::Tenant),
            [
                ("org_node_tenant_insert", PolicyCommand::Insert, PolicyRole::App),
                ("org_node_tenant_update", PolicyCommand::Update, PolicyRole::App),
                ("org_node_tenant_delete", PolicyCommand::Delete, PolicyRole::App),
            ]
        );
        for scope in TreeScope::ALL {
            for p in tree_policies(scope) {
                assert!(TREE_POLICY_NAMES.contains(&p.name), "{}", p.name);
            }
        }
        let reach = &tree_policies(TreeScope::Node { up: false })[0];
        let sql = reach.create("\"s\".\"t\"");
        assert!(
            sql.starts_with(
                "CREATE POLICY org_node_reach ON \"s\".\"t\" AS RESTRICTIVE FOR ALL TO SESSION_USER \
                 USING ((EXISTS (SELECT 1 FROM public.org_node_closure c WHERE \
                 c.tenant_id = (SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)) \
                 AND c.ancestor_id = NULLIF(current_setting('app.current_org_node', true), '')::uuid AND c.descendant_id = org_node_id) OR "
            ),
            "{sql}"
        );
    }

    /// Kn-dev spec p10/10 R14: the extra branch reads the bound assignment's live extra nodes, a
    /// write check and the update and delete policies only the `write` ones, and
    /// `org_assignment_node`'s own set has no branch on itself.
    #[test]
    fn extra_branch_policy_text() {
        let read = extras_expression("org_node_id", "$1", "$2", false);
        assert_eq!(
            read,
            "org_node_id IN (SELECT c.descendant_id FROM public.org_node_closure c JOIN public.org_assignment_node x \
             ON x.tenant_id = c.tenant_id AND x.node_id = c.ancestor_id \
             WHERE c.tenant_id = $1 AND x.assignment_id = $2 \
             AND (x.expires_at IS NULL OR x.expires_at > now()) \
             AND NOT EXISTS (SELECT 1 FROM public.org_node_closure k JOIN public.org_node s \
             ON s.tenant_id = k.tenant_id AND s.id = k.ancestor_id \
             WHERE k.tenant_id = c.tenant_id AND k.descendant_id = x.node_id AND s.status = 'SUSPENDED'))"
        );
        let write = extras_expression("org_node_id", "$1", "$2", true);
        assert!(
            write.contains("AND x.assignment_id = $2 AND x.access = 'write' AND"),
            "{write}"
        );
        for scope in [TreeScope::Node { up: false }, TreeScope::Node { up: true }] {
            let set = tree_policies(scope);
            let using = |name: &str| {
                set.iter()
                    .find(|p| p.name == name)
                    .and_then(|p| p.using.clone())
                    .unwrap()
            };
            let check = |name: &str| {
                set.iter()
                    .find(|p| p.name == name)
                    .and_then(|p| p.check.clone())
                    .unwrap()
            };
            assert!(using("org_node_reach").contains("x.assignment_id"));
            assert!(
                !using("org_node_reach").contains("x.access = 'write'"),
                "reads take every extra"
            );
            assert!(
                check("org_node_reach").contains("x.access = 'write'"),
                "writes take write extras only"
            );
            for name in ["org_node_reach_update", "org_node_reach_delete"] {
                assert!(using(name).contains("x.access = 'write'"), "{name}");
            }
        }
        // The tenant set has no extra branch: shared data is read by every binding already.
        assert!(tree_policies(TreeScope::Tenant).iter().all(|p| {
            p.using
                .iter()
                .chain(p.check.iter())
                .all(|text| !text.contains("org_assignment_node"))
        }));
        // The table the branch reads has none on itself.
        assert!(assignment_node_tree_policies().iter().all(|p| {
            p.using
                .iter()
                .chain(p.check.iter())
                .all(|text| !text.contains(ASSIGNMENT_NODE_TABLE))
        }));
        let own = assignment_node_tree_policies();
        assert!(
            own[0]
                .using
                .as_deref()
                .unwrap()
                .contains("assignment_id = (SELECT NULLIF(current_setting('app.current_org_assignment'")
        );
    }

    /// Kn-dev spec p9/03 C5: the app predicate's text is the policy's, with parameters.
    #[test]
    fn predicate_and_policy_share_text() {
        let policy = &tree_policies(TreeScope::Node { up: true })[0];
        let own = point_probe(ORG_NODE_COLUMN, &tenant_setting(), &node_value(), true);
        assert!(policy.using.as_deref().unwrap().starts_with(&format!("({own} OR ")));
        let update = &tree_policies(TreeScope::Node { up: true })[1];
        let down = point_probe(ORG_NODE_COLUMN, &tenant_setting(), &node_value(), false);
        assert!(update.using.as_deref().unwrap().starts_with(&format!("({down} OR ")));
        assert!(update.check.is_none(), "the update predicate also checks the new row");
        let predicate = reach_expression("\"t\".\"org_node_id\"", "$1", "$2", false);
        assert_eq!(
            predicate,
            "\"t\".\"org_node_id\" IN (SELECT c.descendant_id FROM public.org_node_closure c WHERE c.tenant_id = $1 AND c.ancestor_id = $2)"
        );
        assert_eq!(
            point_probe("x", "$1", "$2", false),
            "EXISTS (SELECT 1 FROM public.org_node_closure c WHERE c.tenant_id = $1 AND c.ancestor_id = $2 AND c.descendant_id = x)"
        );
    }

    /// Spec p9/01 C6: one init plan, the pinned tenant first, then the binding.
    #[test]
    fn policy_is_one_init_plan() {
        assert_eq!(
            policy_expression("tenant_id"),
            "(tenant_id = (SELECT COALESCE(kn_pinned_tenant(), \
             NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))"
        );
        assert_eq!(
            policy_expression("id"),
            "(id = (SELECT COALESCE(kn_pinned_tenant(), \
             NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)))"
        );
    }
}
