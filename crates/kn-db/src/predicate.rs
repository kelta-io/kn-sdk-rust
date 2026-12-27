use sea_query::{Alias, Expr, ExprTrait as _, IntoIden, TableName, TableRef};
use uuid::Uuid;

use crate::error::Result;
use crate::tenant::{SchemaName, TenantId, check_identifier, quote_identifier};

/// How a table is scoped to a tenant, for [`crate::TenantTx::tenant_predicate`]. There is no
/// shared-rows variant: no tenant table holds rows of another tenant (spec p1/02, C12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableTenancy {
    /// A tenant table: `tenant_id = $t`.
    Tenant,
    /// The `tenant` table itself: `id = $t`.
    SelfScoped,
}

impl TableTenancy {
    /// The column the predicate compares with the bound tenant.
    pub fn column(self) -> &'static str {
        match self {
            TableTenancy::Tenant => "tenant_id",
            TableTenancy::SelfScoped => "id",
        }
    }
}

/// The explicit tenant predicate (R9). Row-level security stays the guarantee; this second,
/// independent filter keeps by-id statements inside the tenant and gives the planner an index
/// condition (spike a §5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Predicate {
    tenancy: TableTenancy,
    tenant: TenantId,
}

impl Predicate {
    pub(crate) fn new(tenant: TenantId, tenancy: TableTenancy) -> Self {
        Self { tenancy, tenant }
    }

    /// The compared column: `tenant_id` or `id`.
    pub fn column(&self) -> &'static str {
        self.tenancy.column()
    }

    /// The value to bind: the bound tenant.
    pub fn value(&self) -> Uuid {
        self.tenant.as_uuid()
    }

    /// For static SQL: `"tenant_id" = $<param>`. Bind [`Predicate::value`] at that position.
    pub fn sql(&self, param: usize) -> String {
        format!("{} = ${param}", quote_identifier(self.column()))
    }

    /// For sea-query: `"tenant_id" = <tenant>` (a bound value).
    pub fn expr(&self) -> Expr {
        Expr::col(Alias::new(self.column())).eq(self.value())
    }

    /// For sea-query, qualified with a table or alias: `"t"."tenant_id" = <tenant>`.
    pub fn expr_on(&self, table: impl IntoIden) -> Expr {
        Expr::col((table.into_iden(), Alias::new(self.column()).into_iden())).eq(self.value())
    }
}

/// The explicit reach predicate of a non-root binding (kn-dev spec p9/03 R21, C5):
/// [`crate::TenantTx::node_predicate`]. Its texts are [`crate::policy::reach_expression`] and
/// [`crate::policy::point_probe`] with the bound tenant and node as parameters, so the app
/// predicate and the policy cannot drift (`policy::tests::predicate_and_policy_share_text`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodePredicate {
    tenant: TenantId,
    node: Uuid,
    assignment: Option<Uuid>,
}

impl NodePredicate {
    pub(crate) fn new(tenant: TenantId, node: Uuid, assignment: Option<Uuid>) -> Self {
        Self {
            tenant,
            node,
            assignment,
        }
    }

    /// The bound assignment, whose extra nodes (kn-dev spec p10/10 R12) widen the reach.
    pub fn assignment(&self) -> Option<Uuid> {
        self.assignment
    }

    /// For sea-query: the extra branch of the reach on `table`'s `org_node_id` (kn-dev spec p10/10
    /// R14, R15), the text [`crate::policy::extras_expression`] gives the policy, with `write`
    /// only the rows that grant write. `None` when the binding names no assignment: it has no
    /// extras.
    pub fn extras_on(&self, table: Option<&str>, write: bool) -> Option<Expr> {
        let assignment = self.assignment?;
        Some(Expr::cust_with_values(
            crate::policy::extras_expression(&Self::column(table), "$1", "$2", write),
            [self.tenant(), assignment],
        ))
    }

    /// [`NodePredicate::extras_on`] for a reach a caller holds as plain ids (`core_query`'s
    /// `Reach::Subtree`, kn-dev spec p10/10 R15).
    pub fn extras_for(tenant: Uuid, assignment: Uuid, table: Option<&str>, write: bool) -> Expr {
        Expr::cust_with_values(
            crate::policy::extras_expression(&Self::column(table), "$1", "$2", write),
            [tenant, assignment],
        )
    }

    /// The bound tenant.
    pub fn tenant(&self) -> Uuid {
        self.tenant.as_uuid()
    }

    /// The bound node.
    pub fn node(&self) -> Uuid {
        self.node
    }

    fn column(table: Option<&str>) -> String {
        let column = quote_identifier(crate::policy::ORG_NODE_COLUMN);
        match table {
            Some(table) => format!("{}.{column}", quote_identifier(table)),
            None => column,
        }
    }

    /// For sea-query: E2 on `table`'s (alias's) `org_node_id`, with `up` the ancestors too (the
    /// subquery form, A1: lists above K and every statement that reads many rows).
    pub fn subquery_on(&self, table: Option<&str>, up: bool) -> Expr {
        Expr::cust_with_values(
            crate::policy::reach_expression(&Self::column(table), "$1", "$2", up),
            [self.tenant(), self.node],
        )
    }

    /// For sea-query: E1 on `table`'s `org_node_id`, one closure probe per row (C5: by-id
    /// statements, the pipeline's point reads).
    pub fn probe_on(&self, table: Option<&str>, up: bool) -> Expr {
        Expr::cust_with_values(
            crate::policy::point_probe(&Self::column(table), "$1", "$2", up),
            [self.tenant(), self.node],
        )
    }

    /// For static SQL: E1 on `column` (a quoted, qualified column), with the tenant at `$<first>`
    /// and the node at `$<first + 1>`. Bind [`NodePredicate::tenant`] and [`NodePredicate::node`].
    pub fn probe_sql(&self, column: &str, first: usize, up: bool) -> String {
        crate::policy::point_probe(column, &format!("${first}"), &format!("${}", first + 1), up)
    }
}

/// A table in a tenant's data schema (user collections, slice 07). Only a
/// [`crate::TenantTx`] makes one ([`crate::TenantTx::user_table`]), so a user table always
/// carries its tenant's schema and never falls back to `public` (C7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserTable {
    schema: SchemaName,
    table: String,
}

impl UserTable {
    pub(crate) fn new(schema: &SchemaName, table: &str) -> Result<Self> {
        // Collection table names may be kebab-case, as today's are.
        check_identifier("table", table, &['-'])?;
        Ok(Self {
            schema: schema.clone(),
            table: table.to_owned(),
        })
    }

    /// The schema.
    pub fn schema(&self) -> &SchemaName {
        &self.schema
    }

    /// The table name within the schema.
    pub fn table(&self) -> &str {
        &self.table
    }

    /// `"schema"."table"`, for SQL text.
    pub fn quoted(&self) -> String {
        format!("{}.{}", self.schema.quoted(), quote_identifier(&self.table))
    }

    /// The sea-query table reference.
    pub fn table_ref(&self) -> TableRef {
        let schema = sea_query::SchemaName(None, Alias::new(self.schema.as_str()).into_iden());
        TableRef::Table(TableName(Some(schema), Alias::new(&self.table).into_iden()), None)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use sea_query::{PostgresQueryBuilder, Query};

    use super::*;

    #[test]
    fn node_predicate_renders_the_policy_text() {
        let tenant = TenantId::parse("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").unwrap();
        let node = Uuid::parse_str("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d7").unwrap();
        let p = NodePredicate::new(tenant, node, None);
        let (sql, values) = Query::select()
            .column(Alias::new("id"))
            .from_as(Alias::new("item"), Alias::new("t"))
            .and_where(Expr::col(Alias::new("id")).eq(Uuid::nil()))
            .and_where(p.subquery_on(Some("t"), false))
            .build(PostgresQueryBuilder);
        assert_eq!(
            sql,
            r#"SELECT "id" FROM "item" AS "t" WHERE "id" = $1 AND ("t"."org_node_id" IN (SELECT c.descendant_id FROM public.org_node_closure c WHERE c.tenant_id = $2 AND c.ancestor_id = $3))"#
        );
        assert_eq!(values.0.len(), 3);
        assert_eq!(values.0[1], sea_query::Value::Uuid(Some(tenant.as_uuid())));
        assert_eq!(values.0[2], sea_query::Value::Uuid(Some(node)));
        let (sql, values) = Query::select()
            .column(Alias::new("id"))
            .from(Alias::new("item"))
            .and_where(p.probe_on(None, true))
            .build(PostgresQueryBuilder);
        assert!(sql.contains(r#"c.descendant_id = "org_node_id")"#), "{sql}");
        // sea-query binds a repeated parameter once per use.
        assert!(
            sql.contains(r#"c.ancestor_id = "org_node_id" AND c.descendant_id = $4"#),
            "{sql}"
        );
        assert_eq!(values.0[3], sea_query::Value::Uuid(Some(node)));
        assert_eq!(
            p.probe_sql(r#""r"."org_node_id""#, 3, false),
            r#"EXISTS (SELECT 1 FROM public.org_node_closure c WHERE c.tenant_id = $3 AND c.ancestor_id = $4 AND c.descendant_id = "r"."org_node_id")"#
        );
    }

    #[test]
    fn tenant_predicate_shapes() {
        let tenant = TenantId::parse("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").unwrap();

        let p = Predicate::new(tenant, TableTenancy::Tenant);
        assert_eq!(p.sql(1), r#""tenant_id" = $1"#);
        assert_eq!(p.value(), tenant.as_uuid());
        let (sql, values) = Query::select()
            .column(Alias::new("name"))
            .from(Alias::new("item"))
            .and_where(p.expr())
            .and_where(Expr::col(Alias::new("id")).eq(Uuid::nil()))
            .build(PostgresQueryBuilder);
        assert_eq!(sql, r#"SELECT "name" FROM "item" WHERE "tenant_id" = $1 AND "id" = $2"#);
        assert_eq!(values.0.len(), 2);
        assert_eq!(values.0[0], sea_query::Value::Uuid(Some(tenant.as_uuid())));
        let (sql, _) = Query::select()
            .column((Alias::new("i"), Alias::new("name")))
            .from_as(Alias::new("item"), Alias::new("i"))
            .and_where(p.expr_on(Alias::new("i")))
            .build(PostgresQueryBuilder);
        assert_eq!(
            sql,
            r#"SELECT "i"."name" FROM "item" AS "i" WHERE "i"."tenant_id" = $1"#
        );

        let p = Predicate::new(tenant, TableTenancy::SelfScoped);
        assert_eq!(p.sql(3), r#""id" = $3"#);
        let (sql, _) = Query::select()
            .column(Alias::new("slug"))
            .from(Alias::new("tenant"))
            .and_where(p.expr())
            .build(PostgresQueryBuilder);
        assert_eq!(sql, r#"SELECT "slug" FROM "tenant" WHERE "id" = $1"#);
    }

    #[test]
    fn user_table_is_qualified_with_the_tenant_schema() {
        let schema = SchemaName::parse("t_0192f1a2b3c4").unwrap();
        let table = UserTable::new(&schema, "program-translations").unwrap();
        assert_eq!(table.quoted(), r#""t_0192f1a2b3c4"."program-translations""#);
        let (sql, _) = Query::select()
            .column(Alias::new("id"))
            .from(table.table_ref())
            .build(PostgresQueryBuilder);
        assert_eq!(sql, r#"SELECT "id" FROM "t_0192f1a2b3c4"."program-translations""#);
        assert!(UserTable::new(&schema, "orders\"; DROP TABLE x; --").is_err());
        assert!(UserTable::new(&schema, "").is_err());
    }
}
