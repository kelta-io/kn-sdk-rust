//! Published analytics schemas (kn-dev spec p10/17): the names, the closed view shapes and the
//! statements the DDL session renders for them.
//!
//! A published schema holds **views only**, owned by `kn_platform`, each over one table of the
//! tenant's data schema with the tenant id baked in as a literal (R13), never a session
//! variable. `kn-db` renders every statement from the closed shapes below: a column is a physical
//! column of the base table under one of a closed list of redactions (R8), the one free part is
//! a row filter that core renders from the record query grammar with sea-query, which
//! [`check_filter`] still refuses to let break out of its parentheses. A role gets `USAGE` on a
//! schema and `SELECT` on its views and nothing else (R21, R24).

use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::ddl::{ColumnType, names};
use crate::error::{DbError, Result};
use crate::tenant::{PG_IDENT_MAX_LEN, SchemaName, TenantId, check_identifier, quote_identifier};
use crate::tx::PLATFORM_ROLE;

/// The read-only role a replication login is granted (spec p10/17 R21). Provisioned outside
/// migrations, like `kn_org_root`.
pub const ANALYTICS_READER_ROLE: &str = "kn_analytics_reader";

/// Every published schema starts with this (R12).
pub const SCHEMA_PREFIX: &str = "an_";

/// The function a `hash` redaction calls (R10): `SECURITY DEFINER`, owned by `kn_platform`,
/// `EXECUTE` revoked from `PUBLIC`.
pub const HASH_FUNCTION: &str = "public.kn_analytics_hash";

/// The change-tracking columns every data view ends with (R15).
pub const DELETED_COLUMN: &str = "_deleted";
/// See [`DELETED_COLUMN`].
pub const CHANGE_KIND_COLUMN: &str = "_change_kind";

/// The `C`, `U` and `D` values of `_change_kind` (R15).
pub const CHANGE_KINDS: [&str; 3] = ["C", "U", "D"];

/// The three meta views every published schema holds (R18, R19, R33).
pub const META_VIEWS: [&str; 3] = ["_meta", "_columns", "_schema_changes"];

/// A validated published-schema name: `an_…`, a Postgres identifier, never `public`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AnalyticsSchema(String);

impl AnalyticsSchema {
    /// Checks and wraps a schema name read from the catalog or computed by [`schema_name`].
    pub fn parse(value: &str) -> Result<Self> {
        check_identifier("analytics schema", value, &[])?;
        if !value.starts_with(SCHEMA_PREFIX) || value.chars().any(|c| c.is_ascii_uppercase()) {
            return Err(DbError::InvalidName {
                kind: "analytics schema",
                reason: "must be lower case and start with an_",
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The double-quoted identifier.
    pub fn quoted(&self) -> String {
        quote_identifier(&self.0)
    }
}

/// The published schema of (tenant, declaration, version, node-scoped grant) (R12):
/// `an_<slug part>__<name>_v<version>` and, for a node-scoped grant, `__n<8 hex of the node>`,
/// bounded to 63 bytes by [`names::bounded`] (the same function every bounded name uses). The
/// slug part is the data schema without its `t_`. Computed here, never parsed.
pub fn schema_name(
    data_schema: &SchemaName,
    declaration: &str,
    version: u32,
    node: Option<Uuid>,
) -> Result<AnalyticsSchema> {
    check_declaration(declaration)?;
    if version == 0 {
        return Err(DbError::InvalidName {
            kind: "analytics version",
            reason: "starts at 1",
        });
    }
    let slug = data_schema.as_str().strip_prefix("t_").unwrap_or(data_schema.as_str());
    let mut name = format!("{SCHEMA_PREFIX}{slug}__{declaration}_v{version}");
    if let Some(node) = node {
        let digest = Sha256::digest(node.as_bytes());
        let hex: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        name.push_str("__n");
        name.push_str(&hex);
    }
    AnalyticsSchema::parse(&names::bounded(&name.to_ascii_lowercase()))
}

/// The cursor index of a collection's table (R20): `an_<table>_cursor`.
pub fn cursor_index(table: &str) -> String {
    names::bounded(&format!("an_{table}_cursor"))
}

/// A declaration name: `^[a-z][a-z0-9_]{0,39}$` (R1).
pub fn check_declaration(name: &str) -> Result<()> {
    let ok = (1..=40).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(DbError::InvalidName {
            kind: "analytics declaration",
            reason: "must match ^[a-z][a-z0-9_]{0,39}$",
        })
    }
}

fn check_view_name(name: &str) -> Result<()> {
    let ok = (1..=PG_IDENT_MAX_LEN).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        Ok(())
    } else {
        Err(DbError::InvalidName {
            kind: "analytics view",
            reason: "must be lower-case snake_case",
        })
    }
}

/// What part of a date a `truncate` keeps (R8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TruncatePart {
    /// `year`.
    Year,
    /// `quarter`.
    Quarter,
    /// `month`.
    Month,
    /// `day`.
    Day,
}

impl TruncatePart {
    fn keyword(self) -> &'static str {
        match self {
            TruncatePart::Year => "year",
            TruncatePart::Quarter => "quarter",
            TruncatePart::Month => "month",
            TruncatePart::Day => "day",
        }
    }
}

/// A column's redaction (R8): a closed list, rendered here, never typed as SQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Redaction {
    /// The value as stored.
    None,
    /// Always `NULL`: keeps the contract's shape and withholds the value.
    Null,
    /// `text` only: all but the first `keep_left` and last `keep_right` characters become `*`.
    Mask {
        /// Characters kept at the start.
        keep_left: u32,
        /// Characters kept at the end.
        keep_right: u32,
    },
    /// `date` and `timestamptz` to the part (in UTC).
    Truncate(TruncatePart),
    /// `bigint` and `numeric` down to a multiple of the width (> 0).
    Bucket(i64),
    /// The keyed pseudonym of R10 (the column becomes `text`).
    Hash,
}

/// One column of a data view.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct AnalyticsColumn {
    /// The published name.
    pub name: String,
    /// The base table's column, or `None` for a column forced to `NULL` (R31).
    pub source: Option<String>,
    /// The published type.
    pub ty: ColumnType,
    /// The redaction.
    pub redaction: Redaction,
}

/// One data view (R2, R13–R16).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DataView {
    /// The view's name.
    pub name: String,
    /// The base table: in the tenant's data schema, or in `public` when [`DataView::public`].
    pub table: String,
    /// The table is a system collection's, in `public` (R2: `org-nodes`, `org-node-types`).
    pub public: bool,
    /// The collection's name (the tombstone's `collection`).
    pub collection: String,
    /// The columns; `id` and `updated_at` (sources of the same name) must be among them.
    pub columns: Vec<AnalyticsColumn>,
    /// The row filter, as SQL over the alias `t`, rendered by core (R11).
    pub filter_sql: Option<String>,
    /// A node-scoped grant's subtree root (R14); needs an `org_node_id` source column.
    pub subtree: Option<Uuid>,
    /// R16's `filterExitMarkers`.
    pub filter_exit_markers: bool,
    /// The declaration's name, the `hash` domain (R10).
    pub declaration: String,
}

/// One value of a meta view's row.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum MetaValue {
    /// `NULL`.
    Null,
    /// A text literal.
    Text(String),
    /// An integer literal.
    Int(i64),
    /// A boolean literal.
    Bool(bool),
    /// `now() - interval 'N seconds'`: `_meta.watermark` (R18).
    WatermarkLag(u32),
    /// `now()`.
    Now,
}

/// A meta view over literal rows (`_meta`, `_columns`: R18, R19).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MetaRows {
    /// The view's name.
    pub name: String,
    /// The columns and their types.
    pub columns: Vec<(String, ColumnType)>,
    /// The rows, each as long as `columns`.
    pub rows: Vec<Vec<MetaValue>>,
}

/// The shapes a published view takes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AnalyticsView {
    /// A projection of one collection.
    Data(DataView),
    /// A view over literal rows.
    Meta(MetaRows),
    /// `_schema_changes` over `public.analytics_schema_change` for this schema (R33).
    Changes,
}

fn literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// Refuses a filter whose text could end its parentheses or start a second statement: outside
/// single-quoted literals no `;`, `--`, `/*` and balanced parentheses (R11).
pub fn check_filter(sql: &str) -> Result<()> {
    let refuse = |reason| DbError::InvalidName {
        kind: "analytics filter",
        reason,
    };
    let bytes = sql.as_bytes();
    let (mut i, mut depth) = (0, 0_i32);
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                let escape = i > 0 && matches!(bytes[i - 1], b'e' | b'E');
                i += 1;
                loop {
                    match bytes.get(i) {
                        None => return Err(refuse("an unterminated literal")),
                        Some(b'\\') if escape => i += 2,
                        Some(b'\'') if bytes.get(i + 1) == Some(&b'\'') => i += 2,
                        Some(b'\'') => break,
                        Some(_) => i += 1,
                    }
                }
            }
            b'"' => {
                i += 1;
                loop {
                    match bytes.get(i) {
                        None => return Err(refuse("an unterminated identifier")),
                        Some(b'"') if bytes.get(i + 1) == Some(&b'"') => i += 2,
                        Some(b'"') => break,
                        Some(_) => i += 1,
                    }
                }
            }
            b';' => return Err(refuse("a semicolon")),
            b'-' if bytes.get(i + 1) == Some(&b'-') => return Err(refuse("a comment")),
            b'/' if bytes.get(i + 1) == Some(&b'*') => return Err(refuse("a comment")),
            b'$' => return Err(refuse("a dollar quote")),
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(refuse("an unbalanced parenthesis"));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err(refuse("an unbalanced parenthesis"));
    }
    Ok(())
}

fn check_table(table: &str) -> Result<()> {
    check_identifier("table", table, &['-'])
}

fn collection_literal(collection: &str) -> Result<String> {
    let ok = (1..=63).contains(&collection.len())
        && collection.starts_with(|c: char| c.is_ascii_lowercase())
        && collection
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if ok {
        Ok(literal(collection))
    } else {
        Err(DbError::InvalidName {
            kind: "collection",
            reason: "must be a kebab-case collection name",
        })
    }
}

fn type_sql(ty: ColumnType) -> String {
    ty.sql().into_owned()
}

fn expression(column: &AnalyticsColumn, tenant: TenantId, declaration: &str) -> Result<String> {
    let ty = type_sql(column.ty);
    let Some(source) = &column.source else {
        return Ok(format!("NULL::{ty}"));
    };
    let c = format!("t.{}", quote_identifier(source));
    let bad = |reason| DbError::InvalidName {
        kind: "analytics redaction",
        reason,
    };
    Ok(match column.redaction {
        Redaction::None => c,
        Redaction::Null => format!("NULL::{ty}"),
        Redaction::Mask { keep_left, keep_right } => {
            if column.ty != ColumnType::Text {
                return Err(bad("mask is for text columns"));
            }
            let keep = u64::from(keep_left) + u64::from(keep_right);
            format!(
                "CASE WHEN {c} IS NULL THEN NULL WHEN length({c}) <= {keep} THEN repeat('*', length({c})) \
                 ELSE left({c}, {keep_left}) || repeat('*', length({c}) - {keep}) || right({c}, {keep_right}) END"
            )
        }
        Redaction::Truncate(part) => match column.ty {
            ColumnType::Date => format!("date_trunc('{}', {c})::date", part.keyword()),
            ColumnType::Timestamptz => format!(
                "(date_trunc('{}', {c} AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')",
                part.keyword()
            ),
            _ => return Err(bad("truncate is for date and timestamptz columns")),
        },
        Redaction::Bucket(width) => {
            if width <= 0 {
                return Err(bad("a bucket width is positive"));
            }
            match column.ty {
                ColumnType::BigInt => format!("(floor({c}::numeric / {width}) * {width})::bigint"),
                ColumnType::Numeric { .. } => format!("(floor({c} / {width}) * {width})"),
                _ => return Err(bad("bucket is for bigint and numeric columns")),
            }
        }
        Redaction::Hash => {
            if column.ty != ColumnType::Text {
                return Err(bad("a hashed column is published as text"));
            }
            format!("{HASH_FUNCTION}('{tenant}'::uuid, {}, {c}::text)", literal(declaration))
        }
    })
}

fn subtree_predicate(column: &str, tenant: TenantId, node: Uuid) -> String {
    format!(
        "{column} IN (SELECT descendant_id FROM public.org_node_closure \
         WHERE tenant_id = '{tenant}'::uuid AND ancestor_id = '{node}'::uuid)"
    )
}

fn data_view_sql(scope_schema: &SchemaName, tenant: TenantId, view: &DataView) -> Result<String> {
    check_table(&view.table)?;
    check_view_name(&view.name)?;
    if view.name.starts_with('_') {
        return Err(DbError::InvalidName {
            kind: "analytics view",
            reason: "a leading underscore is reserved",
        });
    }
    check_declaration(&view.declaration)?;
    let tombstone_collection = collection_literal(&view.collection)?;
    for required in ["id", "updated_at"] {
        if !view
            .columns
            .iter()
            .any(|c| c.name == required && c.source.as_deref() == Some(required))
        {
            return Err(DbError::InvalidName {
                kind: "analytics view",
                reason: "must carry id and updated_at",
            });
        }
    }
    let org_node = view
        .columns
        .iter()
        .find(|c| c.source.as_deref() == Some(crate::policy::ORG_NODE_COLUMN))
        .map(|c| c.name.clone());
    if view.subtree.is_some() && org_node.is_none() {
        return Err(DbError::InvalidName {
            kind: "analytics view",
            reason: "a subtree needs the org_node_id column",
        });
    }
    if let Some(filter) = &view.filter_sql {
        check_filter(filter)?;
    }
    let mut seen = std::collections::BTreeSet::new();
    for column in &view.columns {
        check_view_name(&column.name)?;
        if column.name.starts_with('_') || !seen.insert(column.name.as_str()) {
            return Err(DbError::InvalidName {
                kind: "analytics column",
                reason: "reserved or repeated",
            });
        }
        if let Some(source) = &column.source {
            check_identifier("column", source, &[])?;
        }
    }
    let table = if view.public {
        format!("public.{}", quote_identifier(&view.table))
    } else {
        format!("{}.{}", scope_schema.quoted(), quote_identifier(&view.table))
    };
    let filter = view.filter_sql.as_deref();

    // The live branch. With exit markers every row of the collection is listed and a row outside
    // the filter is a deletion with every value null (R16).
    let mut live = Vec::with_capacity(view.columns.len() + 2);
    for column in &view.columns {
        let value = expression(column, tenant, &view.declaration)?;
        let keeps = column.source.as_deref() == Some("id") || column.source.as_deref() == Some("updated_at");
        let text = match (filter, view.filter_exit_markers, keeps) {
            (Some(f), true, false) => format!("CASE WHEN ({f}) THEN {value} END"),
            _ => value,
        };
        live.push(format!("{text} AS {}", quote_identifier(&column.name)));
    }
    match (filter, view.filter_exit_markers) {
        (Some(f), true) => {
            live.push(format!("NOT ({f}) AS {}", quote_identifier(DELETED_COLUMN)));
            live.push(format!(
                "CASE WHEN NOT ({f}) THEN 'D' WHEN t.created_at = t.updated_at THEN 'C' ELSE 'U' END AS {}",
                quote_identifier(CHANGE_KIND_COLUMN)
            ));
        }
        _ => {
            live.push(format!("false AS {}", quote_identifier(DELETED_COLUMN)));
            live.push(format!(
                "CASE WHEN t.created_at = t.updated_at THEN 'C' ELSE 'U' END AS {}",
                quote_identifier(CHANGE_KIND_COLUMN)
            ));
        }
    }
    let mut live_sql = format!(
        "SELECT {} FROM {table} AS t WHERE t.tenant_id = '{tenant}'::uuid",
        live.join(", ")
    );
    if let (Some(f), false) = (filter, view.filter_exit_markers) {
        live_sql.push_str(&format!(" AND ({f})"));
    }
    if let Some(node) = view.subtree {
        live_sql.push_str(" AND ");
        live_sql.push_str(&subtree_predicate("t.\"org_node_id\"", tenant, node));
    }

    // The tombstone branch: the id, the deletion time and the node; every other value NULL.
    let mut dead = Vec::with_capacity(view.columns.len() + 2);
    for column in &view.columns {
        let ty = type_sql(if column.redaction == Redaction::Hash {
            ColumnType::Text
        } else {
            column.ty
        });
        let value = match column.source.as_deref() {
            Some("id") => "k.record_id".to_owned(),
            Some("updated_at") => "k.deleted_at".to_owned(),
            Some(c) if c == crate::policy::ORG_NODE_COLUMN => "k.node_id".to_owned(),
            _ => format!("NULL::{ty}"),
        };
        dead.push(format!("{value} AS {}", quote_identifier(&column.name)));
    }
    dead.push(format!("true AS {}", quote_identifier(DELETED_COLUMN)));
    dead.push(format!("'D'::text AS {}", quote_identifier(CHANGE_KIND_COLUMN)));
    let mut dead_sql = format!(
        "SELECT {} FROM public.record_tombstone AS k WHERE k.tenant_id = '{tenant}'::uuid AND k.collection = {tombstone_collection} \
         AND k.erasure_mode IS DISTINCT FROM 'anonymize'",
        dead.join(", ")
    );
    if let Some(node) = view.subtree {
        dead_sql.push_str(" AND ");
        dead_sql.push_str(&subtree_predicate("k.node_id", tenant, node));
    }
    Ok(format!("{live_sql} UNION ALL {dead_sql}"))
}

fn meta_value(value: &MetaValue, ty: ColumnType) -> String {
    let sql = match value {
        MetaValue::Null => "NULL".to_owned(),
        MetaValue::Text(t) => literal(t),
        MetaValue::Int(i) => i.to_string(),
        MetaValue::Bool(b) => b.to_string(),
        MetaValue::WatermarkLag(seconds) => format!("(now() - interval '{seconds} seconds')"),
        MetaValue::Now => "now()".to_owned(),
    };
    format!("{sql}::{}", type_sql(ty))
}

fn meta_view_sql(meta: &MetaRows) -> Result<String> {
    check_view_name(&meta.name)?;
    let mut seen = std::collections::BTreeSet::new();
    for (name, _) in &meta.columns {
        check_view_name(name)?;
        if !seen.insert(name.as_str()) {
            return Err(DbError::InvalidName {
                kind: "analytics column",
                reason: "repeated",
            });
        }
    }
    let names: Vec<String> = meta.columns.iter().map(|(n, _)| quote_identifier(n)).collect();
    if meta.rows.is_empty() {
        let nulls: Vec<String> = meta
            .columns
            .iter()
            .map(|(n, ty)| format!("NULL::{} AS {}", type_sql(*ty), quote_identifier(n)))
            .collect();
        return Ok(format!("SELECT {} WHERE false", nulls.join(", ")));
    }
    let mut rows = Vec::with_capacity(meta.rows.len());
    for row in &meta.rows {
        if row.len() != meta.columns.len() {
            return Err(DbError::InvalidName {
                kind: "analytics meta row",
                reason: "is not as long as its columns",
            });
        }
        let values: Vec<String> = row
            .iter()
            .zip(&meta.columns)
            .map(|(v, (_, ty))| meta_value(v, *ty))
            .collect();
        rows.push(format!("({})", values.join(", ")));
    }
    Ok(format!(
        "SELECT * FROM (VALUES {}) AS v ({})",
        rows.join(", "),
        names.join(", ")
    ))
}

/// The statements that (re)create `view` in `schema`, for the tenant whose data schema is
/// `data_schema`: a `DROP VIEW IF EXISTS` and a `CREATE VIEW`, because the change-tracking columns
/// follow the declared ones and `CREATE OR REPLACE` cannot insert a column before them (R28 appends
/// a column to the declaration). The drop takes the view's grants, so a caller grants again after.
pub fn render_view(
    schema: &AnalyticsSchema,
    data_schema: &SchemaName,
    tenant: TenantId,
    view: &AnalyticsView,
) -> Result<Vec<String>> {
    let (name, body) = match view {
        AnalyticsView::Data(data) => (data.name.clone(), data_view_sql(data_schema, tenant, data)?),
        AnalyticsView::Meta(meta) => (meta.name.clone(), meta_view_sql(meta)?),
        AnalyticsView::Changes => (
            "_schema_changes".to_owned(),
            format!(
                "SELECT c.at, c.kind, c.view_name, c.column_name, c.detail FROM public.analytics_schema_change AS c \
                 WHERE c.tenant_id = '{tenant}'::uuid AND c.schema_name = {} ORDER BY c.at, c.id",
                literal(schema.as_str())
            ),
        ),
    };
    let qualified = format!("{}.{}", schema.quoted(), quote_identifier(&name));
    Ok(vec![
        format!("DROP VIEW IF EXISTS {qualified}"),
        format!("CREATE VIEW {qualified} WITH (security_invoker = off) AS {body}"),
        revoke_defaults(&format!("ON {qualified}")),
    ])
}

/// The default privileges `kn_platform` grants every new table (the app role's, mirrored to
/// `kn_org_root`) must not reach a published object (R38): taken away from `PUBLIC`, the app
/// role (this session's login) and the root role. `object` is `ON <qualified>`, built here from validated names.
fn revoke_defaults(object: &str) -> String {
    format!(
        "DO $kn$ BEGIN EXECUTE format('REVOKE ALL {object} FROM PUBLIC, %I, {root}', session_user); END $kn$",
        root = crate::policy::ROOT_ROLE
    )
}

/// One analytics statement set of the DDL session (kn-dev spec p10/17 C12): [`crate::DdlOp::Analytics`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AnalyticsOp {
    /// `CREATE SCHEMA IF NOT EXISTS … AUTHORIZATION kn_platform` (R12).
    CreateSchema(AnalyticsSchema),
    /// `DROP VIEW IF EXISTS` and `CREATE VIEW` (R13, R15, R18, R19, R31).
    ReplaceView {
        /// The schema.
        schema: AnalyticsSchema,
        /// The view.
        view: AnalyticsView,
    },
    /// `DROP VIEW IF EXISTS`.
    DropView {
        /// The schema.
        schema: AnalyticsSchema,
        /// The view's name.
        view: String,
    },
    /// `DROP SCHEMA … CASCADE` (R30).
    DropSchema(AnalyticsSchema),
    /// `GRANT USAGE` and `SELECT` (R24).
    Grant {
        /// The schema.
        schema: AnalyticsSchema,
        /// The login.
        role: String,
    },
    /// The revoke of [`AnalyticsOp::Grant`].
    Revoke {
        /// The schema.
        schema: AnalyticsSchema,
        /// The login.
        role: String,
    },
    /// The cursor index of a table (R20).
    CreateCursorIndex {
        /// The table.
        table: String,
    },
    /// Drops the cursor index.
    DropCursorIndex {
        /// The table.
        table: String,
    },
    /// Makes the declaration's `hash` key if it has none (R10): `kn_analytics_ensure_key`, which
    /// generates the key inside the database and returns nothing.
    EnsureKey {
        /// The declaration's name.
        declaration: String,
    },
}

/// The statements of `op` for `scope`'s tenant. Pure.
pub fn render_op(scope: &crate::tenant::TenantScope, op: &AnalyticsOp) -> Result<Vec<String>> {
    match op {
        AnalyticsOp::CreateSchema(schema) => Ok(render_create_schema(schema)),
        AnalyticsOp::ReplaceView { schema, view } => render_view(schema, scope.data_schema(), scope.id(), view),
        AnalyticsOp::DropView { schema, view } => render_drop_view(schema, view),
        AnalyticsOp::DropSchema(schema) => Ok(render_drop_schema(schema)),
        AnalyticsOp::Grant { schema, role } => render_grant(schema, role),
        AnalyticsOp::Revoke { schema, role } => render_revoke(schema, role),
        AnalyticsOp::CreateCursorIndex { table } => render_cursor_index(scope.data_schema(), table),
        AnalyticsOp::DropCursorIndex { table } => render_drop_cursor_index(scope.data_schema(), table),
        AnalyticsOp::EnsureKey { declaration } => {
            check_declaration(declaration)?;
            Ok(vec![format!(
                "SELECT public.kn_analytics_ensure_key('{}'::uuid, {})",
                scope.id(),
                literal(declaration)
            )])
        }
    }
}

/// `CREATE SCHEMA` (owned by `kn_platform`).
pub fn render_create_schema(schema: &AnalyticsSchema) -> Vec<String> {
    let quoted = schema.quoted();
    vec![
        format!("CREATE SCHEMA IF NOT EXISTS {quoted} AUTHORIZATION {PLATFORM_ROLE}"),
        revoke_defaults(&format!("ON SCHEMA {quoted}")),
    ]
}

/// `DROP SCHEMA … CASCADE`: the schema holds views only, and the grants go with it (R30).
pub fn render_drop_schema(schema: &AnalyticsSchema) -> Vec<String> {
    vec![format!("DROP SCHEMA IF EXISTS {} CASCADE", schema.quoted())]
}

/// Drops one view that is no longer declared.
pub fn render_drop_view(schema: &AnalyticsSchema, view: &str) -> Result<Vec<String>> {
    check_view_name(view)?;
    Ok(vec![format!(
        "DROP VIEW IF EXISTS {}.{}",
        schema.quoted(),
        quote_identifier(view)
    )])
}

/// A login that may be granted or revoked: a plain role name that is not a role the platform
/// owns (R24).
pub fn check_grantee(role: &str) -> Result<()> {
    check_identifier("role", role, &[])?;
    let lower = role.to_ascii_lowercase();
    if role != lower || lower.starts_with("pg_") || lower == PLATFORM_ROLE || lower == crate::policy::ROOT_ROLE {
        return Err(DbError::InvalidName {
            kind: "role",
            reason: "a platform role or a pg_ role cannot be an extraction login",
        });
    }
    Ok(())
}

/// `GRANT USAGE` on the schema and `SELECT` on its views (R24).
pub fn render_grant(schema: &AnalyticsSchema, role: &str) -> Result<Vec<String>> {
    check_grantee(role)?;
    let role = quote_identifier(role);
    Ok(vec![
        format!("GRANT USAGE ON SCHEMA {} TO {role}", schema.quoted()),
        format!("GRANT SELECT ON ALL TABLES IN SCHEMA {} TO {role}", schema.quoted()),
    ])
}

/// The revoke of [`render_grant`].
pub fn render_revoke(schema: &AnalyticsSchema, role: &str) -> Result<Vec<String>> {
    check_grantee(role)?;
    let role = quote_identifier(role);
    Ok(vec![
        format!("REVOKE SELECT ON ALL TABLES IN SCHEMA {} FROM {role}", schema.quoted()),
        format!("REVOKE USAGE ON SCHEMA {} FROM {role}", schema.quoted()),
    ])
}

/// The cursor index (R20): `(tenant_id, updated_at, id)`.
pub fn render_cursor_index(data_schema: &SchemaName, table: &str) -> Result<Vec<String>> {
    check_table(table)?;
    Ok(vec![format!(
        "CREATE INDEX IF NOT EXISTS {} ON {}.{} (tenant_id, updated_at, id)",
        quote_identifier(&cursor_index(table)),
        data_schema.quoted(),
        quote_identifier(table)
    )])
}

/// The statements of a concurrent cursor index build (R20): the check for an invalid leftover
/// of an interrupted build (`$1` of the first is the qualified index name), the drop of it, and
/// `CREATE INDEX CONCURRENTLY`. Not a transaction: the caller runs them one by one on a connection
/// of its own ([`crate::Db::build_analytics_cursor_index`]).
pub fn render_concurrent_cursor_index(data_schema: &SchemaName, table: &str) -> Result<(String, String, String)> {
    check_table(table)?;
    let index = format!("{}.{}", data_schema.quoted(), quote_identifier(&cursor_index(table)));
    let invalid = "SELECT 1 FROM pg_index i WHERE i.indexrelid = to_regclass($1) AND NOT i.indisvalid".to_owned();
    let drop = format!("DROP INDEX IF EXISTS {index}");
    let create = format!(
        "CREATE INDEX CONCURRENTLY IF NOT EXISTS {} ON {}.{} (tenant_id, updated_at, id)",
        quote_identifier(&cursor_index(table)),
        data_schema.quoted(),
        quote_identifier(table)
    );
    Ok((invalid, drop, create))
}

/// Drops the cursor index.
pub fn render_drop_cursor_index(data_schema: &SchemaName, table: &str) -> Result<Vec<String>> {
    check_table(table)?;
    Ok(vec![format!(
        "DROP INDEX IF EXISTS {}.{}",
        data_schema.quoted(),
        quote_identifier(&cursor_index(table))
    )])
}

/// [`analytics_role_problems`] for the application's own session in a platform transaction, plus
/// whether `login` is a login member of the reader role (kn-dev spec p10/17 R22, R24): the
/// problems (`None`: no reader role), and the membership.
pub async fn platform_role_check(
    tx: &mut crate::PlatformTx<'_>,
    login: &str,
) -> std::result::Result<(Option<Vec<String>>, bool), sqlx::Error> {
    let conn = tx.raw();
    let app: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *conn)
        .await?;
    let problems = analytics_role_problems(&mut *conn, ANALYTICS_READER_ROLE, &app).await?;
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.roleid \
         JOIN pg_roles u ON u.oid = m.member WHERE r.rolname = $1 AND u.rolname = $2 AND u.rolcanlogin)",
    )
    .bind(ANALYTICS_READER_ROLE)
    .bind(login)
    .fetch_one(&mut *conn)
    .await?;
    Ok((problems, member))
}

/// Kn-dev spec p10/17 R21, R22: what is wrong with the read-only analytics role `reader`
/// (always [`ANALYTICS_READER_ROLE`] outside tests) and its member logins. `None`: the cluster
/// provisions no such role, which is allowed (analytics stays off). `Some`: the problems, each a
/// sentence; empty means safe. The role is `NOLOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT
/// NOCREATEROLE NOCREATEDB NOREPLICATION`, a member of no role, owns nothing, holds only `USAGE`
/// on `an_*` schemas and `SELECT` on their views, has no default privileges and the settings
/// `default_transaction_read_only = on`, `statement_timeout`, `idle_in_transaction_session_timeout`
/// and `lock_timeout`; every login that is a member is `NOSUPERUSER NOBYPASSRLS NOCREATEROLE`,
/// owns nothing, holds no `CREATE` on any schema and is not a member of a role that is, or that is
/// `kn_platform` or the app role.
pub async fn analytics_role_problems(
    conn: &mut sqlx::PgConnection,
    reader: &str,
    app: &str,
) -> std::result::Result<Option<Vec<String>>, sqlx::Error> {
    type Shape = (i64, bool, bool, bool, bool, bool, bool, bool);
    let shape: Option<Shape> = sqlx::query_as(
        "SELECT oid::bigint, rolcanlogin, rolsuper, rolbypassrls, rolinherit, rolcreaterole, rolcreatedb, rolreplication \
         FROM pg_roles WHERE rolname = $1",
    )
    .bind(reader)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((oid, login, superuser, bypassrls, inherit, create_role, create_db, replication)) = shape else {
        return Ok(None);
    };
    let mut problems = Vec::new();
    for (set, attribute) in [
        (login, "LOGIN"),
        (superuser, "SUPERUSER"),
        (bypassrls, "BYPASSRLS"),
        (inherit, "INHERIT"),
        (create_role, "CREATEROLE"),
        (create_db, "CREATEDB"),
        (replication, "REPLICATION"),
    ] {
        if set {
            problems.push(format!("the role {reader} has {attribute}; it must be NO{attribute}"));
        }
    }
    let memberships: Vec<String> = sqlx::query_scalar(
        "SELECT m.roleid::regrole::text FROM pg_auth_members m WHERE m.member = $1::bigint::oid ORDER BY 1",
    )
    .bind(oid)
    .fetch_all(&mut *conn)
    .await?;
    for other in memberships {
        problems.push(format!(
            "the role {reader} is a member of {other}; it must be a member of no role"
        ));
    }
    let owned: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM pg_class WHERE relowner = $1::bigint::oid) \
              + (SELECT count(*) FROM pg_namespace WHERE nspowner = $1::bigint::oid) \
              + (SELECT count(*) FROM pg_proc WHERE proowner = $1::bigint::oid) \
              + (SELECT count(*) FROM pg_type WHERE typowner = $1::bigint::oid)",
    )
    .bind(oid)
    .fetch_one(&mut *conn)
    .await?;
    if owned > 0 {
        problems.push(format!("the role {reader} owns {owned} object(s); it must own nothing"));
    }
    let privileges: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT kind, name, privilege FROM ( \
             SELECT 'TABLE' AS kind, format('%I.%I', n.nspname, c.relname) AS name, a.privilege_type AS privilege, \
                    (n.nspname LIKE 'an\\_%' AND c.relkind = 'v' AND a.privilege_type = 'SELECT') AS ok \
               FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(c.relacl) a \
              WHERE a.grantee = $1::bigint::oid \
             UNION ALL \
             SELECT 'SCHEMA', format('%I', n.nspname), a.privilege_type, \
                    (n.nspname LIKE 'an\\_%' AND a.privilege_type = 'USAGE') \
               FROM pg_namespace n, aclexplode(n.nspacl) a WHERE a.grantee = $1::bigint::oid \
             UNION ALL \
             SELECT 'FUNCTION', format('%I.%I', n.nspname, p.proname), a.privilege_type, false \
               FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, aclexplode(p.proacl) a \
              WHERE a.grantee = $1::bigint::oid \
             UNION ALL \
             SELECT 'COLUMN', format('%I.%I.%I', n.nspname, c.relname, t.attname), a.privilege_type, false \
               FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid \
               JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a \
              WHERE t.attacl IS NOT NULL AND a.grantee = $1::bigint::oid \
             UNION ALL \
             SELECT 'DEFAULT PRIVILEGE', d.defaclobjtype::text, a.privilege_type, false \
               FROM pg_default_acl d, aclexplode(d.defaclacl) a WHERE a.grantee = $1::bigint::oid \
         ) g WHERE NOT ok ORDER BY 1, 2, 3",
    )
    .bind(oid)
    .fetch_all(&mut *conn)
    .await?;
    for (kind, name, privilege) in privileges {
        problems.push(format!(
            "the role {reader} holds {privilege} on {kind} {name}; it may hold only USAGE on published schemas and SELECT on their views"
        ));
    }
    let settings: Vec<String> = sqlx::query_scalar(
        "SELECT unnest(setconfig) FROM pg_db_role_setting WHERE setrole = $1::bigint::oid \
           AND setdatabase IN (0, (SELECT oid FROM pg_database WHERE datname = current_database()))",
    )
    .bind(oid)
    .fetch_all(&mut *conn)
    .await?;
    let setting = |name: &str| {
        settings
            .iter()
            .find_map(|s| s.strip_prefix(&format!("{name}=")))
            .map(str::to_owned)
    };
    if setting("default_transaction_read_only").as_deref() != Some("on") {
        problems.push(format!(
            "the role {reader} lacks default_transaction_read_only = on (ALTER ROLE {reader} SET default_transaction_read_only = on)"
        ));
    }
    for required in [
        "statement_timeout",
        "idle_in_transaction_session_timeout",
        "lock_timeout",
    ] {
        if setting(required).is_none() {
            problems.push(format!(
                "the role {reader} has no {required} (ALTER ROLE {reader} SET {required} = ...)"
            ));
        }
    }
    let members: Vec<(String, bool, bool, bool, i64)> = sqlx::query_as(
        "WITH RECURSIVE members(oid) AS ( \
             SELECT a.member FROM pg_auth_members a WHERE a.roleid = $1::bigint::oid \
             UNION SELECT a.member FROM pg_auth_members a JOIN members ON a.roleid = members.oid) \
         SELECT m.rolname::text, m.rolsuper, m.rolbypassrls, m.rolcreaterole, m.oid::bigint FROM pg_roles m \
         JOIN members ON members.oid = m.oid ORDER BY 1",
    )
    .bind(oid)
    .fetch_all(&mut *conn)
    .await?;
    for (member, m_super, m_bypass, m_create_role, m_oid) in members {
        for (set, attribute) in [
            (m_super, "SUPERUSER"),
            (m_bypass, "BYPASSRLS"),
            (m_create_role, "CREATEROLE"),
        ] {
            if set {
                problems.push(format!(
                    "the login {member} (a member of {reader}) has {attribute}; it must be NO{attribute}"
                ));
            }
        }
        let owns: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM pg_class WHERE relowner = $1::bigint::oid) \
                  + (SELECT count(*) FROM pg_namespace WHERE nspowner = $1::bigint::oid) \
                  + (SELECT count(*) FROM pg_proc WHERE proowner = $1::bigint::oid)",
        )
        .bind(m_oid)
        .fetch_one(&mut *conn)
        .await?;
        if owns > 0 {
            problems.push(format!(
                "the login {member} (a member of {reader}) owns {owns} object(s); it must own nothing"
            ));
        }
        let creates: Vec<String> = sqlx::query_scalar(
            "SELECT n.nspname::text FROM pg_namespace n WHERE n.nspname <> 'information_schema' \
               AND n.nspname NOT LIKE 'pg\\_%' AND has_schema_privilege($1::bigint::oid, n.oid, 'CREATE') ORDER BY 1",
        )
        .bind(m_oid)
        .fetch_all(&mut *conn)
        .await?;
        for schema in creates {
            problems.push(format!(
                "the login {member} (a member of {reader}) holds CREATE on schema {schema}"
            ));
        }
        let others: Vec<String> = sqlx::query_scalar(
            "SELECT r.rolname::text FROM pg_roles r WHERE r.oid NOT IN ($1::bigint::oid, $2::bigint::oid) \
               AND pg_has_role($2::bigint::oid, r.oid, 'MEMBER') \
               AND (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole OR r.rolname IN ($3, $4)) ORDER BY 1",
        )
        .bind(oid)
        .bind(m_oid)
        .bind(PLATFORM_ROLE)
        .bind(app)
        .fetch_all(&mut *conn)
        .await?;
        for other in others {
            problems.push(format!(
                "the login {member} (a member of {reader}) is also a member of {other}, which is more than read-only"
            ));
        }
    }
    Ok(Some(problems))
}

/// The public tables a published view may read besides its one data table (R16, R14, R33).
pub const PUBLIC_SOURCES: [&str; 3] = ["record_tombstone", "org_node_closure", "analytics_schema_change"];

/// One published schema the platform expects: its name and the tenant it belongs to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedSchema {
    /// The schema.
    pub schema: String,
    /// Its tenant.
    pub tenant: TenantId,
}

/// Kn-dev spec p10/17 R38: what is unsafe in the `an_*` schemas of the catalog, against the
/// `expected` ones (read by the caller from its own records). A problem names the schema and
/// the object. Checked: every schema is expected (an orphan is reported); every object is a view
/// owned by `kn_platform`; a data view reads exactly one table outside `public` and no `public`
/// table but [`PUBLIC_SOURCES`]; its definition holds its tenant's literal and no other expected
/// tenant's; neither `PUBLIC` nor the app role holds any privilege on the schema or a view.
pub async fn published_schema_problems(
    conn: &mut sqlx::PgConnection,
    app: &str,
    expected: &[ExpectedSchema],
) -> std::result::Result<Vec<String>, sqlx::Error> {
    let mut problems = Vec::new();
    let schemas: Vec<String> =
        sqlx::query_scalar("SELECT nspname::text FROM pg_namespace WHERE nspname LIKE 'an\\_%' ORDER BY 1")
            .fetch_all(&mut *conn)
            .await?;
    for schema in &schemas {
        let Some(own) = expected.iter().find(|e| &e.schema == schema) else {
            problems.push(format!(
                "the schema {schema} is not a declared published schema (orphan)"
            ));
            continue;
        };
        let owner: String = sqlx::query_scalar("SELECT nspowner::regrole::text FROM pg_namespace WHERE nspname = $1")
            .bind(schema)
            .fetch_one(&mut *conn)
            .await?;
        if owner != PLATFORM_ROLE {
            problems.push(format!(
                "the schema {schema} is owned by {owner}; it must be owned by {PLATFORM_ROLE}"
            ));
        }
        let objects: Vec<(i64, String, String, String, String)> = sqlx::query_as(
            "SELECT c.oid::bigint, c.relname::text, c.relkind::text, c.relowner::regrole::text, \
                    CASE WHEN c.relkind = 'v' THEN pg_get_viewdef(c.oid) ELSE '' END \
             FROM pg_class c WHERE c.relnamespace = $1::regnamespace ORDER BY 2",
        )
        .bind(schema)
        .fetch_all(&mut *conn)
        .await?;
        for (oid, name, kind, owner, definition) in objects {
            let at = format!("{schema}.{name}");
            if kind != "v" {
                problems.push(format!("{at} is not a view"));
                continue;
            }
            if owner != PLATFORM_ROLE {
                problems.push(format!("{at} is owned by {owner}; it must be owned by {PLATFORM_ROLE}"));
            }
            let sources: Vec<(String, String)> = sqlx::query_as(
                "SELECT DISTINCT n.nspname::text, t.relname::text FROM pg_rewrite r \
                 JOIN pg_depend d ON d.objid = r.oid AND d.classid = 'pg_rewrite'::regclass \
                  AND d.refclassid = 'pg_class'::regclass AND d.refobjid <> $1::bigint::oid \
                 JOIN pg_class t ON t.oid = d.refobjid JOIN pg_namespace n ON n.oid = t.relnamespace \
                 WHERE r.ev_class = $1::bigint::oid ORDER BY 1, 2",
            )
            .bind(oid)
            .fetch_all(&mut *conn)
            .await?;
            let data: Vec<&(String, String)> = sources.iter().filter(|(s, _)| s != "public").collect();
            if let Some((s, t)) = sources
                .iter()
                .find(|(s, t)| s == "public" && !PUBLIC_SOURCES.contains(&t.as_str()))
            {
                problems.push(format!("{at} reads {s}.{t}, which a published view may not read"));
            }
            let is_data = !name.starts_with('_');
            if is_data && data.len() != 1 {
                problems.push(format!(
                    "{at} reads {} data tables; it must read exactly one",
                    data.len()
                ));
            }
            if !is_data && !data.is_empty() {
                problems.push(format!("{at} is a meta view and reads a data table"));
            }
            if is_data && !definition.contains(&format!("'{}'::uuid", own.tenant)) {
                problems.push(format!("{at} does not carry its tenant's literal"));
            }
            for other in expected.iter().filter(|e| e.tenant != own.tenant) {
                if definition.contains(&format!("'{}'::uuid", other.tenant)) {
                    problems.push(format!("{at} carries another tenant's literal"));
                }
            }
        }
        let wide: Vec<String> = sqlx::query_scalar(
            "SELECT 'schema ' || $1 || ': ' || privilege FROM ( \
                 SELECT a.privilege_type AS privilege, a.grantee FROM pg_namespace n, aclexplode(n.nspacl) a WHERE n.nspname = $1 \
                 UNION ALL \
                 SELECT a.privilege_type, a.grantee FROM pg_class c, aclexplode(c.relacl) a WHERE c.relnamespace = $1::regnamespace \
             ) g WHERE g.grantee = 0 OR g.grantee = (SELECT oid FROM pg_roles WHERE rolname = $2) ORDER BY 1",
        )
        .bind(schema)
        .bind(app)
        .fetch_all(&mut *conn)
        .await?;
        for what in wide {
            problems.push(format!("{what} is granted to PUBLIC or the app role"));
        }
    }
    Ok(problems)
}

/// [`published_schema_problems`] for the application's own session in a platform transaction
/// (the job's catalog self-check, R38): the schemas of `expected` against the catalog.
pub async fn platform_catalog_check(
    tx: &mut crate::PlatformTx<'_>,
    expected: &[ExpectedSchema],
) -> std::result::Result<Vec<String>, sqlx::Error> {
    let conn = tx.raw();
    let app: String = sqlx::query_scalar("SELECT session_user::text")
        .fetch_one(&mut *conn)
        .await?;
    published_schema_problems(&mut *conn, &app, expected).await
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn tenant() -> TenantId {
        TenantId::parse("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").unwrap()
    }

    fn data_schema() -> SchemaName {
        SchemaName::parse("t_0192f1a2b3c47d5e8f708192a3b4c5d6").unwrap()
    }

    fn column(name: &str, ty: ColumnType, redaction: Redaction) -> AnalyticsColumn {
        AnalyticsColumn {
            name: name.into(),
            source: Some(name.into()),
            ty,
            redaction,
        }
    }

    fn view() -> DataView {
        DataView {
            name: "orders".into(),
            table: "order".into(),
            public: false,
            collection: "order".into(),
            columns: vec![
                column("id", ColumnType::Uuid, Redaction::None),
                column("updated_at", ColumnType::Timestamptz, Redaction::None),
                column("status", ColumnType::Text, Redaction::None),
                column(
                    "email",
                    ColumnType::Text,
                    Redaction::Mask {
                        keep_left: 1,
                        keep_right: 4,
                    },
                ),
            ],
            filter_sql: Some("t.\"status\" = 'RELEASED'".into()),
            subtree: None,
            filter_exit_markers: false,
            declaration: "sales".into(),
        }
    }

    /// Spec p10/17 R12.
    #[test]
    fn schema_name_is_computed_and_bounded() {
        let ds = data_schema();
        let plain = schema_name(&ds, "sales", 2, None).unwrap();
        assert_eq!(plain.as_str(), "an_0192f1a2b3c47d5e8f708192a3b4c5d6__sales_v2");
        let node = Uuid::parse_str("0192f1a2-b3c4-7d5e-8f70-000000000001").unwrap();
        let scoped = schema_name(&ds, "sales", 2, Some(node)).unwrap();
        assert!(scoped.as_str().contains("__n"));
        assert_ne!(scoped, plain);
        let long = schema_name(&ds, &"a".repeat(40), 123_456, Some(node)).unwrap();
        assert!(long.as_str().len() <= 63);
        assert!(schema_name(&ds, "Bad", 1, None).is_err());
        assert!(schema_name(&ds, "sales", 0, None).is_err());
    }

    /// Spec p10/17 R13: the tenant literal is in the view; R16: the tombstone branch.
    #[test]
    fn analytics_view_golden_sql() {
        let schema = schema_name(&data_schema(), "sales", 1, None).unwrap();
        let sql = render_view(&schema, &data_schema(), tenant(), &AnalyticsView::Data(view())).unwrap();
        assert_eq!(sql.len(), 3);
        assert!(sql[0].starts_with("DROP VIEW IF EXISTS"));
        let sql = &sql[1];
        assert!(sql.starts_with("CREATE VIEW \"an_0192f1a2b3c47d5e8f708192a3b4c5d6__sales_v1\".\"orders\" WITH (security_invoker = off) AS SELECT t.\"id\" AS \"id\""));
        assert_eq!(sql.matches("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").count(), 2);
        assert!(sql.contains("AND (t.\"status\" = 'RELEASED') UNION ALL SELECT k.record_id AS \"id\", k.deleted_at AS \"updated_at\", NULL::text AS \"status\", NULL::text AS \"email\", true AS \"_deleted\", 'D'::text AS \"_change_kind\" FROM public.record_tombstone AS k"));
        assert!(sql.contains(
            "false AS \"_deleted\", CASE WHEN t.created_at = t.updated_at THEN 'C' ELSE 'U' END AS \"_change_kind\""
        ));
        assert!(sql.contains("k.collection = 'order'"));
    }

    /// Spec p10/17 R16: with exit markers a row outside the filter is a deletion with null values.
    #[test]
    fn exit_markers_blank_the_values() {
        let mut v = view();
        v.filter_exit_markers = true;
        let schema = schema_name(&data_schema(), "sales", 1, None).unwrap();
        let sql = &render_view(&schema, &data_schema(), tenant(), &AnalyticsView::Data(v)).unwrap()[1];
        assert!(sql.contains("CASE WHEN (t.\"status\" = 'RELEASED') THEN t.\"status\" END AS \"status\""));
        assert!(sql.contains("NOT (t.\"status\" = 'RELEASED') AS \"_deleted\""));
        assert!(sql.contains("WHEN NOT (t.\"status\" = 'RELEASED') THEN 'D'"));
        // The id and the cursor are kept so a merging tool can drop the row.
        assert!(sql.contains("t.\"id\" AS \"id\", t.\"updated_at\" AS \"updated_at\""));
    }

    /// Spec p10/17 R14.
    #[test]
    fn subtree_is_rendered_as_literals() {
        let mut v = view();
        v.columns.push(column("org_node_id", ColumnType::Uuid, Redaction::None));
        v.subtree = Some(Uuid::parse_str("0192f1a2-b3c4-7d5e-8f70-000000000001").unwrap());
        let schema = schema_name(&data_schema(), "sales", 1, v.subtree).unwrap();
        let sql = &render_view(&schema, &data_schema(), tenant(), &AnalyticsView::Data(v)).unwrap()[1];
        assert_eq!(sql.matches("public.org_node_closure").count(), 2);
        assert!(sql.contains("ancestor_id = '0192f1a2-b3c4-7d5e-8f70-000000000001'::uuid"));
        assert!(sql.contains("k.node_id AS \"org_node_id\""));
    }

    /// Spec p10/17 R8: golden SQL per redaction.
    #[test]
    fn redactions_render() {
        let t = tenant();
        let one = |ty, r| expression(&column("c", ty, r), t, "sales").unwrap();
        assert_eq!(one(ColumnType::Text, Redaction::Null), "NULL::text");
        assert!(
            one(
                ColumnType::Text,
                Redaction::Mask {
                    keep_left: 2,
                    keep_right: 1
                }
            )
            .contains("repeat('*', length(t.\"c\") - 3)")
        );
        assert_eq!(
            one(ColumnType::Date, Redaction::Truncate(TruncatePart::Month)),
            "date_trunc('month', t.\"c\")::date"
        );
        assert_eq!(
            one(ColumnType::Timestamptz, Redaction::Truncate(TruncatePart::Year)),
            "(date_trunc('year', t.\"c\" AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')"
        );
        assert_eq!(
            one(ColumnType::BigInt, Redaction::Bucket(100)),
            "(floor(t.\"c\"::numeric / 100) * 100)::bigint"
        );
        assert_eq!(
            one(ColumnType::Text, Redaction::Hash),
            "public.kn_analytics_hash('0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6'::uuid, 'sales', t.\"c\"::text)"
        );
        for (ty, r) in [
            (
                ColumnType::BigInt,
                Redaction::Mask {
                    keep_left: 1,
                    keep_right: 1,
                },
            ),
            (ColumnType::Text, Redaction::Truncate(TruncatePart::Day)),
            (ColumnType::BigInt, Redaction::Bucket(0)),
            (ColumnType::BigInt, Redaction::Hash),
        ] {
            assert!(expression(&column("c", ty, r), t, "sales").is_err());
        }
    }

    /// Spec p10/17 R11: a filter cannot leave its parentheses.
    #[test]
    fn filter_text_is_checked() {
        for ok in [
            "t.\"a\" = 'x;y'",
            "t.\"a\" = 'it''s -- fine'",
            "(t.\"a\" > 1) AND (t.\"b\" < 2)",
        ] {
            check_filter(ok).unwrap();
        }
        for bad in [
            "1=1); DROP TABLE x; --",
            "t.\"a\" = 1 -- x",
            "t.\"a\" /* x */",
            "(t.\"a\" = 1",
            "1) OR (1=1",
            "$$x$$",
        ] {
            assert!(check_filter(bad).is_err(), "{bad}");
        }
    }

    /// Spec p10/17 R18, R19: a meta view holds typed literals.
    #[test]
    fn meta_rows_render() {
        let schema = schema_name(&data_schema(), "sales", 1, None).unwrap();
        let meta = MetaRows {
            name: "_meta".into(),
            columns: vec![
                ("version".into(), ColumnType::BigInt),
                ("watermark".into(), ColumnType::Timestamptz),
            ],
            rows: vec![vec![MetaValue::Int(1), MetaValue::WatermarkLag(60)]],
        };
        let sql = &render_view(&schema, &data_schema(), tenant(), &AnalyticsView::Meta(meta)).unwrap()[1];
        assert!(sql.ends_with("SELECT * FROM (VALUES (1::bigint, (now() - interval '60 seconds')::timestamp with time zone)) AS v (\"version\", \"watermark\")"));
    }

    /// Spec p10/17 R24.
    #[test]
    fn grants_name_a_login_never_a_platform_role() {
        let schema = schema_name(&data_schema(), "sales", 1, None).unwrap();
        assert_eq!(render_grant(&schema, "warehouse_login").unwrap().len(), 2);
        for bad in ["kn_platform", "kn_org_root", "pg_read_all_data", "Mixed", "a b"] {
            assert!(render_grant(&schema, bad).is_err(), "{bad}");
        }
        assert!(AnalyticsSchema::parse("public").is_err());
        assert!(AnalyticsSchema::parse("t_abc").is_err());
    }
}
