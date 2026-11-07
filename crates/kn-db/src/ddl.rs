//! The DDL session (spec p1/07 Q4, spec p1/02 §9): the one scoped way to change a tenant's data
//! schema, inside the tenant's own transaction.
//!
//! [`crate::TenantTx::ddl`] sets `lock_timeout`, switches to `kn_platform` with `SET LOCAL ROLE`
//! and takes a transaction-scoped advisory lock keyed by the tenant, so a tenant's DDL is
//! serialized and never waits longer than the timeout. While the session lives it borrows the
//! transaction, so nothing else runs as `kn_platform`. It offers only [`DdlSession::catalog`]
//! (what the data schema holds) and [`DdlSession::apply`] of a closed [`DdlOp`]: `kn-db` renders
//! every statement, validates every identifier and names only the transaction's own data schema
//! (plus a `public` table as a reference target). No DML, no free SQL. [`DdlSession::finish`]
//! switches back to the app role; a session dropped unfinished poisons the transaction, which
//! then refuses every statement and its commit.
//!
//! On a transaction with a deadline every session statement runs inside it, `lock_timeout` is
//! capped by what it leaves, and [`DdlSession::finish`] restores the `lock_timeout` the session
//! found. DDL on a shared `public` target takes [`DdlSession::lock_public_targets`] first (spec
//! p2/31 R30).
//!
//! Every user table has the template of spec p1/07 (Storage contract, item 3): `id`,
//! `tenant_id`, the audit columns, its primary key, `UNIQUE (tenant_id, id)`, the `CHECK` that
//! pins `tenant_id` to the schema's tenant (spec p2/12: no foreign key to `public.tenant`, so a
//! DDL never locks it), row-level security forced and the one `tenant_isolation` policy. Object names are
//! deterministic ([`names`]), so a catalog read finds them again.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sqlx::{AssertSqlSafe, Executor as _, Row as _};
use tokio::time::Instant;
use tracing::Instrument as _;

use crate::error::{DbError, Result};
use crate::options::millis;
use crate::tenant::{PG_IDENT_MAX_LEN, SchemaName, TenantId, TenantScope, check_identifier, quote_identifier};
use crate::tx::{BINDING, PLATFORM_ROLE, TenantTx, before_statement, bounded, lock_statement_limit, remaining};

/// The first key of the per-tenant advisory lock every DDL session takes ("kndd" in ASCII); the
/// second is folded from the tenant id.
pub const DDL_LOCK_CLASS: i32 = 0x6B6E_6464;

/// The first key of the one platform advisory lock that DDL on a shared `public` target takes
/// ("kndp" in ASCII, spec p2/31 R30): such DDL locks the shared table for every tenant until
/// commit, so two applies must never hold those locks at once.
pub const PUBLIC_DDL_LOCK_CLASS: i32 = 0x6B6E_6470;
/// The one key of [`PUBLIC_DDL_LOCK_CLASS`]; the API takes no caller key.
pub const PUBLIC_DDL_LOCK_KEY: i32 = 1;

/// The contract's policy expression on `column` (spec p1/02, policy contract).
pub(crate) fn policy_expression(column: &str) -> String {
    format!(
        "({column} = COALESCE((SELECT kn_pinned_tenant()), \
         NULLIF(current_setting('{BINDING}', true), '')::uuid))"
    )
}

/// The second advisory-lock key of `tenant`: its 128 bits folded into 32.
pub fn ddl_lock_key(tenant: TenantId) -> i32 {
    let bytes = tenant.as_uuid().into_bytes();
    let (words, _) = bytes.as_chunks::<4>();
    let folded = words
        .iter()
        .map(|w| u32::from_be_bytes(*w))
        .fold(0u32, |acc, word| acc ^ word);
    i32::from_be_bytes(folded.to_be_bytes())
}

/// Deterministic object names of a user table (spec p1/07, Storage contract item 9). With `<t>`
/// the table and `<c>` a column: `pk_<t>`, `tk_<t>`, `ck_<t>_tenant` (spec p2/12), `fk_<t>_<c>`,
/// `ix_<t>_<c>`, `uq_<t>_<c>`, and `uc_<t>_<h>` for a unique key over several columns (spec
/// p2/05 D6). A name over 63 bytes is bounded by [`names::bounded`].
pub mod names {
    use super::*;

    /// The policy every user table has.
    pub const POLICY: &str = "tenant_isolation";

    /// `name`, or, when it is over 63 bytes, its first 54 bytes, `_` and the first 8 hex digits
    /// of the SHA-256 of the whole name: 63 bytes, the same on every platform.
    pub fn bounded(name: &str) -> String {
        if name.len() <= PG_IDENT_MAX_LEN {
            return name.to_owned();
        }
        let digest = Sha256::digest(name.as_bytes());
        let hex: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        let keep = PG_IDENT_MAX_LEN - 1 - hex.len();
        // Identifiers are ASCII (validated), so any byte is a char boundary; stay safe anyway.
        let mut cut = keep;
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}_{hex}", &name[..cut])
    }

    /// The primary key.
    pub fn primary_key(table: &str) -> String {
        bounded(&format!("pk_{table}"))
    }

    /// The `(tenant_id, id)` key.
    pub fn tenant_key(table: &str) -> String {
        bounded(&format!("tk_{table}"))
    }

    /// The `CHECK` that pins `tenant_id` to the data schema's tenant (spec p2/12).
    pub fn tenant_check(table: &str) -> String {
        bounded(&format!("ck_{table}_tenant"))
    }

    /// The foreign key of a reference column.
    pub fn reference(table: &str, column: &str) -> String {
        bounded(&format!("fk_{table}_{column}"))
    }

    /// The index of a reference column.
    pub fn index(table: &str, column: &str) -> String {
        bounded(&format!("ix_{table}_{column}"))
    }

    /// The unique index of a unique field's column.
    pub fn unique(table: &str, column: &str) -> String {
        bounded(&format!("uq_{table}_{column}"))
    }

    /// The unique index of a unique key ([`DdlOp::CreateUniqueKey`], spec p2/05 D6):
    /// `uc_<t>_<h>`, where `<h>` is the first 12 hex digits of the SHA-256 of the columns joined
    /// by `,`, in the given order. A hash, because joined column names collide (`(a_b, c)` and
    /// `(a, b_c)`) and long lists overflow 63 bytes; bounded like every other name. Compute it
    /// from the definition to find a key's index (reconcile, a `23505`'s constraint), never
    /// parse it.
    pub fn unique_key<S: AsRef<str>>(table: &str, columns: &[S]) -> String {
        let joined = columns.iter().map(AsRef::as_ref).collect::<Vec<_>>().join(",");
        let digest = Sha256::digest(joined.as_bytes());
        let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        bounded(&format!("uc_{table}_{hex}"))
    }
}

/// The most columns a unique key takes: PostgreSQL's 32 index columns, one taken by
/// `tenant_id` (spec p2/05, Unique constraints contract).
pub const UNIQUE_KEY_MAX_COLUMNS: usize = 31;

/// The largest precision of a [`ColumnType::Numeric`] (spec p2/05, Storage contract additions).
pub const NUMERIC_MAX_PRECISION: u8 = 38;

/// The column type of a field column: the Phase 1 storage types (spec p1/07, Storage contract
/// item 5) and `numeric(p,s)` (spec p2/05). A closed set: there is no free type text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ColumnType {
    /// `text`.
    Text,
    /// Native `text[]`, preserving element boundaries and order (spec p2/15).
    TextArray,
    /// `integer`.
    Integer,
    /// `bigint`.
    BigInt,
    /// `double precision`.
    DoublePrecision,
    /// `boolean`.
    Boolean,
    /// `date`.
    Date,
    /// `timestamptz`.
    Timestamptz,
    /// `jsonb`.
    Jsonb,
    /// `uuid`.
    Uuid,
    /// `bytea`: an encrypted field's envelope (spec p2/21). No storage type maps to it: a field
    /// takes it only from its `encrypted` attribute.
    Bytea,
    /// `numeric(<precision>,<scale>)`: precision 1 to 38, scale 0 to the precision. A value
    /// outside that is refused by [`render`] (construct it with [`ColumnType::numeric`] to check
    /// early).
    Numeric {
        /// The total number of significant digits.
        precision: u8,
        /// The digits after the decimal point.
        scale: u8,
    },
}

impl ColumnType {
    /// Every column type without a type modifier ([`ColumnType::Numeric`] is the one with one).
    pub const ALL: [ColumnType; 11] = [
        ColumnType::Text,
        ColumnType::TextArray,
        ColumnType::Integer,
        ColumnType::BigInt,
        ColumnType::DoublePrecision,
        ColumnType::Boolean,
        ColumnType::Date,
        ColumnType::Timestamptz,
        ColumnType::Jsonb,
        ColumnType::Uuid,
        ColumnType::Bytea,
    ];

    /// `numeric(<precision>,<scale>)`, checked: precision 1 to 38, scale 0 to the precision.
    pub fn numeric(precision: u8, scale: u8) -> Result<Self> {
        let column_type = ColumnType::Numeric { precision, scale };
        column_type.check()?;
        Ok(column_type)
    }

    /// Refuses a [`ColumnType::Numeric`] whose precision or scale PostgreSQL would refuse or
    /// the contract does not allow.
    pub fn check(self) -> Result<()> {
        if let ColumnType::Numeric { precision, scale } = self {
            if !(1..=NUMERIC_MAX_PRECISION).contains(&precision) {
                return Err(DbError::InvalidName {
                    kind: "column type",
                    reason: "numeric precision must be 1 to 38",
                });
            }
            if scale > precision {
                return Err(DbError::InvalidName {
                    kind: "column type",
                    reason: "numeric scale must be 0 to the precision",
                });
            }
        }
        Ok(())
    }

    /// The type as `format_type` names it, which is also how a statement writes it
    /// (`numeric(18,2)`).
    pub fn sql(self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            ColumnType::Text => "text",
            ColumnType::TextArray => "text[]",
            ColumnType::Integer => "integer",
            ColumnType::BigInt => "bigint",
            ColumnType::DoublePrecision => "double precision",
            ColumnType::Boolean => "boolean",
            ColumnType::Date => "date",
            ColumnType::Timestamptz => "timestamp with time zone",
            ColumnType::Jsonb => "jsonb",
            ColumnType::Uuid => "uuid",
            ColumnType::Bytea => "bytea",
            ColumnType::Numeric { precision, scale } => {
                return Cow::Owned(format!("numeric({precision},{scale})"));
            }
        })
    }

    /// The type a catalog column has, if it is one of these (a `numeric(p,s)` within the
    /// contract's bounds included; a bare `numeric` is not one).
    pub fn from_catalog(data_type: &str) -> Option<Self> {
        if let Some(modifier) = data_type.strip_prefix("numeric(").and_then(|m| m.strip_suffix(')')) {
            let (precision, scale) = modifier.split_once(',')?;
            let digits = |text: &str| -> Option<u8> {
                (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| text.parse().ok())
                    .flatten()
            };
            return ColumnType::numeric(digits(precision)?, digits(scale)?).ok();
        }
        Self::ALL.into_iter().find(|t| t.sql() == data_type)
    }
}

impl fmt::Display for ColumnType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.sql())
    }
}

/// A system column of the user-table template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SystemColumn {
    /// `id uuid NOT NULL`, set by the application (UUIDv7).
    Id,
    /// `tenant_id uuid NOT NULL`.
    TenantId,
    /// `created_at timestamptz NOT NULL DEFAULT now()`.
    CreatedAt,
    /// `created_by uuid`, no foreign key.
    CreatedBy,
    /// `updated_at timestamptz NOT NULL`.
    UpdatedAt,
    /// `updated_by uuid`, no foreign key.
    UpdatedBy,
}

impl SystemColumn {
    /// The template's columns, in table order.
    pub const ALL: [SystemColumn; 6] = [
        SystemColumn::Id,
        SystemColumn::TenantId,
        SystemColumn::CreatedAt,
        SystemColumn::CreatedBy,
        SystemColumn::UpdatedAt,
        SystemColumn::UpdatedBy,
    ];

    /// The column name.
    pub fn name(self) -> &'static str {
        match self {
            SystemColumn::Id => "id",
            SystemColumn::TenantId => "tenant_id",
            SystemColumn::CreatedAt => "created_at",
            SystemColumn::CreatedBy => "created_by",
            SystemColumn::UpdatedAt => "updated_at",
            SystemColumn::UpdatedBy => "updated_by",
        }
    }

    /// The column type.
    pub fn column_type(self) -> ColumnType {
        match self {
            SystemColumn::CreatedAt | SystemColumn::UpdatedAt => ColumnType::Timestamptz,
            _ => ColumnType::Uuid,
        }
    }

    /// Whether the column is `NOT NULL`.
    pub fn not_null(self) -> bool {
        !matches!(self, SystemColumn::CreatedBy | SystemColumn::UpdatedBy)
    }

    /// The default expression as the catalog shows it, if any.
    pub fn default(self) -> Option<&'static str> {
        (self == SystemColumn::CreatedAt).then_some("now()")
    }

    /// The system column named `name`.
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.name() == name)
    }

    fn definition(self) -> String {
        let mut text = format!("{} {}", quote_identifier(self.name()), self.column_type().sql());
        if self.not_null() {
            text.push_str(" NOT NULL");
        }
        if let Some(default) = self.default() {
            text.push_str(" DEFAULT ");
            text.push_str(default);
        }
        text
    }
}

/// A key of the user-table template.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TableKey {
    /// `pk_<t>`: `PRIMARY KEY (id)`.
    Primary,
    /// `tk_<t>`: `UNIQUE (tenant_id, id)`, the target of composite references.
    Tenant,
    /// `ck_<t>_tenant`: `CHECK (tenant_id = '<tenant id>'::uuid)`, the data schema's own tenant
    /// (spec p2/12). A constant: unlike a foreign key to `public.tenant`, it locks no other
    /// table, so a `DROP` of the table waits for no other tenant's writes.
    TenantCheck,
}

/// The expression of `ck_<t>_tenant` for `tenant` as PostgreSQL deparses it
/// (`pg_get_expr(conbin, conrelid)`): compare a catalog's [`CatalogConstraint::expression`] with
/// it.
pub fn tenant_check_expression(tenant: TenantId) -> String {
    format!("(tenant_id = '{}'::uuid)", tenant.as_uuid().hyphenated())
}

impl TableKey {
    /// The template's keys.
    pub const ALL: [TableKey; 3] = [TableKey::Primary, TableKey::Tenant, TableKey::TenantCheck];

    /// The key's name on `table`.
    pub fn name(self, table: &str) -> String {
        match self {
            TableKey::Primary => names::primary_key(table),
            TableKey::Tenant => names::tenant_key(table),
            TableKey::TenantCheck => names::tenant_check(table),
        }
    }

    /// The key's definition on `table` of `tenant`'s data schema, as `CREATE TABLE` and
    /// [`DdlOp::AddKey`] render it.
    pub fn definition(self, table: &str, tenant: TenantId) -> String {
        let name = quote_identifier(&self.name(table));
        match self {
            TableKey::Primary => format!("CONSTRAINT {name} PRIMARY KEY (\"id\")"),
            TableKey::Tenant => format!("CONSTRAINT {name} UNIQUE (\"tenant_id\", \"id\")"),
            // A UUID's text is hex digits and hyphens only: nothing to escape.
            TableKey::TenantCheck => format!(
                "CONSTRAINT {name} CHECK (\"tenant_id\" = '{}'::uuid)",
                tenant.as_uuid().hyphenated()
            ),
        }
    }
}

/// What deleting a referenced row does to a reference column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OnDelete {
    /// `ON DELETE SET NULL (<column>)`: a `LOOKUP`.
    SetNull,
    /// `ON DELETE CASCADE`: a `MASTER_DETAIL`.
    Cascade,
}

/// The table a reference column points at.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceTarget {
    /// A user table in the same data schema.
    UserTable(String),
    /// A tenant table in `public` (a system collection's), never `tenant`.
    PublicTable(String),
}

/// One DDL operation on the transaction's own data schema. A closed set: every statement is
/// rendered by `kn-db` from these values.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DdlOp {
    /// `CREATE SCHEMA IF NOT EXISTS <schema> AUTHORIZATION kn_platform`.
    CreateSchema,
    /// `CREATE TABLE` with the template's system columns and keys. Row-level security and the
    /// policy are [`DdlOp::EnableRls`] and [`DdlOp::CreatePolicy`].
    CreateTable {
        /// The table.
        table: String,
    },
    /// One template column on a table that lacks it.
    AddSystemColumn {
        /// The table.
        table: String,
        /// The column.
        column: SystemColumn,
    },
    /// One template key on a table that lacks it.
    AddKey {
        /// The table.
        table: String,
        /// The key.
        key: TableKey,
    },
    /// A field column: nullable, no default, no `CHECK`.
    AddColumn {
        /// The table.
        table: String,
        /// The column (snake_case, not a system column).
        column: String,
        /// Its type.
        column_type: ColumnType,
    },
    /// Drops a field column; its foreign key and indexes go with it.
    DropColumn {
        /// The table.
        table: String,
        /// The column (not a system column).
        column: String,
    },
    /// `fk_<t>_<c>`: `FOREIGN KEY (tenant_id, <column>) REFERENCES <target> (tenant_id, id)`.
    AddReference {
        /// The table.
        table: String,
        /// The reference column.
        column: String,
        /// The referenced table.
        target: ReferenceTarget,
        /// `SET NULL (<column>)` or `CASCADE`.
        on_delete: OnDelete,
    },
    /// `ix_<t>_<c>` or, when `unique`, `uq_<t>_<c>` on `(tenant_id, <column>)`.
    CreateIndex {
        /// The table.
        table: String,
        /// The column.
        column: String,
        /// A unique index.
        unique: bool,
    },
    /// Drops the index [`DdlOp::CreateIndex`] made.
    DropIndex {
        /// The table.
        table: String,
        /// The column.
        column: String,
        /// The unique index.
        unique: bool,
    },
    /// `uc_<t>_<h>` ([`names::unique_key`]): `CREATE UNIQUE INDEX … ON <table> (tenant_id,
    /// <c1>, …)`, `NULLS DISTINCT` (spec p2/05, Unique constraints contract). Rows that already
    /// repeat a key fail it with `23505` ([`DbError::UniqueViolation`] naming the index).
    CreateUniqueKey {
        /// The table.
        table: String,
        /// 1 to 31 distinct columns, in index order: field columns or the audit columns
        /// (`created_at`, `created_by`, `updated_at`, `updated_by`), never `id` or `tenant_id`.
        columns: Vec<String>,
    },
    /// Drops the index [`DdlOp::CreateUniqueKey`] made for the same columns in the same order.
    DropUniqueKey {
        /// The table.
        table: String,
        /// The key's columns, as created.
        columns: Vec<String>,
    },
    /// `DROP TABLE` (no `CASCADE`: a reference from another table refuses it).
    DropTable {
        /// The table.
        table: String,
    },
    /// Enables and forces row-level security.
    EnableRls {
        /// The table.
        table: String,
    },
    /// The one `tenant_isolation` policy, in the contract form.
    CreatePolicy {
        /// The table.
        table: String,
    },
    /// `LOCK TABLE … IN SHARE MODE` until the transaction ends: it waits for the table's writers
    /// in flight and holds new ones, under the session's `lock_timeout` (spec p2/27: a rollup's
    /// backfill must see every child row).
    LockTableShare {
        /// The table.
        table: String,
    },
}

/// Checks a user table name: an identifier of at most 63 bytes, kebab-case allowed (as
/// [`crate::UserTable`]).
fn table_name(table: &str) -> Result<String> {
    check_identifier("table", table, &['-'])?;
    Ok(table.to_owned())
}

/// Checks a field column: lower-case snake_case, at most 63 bytes, not a system column.
fn field_column(column: &str) -> Result<String> {
    check_identifier("column", column, &[])?;
    if column.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(DbError::InvalidName {
            kind: "column",
            reason: "must be lower case",
        });
    }
    if SystemColumn::named(column).is_some() {
        return Err(DbError::InvalidName {
            kind: "column",
            reason: "is a system column",
        });
    }
    Ok(column.to_owned())
}

/// Checks a unique key's columns: 1 to 31, distinct, each a field column or an audit column.
fn unique_key_columns(columns: &[String]) -> Result<Vec<String>> {
    if columns.is_empty() || columns.len() > UNIQUE_KEY_MAX_COLUMNS {
        return Err(DbError::InvalidName {
            kind: "unique key",
            reason: "must have 1 to 31 columns",
        });
    }
    let mut seen = BTreeSet::new();
    for column in columns {
        match SystemColumn::named(column) {
            Some(SystemColumn::Id | SystemColumn::TenantId) => {
                return Err(DbError::InvalidName {
                    kind: "column",
                    reason: "id and tenant_id cannot be part of a unique key",
                });
            }
            Some(_) => {}
            None => {
                field_column(column)?;
            }
        }
        if !seen.insert(column.as_str()) {
            return Err(DbError::InvalidName {
                kind: "unique key",
                reason: "lists a column twice",
            });
        }
    }
    Ok(columns.to_vec())
}

/// Checks a `public` reference target: a lower-case snake_case table other than `tenant`.
fn public_table(table: &str) -> Result<String> {
    check_identifier("table", table, &[])?;
    if table.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(DbError::InvalidName {
            kind: "table",
            reason: "must be lower case",
        });
    }
    if table == "tenant" {
        return Err(DbError::InvalidName {
            kind: "table",
            reason: "tenant has no tenant_id to compose a reference key with",
        });
    }
    Ok(table.to_owned())
}

/// The statements of `op` on `scope`'s data schema. Pure: [`DdlSession::apply`] runs exactly
/// these. The tenant id is rendered into `ck_<t>_tenant` only.
pub fn render(scope: &TenantScope, op: &DdlOp) -> Result<Vec<String>> {
    let schema = scope.data_schema();
    let tenant = scope.id();
    let qualified = |table: &str| format!("{}.{}", schema.quoted(), quote_identifier(table));
    let q = quote_identifier;
    Ok(match op {
        DdlOp::CreateSchema => vec![format!(
            "CREATE SCHEMA IF NOT EXISTS {} AUTHORIZATION {PLATFORM_ROLE}",
            schema.quoted()
        )],
        DdlOp::CreateTable { table } => {
            let table = table_name(table)?;
            let mut parts: Vec<String> = SystemColumn::ALL.iter().map(|c| c.definition()).collect();
            parts.extend(TableKey::ALL.iter().map(|k| k.definition(&table, tenant)));
            vec![format!("CREATE TABLE {} ({})", qualified(&table), parts.join(", "))]
        }
        DdlOp::AddSystemColumn { table, column } => {
            let table = table_name(table)?;
            vec![format!(
                "ALTER TABLE {} ADD COLUMN {}",
                qualified(&table),
                column.definition()
            )]
        }
        DdlOp::AddKey { table, key } => {
            let table = table_name(table)?;
            vec![format!(
                "ALTER TABLE {} ADD {}",
                qualified(&table),
                key.definition(&table, tenant)
            )]
        }
        DdlOp::AddColumn {
            table,
            column,
            column_type,
        } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            column_type.check()?;
            vec![format!(
                "ALTER TABLE {} ADD COLUMN {} {}",
                qualified(&table),
                q(&column),
                column_type.sql()
            )]
        }
        DdlOp::DropColumn { table, column } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            vec![format!("ALTER TABLE {} DROP COLUMN {}", qualified(&table), q(&column))]
        }
        DdlOp::AddReference {
            table,
            column,
            target,
            on_delete,
        } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            let target = match target {
                ReferenceTarget::UserTable(t) => qualified(&table_name(t)?),
                ReferenceTarget::PublicTable(t) => format!("\"public\".{}", q(&public_table(t)?)),
            };
            let action = match on_delete {
                OnDelete::SetNull => format!("SET NULL ({})", q(&column)),
                OnDelete::Cascade => "CASCADE".to_owned(),
            };
            vec![format!(
                "ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY (\"tenant_id\", {}) REFERENCES {target} (\"tenant_id\", \"id\") ON DELETE {action}",
                qualified(&table),
                q(&names::reference(&table, &column)),
                q(&column),
            )]
        }
        DdlOp::CreateIndex { table, column, unique } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            let (kind, name) = if *unique {
                ("UNIQUE INDEX", names::unique(&table, &column))
            } else {
                ("INDEX", names::index(&table, &column))
            };
            vec![format!(
                "CREATE {kind} {} ON {} (\"tenant_id\", {})",
                q(&name),
                qualified(&table),
                q(&column)
            )]
        }
        DdlOp::DropIndex { table, column, unique } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            let name = if *unique {
                names::unique(&table, &column)
            } else {
                names::index(&table, &column)
            };
            vec![format!("DROP INDEX {}.{}", schema.quoted(), q(&name))]
        }
        DdlOp::CreateUniqueKey { table, columns } => {
            let table = table_name(table)?;
            let columns = unique_key_columns(columns)?;
            let list: Vec<String> = columns.iter().map(|c| q(c)).collect();
            vec![format!(
                "CREATE UNIQUE INDEX {} ON {} (\"tenant_id\", {})",
                q(&names::unique_key(&table, &columns)),
                qualified(&table),
                list.join(", ")
            )]
        }
        DdlOp::DropUniqueKey { table, columns } => {
            let table = table_name(table)?;
            let columns = unique_key_columns(columns)?;
            vec![format!(
                "DROP INDEX {}.{}",
                schema.quoted(),
                q(&names::unique_key(&table, &columns))
            )]
        }
        DdlOp::DropTable { table } => {
            let table = table_name(table)?;
            vec![format!("DROP TABLE {}", qualified(&table))]
        }
        DdlOp::EnableRls { table } => {
            let table = qualified(&table_name(table)?);
            vec![
                format!("ALTER TABLE {table} ENABLE ROW LEVEL SECURITY"),
                format!("ALTER TABLE ONLY {table} FORCE ROW LEVEL SECURITY"),
            ]
        }
        DdlOp::CreatePolicy { table } => {
            let table = qualified(&table_name(table)?);
            let expression = policy_expression("tenant_id");
            vec![format!(
                "CREATE POLICY {} ON {table} FOR ALL USING {expression} WITH CHECK {expression}",
                names::POLICY
            )]
        }
        DdlOp::LockTableShare { table } => {
            vec![format!("LOCK TABLE {} IN SHARE MODE", qualified(&table_name(table)?))]
        }
    })
}

/// What a data schema holds, read by [`DdlSession::catalog`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataCatalog {
    /// Whether the schema exists.
    pub schema_exists: bool,
    /// Its tables, by name.
    pub tables: BTreeMap<String, CatalogTable>,
}

/// One table of a data schema.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CatalogTable {
    /// The owner role.
    pub owner: String,
    /// Row-level security is enabled.
    pub rls_enabled: bool,
    /// Row-level security is forced.
    pub rls_forced: bool,
    /// The columns, in table order.
    pub columns: Vec<CatalogColumn>,
    /// The constraints, by name.
    pub constraints: Vec<CatalogConstraint>,
    /// The indexes, by name, those that back a constraint included.
    pub indexes: Vec<CatalogIndex>,
    /// The policies, by name.
    pub policies: Vec<CatalogPolicy>,
}

impl CatalogTable {
    /// The column named `name`.
    pub fn column(&self, name: &str) -> Option<&CatalogColumn> {
        self.columns.iter().find(|c| c.name == name)
    }

    /// The constraint named `name`.
    pub fn constraint(&self, name: &str) -> Option<&CatalogConstraint> {
        self.constraints.iter().find(|c| c.name == name)
    }

    /// The index named `name`.
    pub fn index(&self, name: &str) -> Option<&CatalogIndex> {
        self.indexes.iter().find(|i| i.name == name)
    }

    /// The policy named `name`.
    pub fn policy(&self, name: &str) -> Option<&CatalogPolicy> {
        self.policies.iter().find(|p| p.name == name)
    }
}

/// One column.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogColumn {
    /// The name.
    pub name: String,
    /// The type as `format_type` names it (compare with [`ColumnType::sql`]).
    pub data_type: String,
    /// `NOT NULL`.
    pub not_null: bool,
    /// The default expression.
    pub default: Option<String>,
}

/// A constraint's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstraintKind {
    /// `PRIMARY KEY`.
    PrimaryKey,
    /// `UNIQUE`.
    Unique,
    /// `FOREIGN KEY`.
    ForeignKey,
    /// `CHECK`.
    Check,
    /// Anything else (exclusion, trigger).
    Other,
}

/// A foreign key's `ON DELETE` action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatalogOnDelete {
    /// `NO ACTION`.
    NoAction,
    /// `RESTRICT`.
    Restrict,
    /// `CASCADE`.
    Cascade,
    /// `SET NULL`, on the columns of [`CatalogConstraint::set_null_columns`] (all when empty).
    SetNull,
    /// `SET DEFAULT`.
    SetDefault,
}

/// One constraint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogConstraint {
    /// The name.
    pub name: String,
    /// The kind.
    pub kind: ConstraintKind,
    /// Its columns, in key order.
    pub columns: Vec<String>,
    /// A foreign key's referenced `(schema, table)`.
    pub references: Option<(String, String)>,
    /// A foreign key's referenced columns, in key order.
    pub referenced_columns: Vec<String>,
    /// A foreign key's `ON DELETE`.
    pub on_delete: Option<CatalogOnDelete>,
    /// The columns of `ON DELETE SET NULL (…)`.
    pub set_null_columns: Vec<String>,
    /// A `CHECK`'s expression as `pg_get_expr` deparses it (compare with
    /// [`tenant_check_expression`]).
    pub expression: Option<String>,
}

/// One index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogIndex {
    /// The name.
    pub name: String,
    /// A unique index.
    pub unique: bool,
    /// Its key columns, in order (empty for an expression index).
    pub columns: Vec<String>,
    /// Whether it backs a constraint (a primary key or unique constraint).
    pub backs_constraint: bool,
}

/// One policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogPolicy {
    /// The name.
    pub name: String,
    /// Whether it is the contract's form on `tenant_id`: `FOR ALL TO PUBLIC`, permissive,
    /// `USING` and `WITH CHECK` the contract expression.
    pub contract_form: bool,
}

/// A DDL session on a tenant's data schema. [`crate::TenantTx::ddl`] is the only way to get
/// one; it borrows the transaction until [`DdlSession::finish`].
#[must_use = "a DdlSession dropped unfinished poisons its transaction; call finish()"]
pub struct DdlSession<'t, 'db> {
    tx: &'t mut TenantTx<'db>,
    /// The `lock_timeout` in force in this session.
    lock_timeout: Duration,
    /// The `lock_timeout`, in milliseconds, the session found, on a transaction with a deadline.
    restore_lock_timeout: Option<i64>,
}

impl fmt::Debug for DdlSession<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DdlSession")
            .field("schema", self.tx.data_schema())
            .finish_non_exhaustive()
    }
}

impl<'t, 'db> DdlSession<'t, 'db> {
    /// Opens the session: `SET LOCAL lock_timeout`, `SET LOCAL ROLE kn_platform`, then the
    /// tenant's advisory lock, in one message. The transaction is poisoned until
    /// [`DdlSession::finish`]: an open that fails leaves it so.
    pub(crate) async fn open(tx: &'t mut TenantTx<'db>, lock_timeout: Duration) -> Result<Self> {
        tx.set_poisoned(true);
        let deadline = tx.deadline();
        let lock_timeout = capped(deadline, lock_timeout)?;
        // Only numbers and a constant are interpolated.
        let sql = format!(
            "SET LOCAL lock_timeout = '{}'; SET LOCAL ROLE {PLATFORM_ROLE}; \
             SELECT pg_advisory_xact_lock({DDL_LOCK_CLASS}, {})",
            millis(lock_timeout),
            ddl_lock_key(tx.tenant()),
        );
        let span = tx.span().clone();
        let restore_lock_timeout = bounded(deadline, async {
            before_session_statement(tx, lock_timeout).await?;
            let found = match deadline {
                Some(_) => Some(
                    sqlx::query_scalar(
                        "SELECT setting::bigint FROM pg_catalog.pg_settings WHERE name = 'lock_timeout'",
                    )
                    .fetch_one(tx.raw())
                    .await?,
                ),
                None => None,
            };
            tx.raw().execute(AssertSqlSafe(sql)).await?;
            Ok::<_, sqlx::Error>(found)
        })
        .instrument(span)
        .await?;
        Ok(Self {
            tx,
            lock_timeout,
            restore_lock_timeout,
        })
    }

    /// The data schema this session changes.
    pub fn schema(&self) -> &SchemaName {
        self.tx.data_schema()
    }

    /// Takes the one platform lock for DDL on a shared `public` target ([`PUBLIC_DDL_LOCK_CLASS`],
    /// held until the transaction ends), before the [`DdlOp`]s that name such a target (spec
    /// p2/31 R30). `kn-db` cannot know a target: the caller decides. `lock_timeout` becomes
    /// `timeout`, capped by what the deadline leaves, for this lock and every later
    /// [`Self::apply`] until [`Self::finish`]. A lock not granted in time fails with
    /// [`DbError::LockTimeout`], and the transaction then has only to roll back.
    pub async fn lock_public_targets(&mut self, timeout: Duration) -> Result<()> {
        let deadline = self.tx.deadline();
        let timeout = capped(deadline, timeout)?;
        self.lock_timeout = timeout;
        // Only numbers and constants are interpolated.
        let sql = format!(
            "SET LOCAL lock_timeout = '{}'; \
             SELECT pg_advisory_xact_lock({PUBLIC_DDL_LOCK_CLASS}, {PUBLIC_DDL_LOCK_KEY})",
            millis(timeout),
        );
        let span = self.tx.span().clone();
        let tx = &mut *self.tx;
        bounded(deadline, async {
            before_session_statement(tx, timeout).await?;
            tx.raw().execute(AssertSqlSafe(sql)).await
        })
        .instrument(span)
        .await?;
        Ok(())
    }

    /// Runs `op` on the data schema.
    pub async fn apply(&mut self, op: &DdlOp) -> Result<()> {
        let statements = render(self.tx.scope(), op)?;
        let deadline = self.tx.deadline();
        let lock_timeout = self.lock_timeout;
        let span = self.tx.span().clone();
        for statement in statements {
            tracing::debug!(parent: &span, statement = %statement, "ddl");
            let tx = &mut *self.tx;
            bounded(deadline, async {
                before_session_statement(tx, lock_timeout).await?;
                tx.raw().execute(AssertSqlSafe(statement)).await
            })
            .instrument(span.clone())
            .await?;
        }
        Ok(())
    }

    /// What the data schema holds: every table with its columns, constraints, indexes,
    /// row-level security and policies.
    pub async fn catalog(&mut self) -> Result<DataCatalog> {
        let schema = self.tx.data_schema().as_str().to_owned();
        let deadline = self.tx.deadline();
        let lock_timeout = self.lock_timeout;
        let span = self.tx.span().clone();
        let tx = &mut *self.tx;
        bounded(deadline, async {
            before_session_statement(tx, lock_timeout).await?;
            read_catalog(tx, &schema).await
        })
        .instrument(span)
        .await
    }

    /// Ends the session: back to the app role and the `lock_timeout` the session found, or, on
    /// a transaction without a deadline, the default. The transaction is usable again.
    pub async fn finish(self) -> Result<()> {
        // Only a number is interpolated.
        let sql = match self.restore_lock_timeout {
            Some(found) => Cow::Owned(format!("SET LOCAL ROLE NONE; SET LOCAL lock_timeout = '{found}'")),
            None => Cow::Borrowed("SET LOCAL ROLE NONE; SET LOCAL lock_timeout TO DEFAULT"),
        };
        let deadline = self.tx.deadline();
        let lock_timeout = self.lock_timeout;
        let span = self.tx.span().clone();
        let tx = self.tx;
        bounded(deadline, async {
            before_session_statement(tx, lock_timeout).await?;
            tx.raw().execute(AssertSqlSafe(sql)).await
        })
        .instrument(span)
        .await?;
        tx.set_poisoned(false);
        Ok(())
    }
}

/// `timeout`, or what `deadline` leaves if that is less. An elapsed deadline is refused.
fn capped(deadline: Option<Instant>, timeout: Duration) -> Result<Duration> {
    match deadline {
        Some(deadline) => Ok(timeout.min(remaining(deadline)?)),
        None => Ok(timeout),
    }
}

/// The transaction's per-statement step for a session statement, whose lock wait must end at
/// `lock_timeout` and not at the statement limit.
async fn before_session_statement(
    tx: &mut TenantTx<'_>,
    lock_timeout: Duration,
) -> std::result::Result<(), sqlx::Error> {
    let deadline = tx.deadline();
    let limit = tx
        .statement_limit()
        .map(|limit| lock_statement_limit(limit, lock_timeout));
    before_statement(tx.raw(), deadline, limit).await
}

fn on_delete(code: &str) -> Option<CatalogOnDelete> {
    Some(match code {
        "a" => CatalogOnDelete::NoAction,
        "r" => CatalogOnDelete::Restrict,
        "c" => CatalogOnDelete::Cascade,
        "n" => CatalogOnDelete::SetNull,
        "d" => CatalogOnDelete::SetDefault,
        _ => return None,
    })
}

async fn read_catalog(tx: &mut TenantTx<'_>, schema: &str) -> Result<DataCatalog> {
    let conn = tx.raw();
    let schema_exists: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)")
        .bind(schema)
        .fetch_one(&mut *conn)
        .await?;
    let mut catalog = DataCatalog {
        schema_exists,
        tables: BTreeMap::new(),
    };
    if !schema_exists {
        return Ok(catalog);
    }
    for row in sqlx::query(
        "SELECT c.relname::text AS name, pg_get_userbyid(c.relowner)::text AS owner, \
                c.relrowsecurity AS rls, c.relforcerowsecurity AS forced \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        catalog.tables.insert(
            row.try_get("name")?,
            CatalogTable {
                owner: row.try_get("owner")?,
                rls_enabled: row.try_get("rls")?,
                rls_forced: row.try_get("forced")?,
                ..CatalogTable::default()
            },
        );
    }
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, a.attname::text AS name, \
                format_type(a.atttypid, a.atttypmod) AS data_type, a.attnotnull AS not_null, \
                pg_get_expr(d.adbin, d.adrelid) AS default_value \
         FROM pg_attribute a \
         JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
         WHERE n.nspname = $1 AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped \
         ORDER BY c.relname, a.attnum",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table: String = row.try_get("table_name")?;
        if let Some(t) = catalog.tables.get_mut(&table) {
            t.columns.push(CatalogColumn {
                name: row.try_get("name")?,
                data_type: row.try_get("data_type")?,
                not_null: row.try_get("not_null")?,
                default: row.try_get("default_value")?,
            });
        }
    }
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, k.conname::text AS name, k.contype::text AS kind, \
                ARRAY(SELECT a.attname::text FROM unnest(k.conkey) WITH ORDINALITY u(n, i) \
                      JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY u.i) AS columns, \
                fn.nspname::text AS references_schema, f.relname::text AS references_table, \
                ARRAY(SELECT a.attname::text FROM unnest(coalesce(k.confkey, '{}')) WITH ORDINALITY u(n, i) \
                      JOIN pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = u.n ORDER BY u.i) \
                    AS referenced_columns, \
                ARRAY(SELECT a.attname::text FROM unnest(coalesce(k.confdelsetcols, '{}')) WITH ORDINALITY u(n, i) \
                      JOIN pg_attribute a ON a.attrelid = k.conrelid AND a.attnum = u.n ORDER BY u.i) \
                    AS set_null_columns, \
                k.confdeltype::text AS on_delete, \
                CASE WHEN k.contype = 'c' THEN pg_get_expr(k.conbin, k.conrelid) END AS expression \
         FROM pg_constraint k \
         JOIN pg_class c ON c.oid = k.conrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_class f ON f.oid = k.confrelid \
         LEFT JOIN pg_namespace fn ON fn.oid = f.relnamespace \
         WHERE n.nspname = $1 \
         ORDER BY c.relname, k.conname",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table: String = row.try_get("table_name")?;
        let kind: String = row.try_get("kind")?;
        let references_schema: Option<String> = row.try_get("references_schema")?;
        let references_table: Option<String> = row.try_get("references_table")?;
        let on_delete_code: Option<String> = row.try_get("on_delete")?;
        let kind = match kind.as_str() {
            "p" => ConstraintKind::PrimaryKey,
            "u" => ConstraintKind::Unique,
            "f" => ConstraintKind::ForeignKey,
            "c" => ConstraintKind::Check,
            _ => ConstraintKind::Other,
        };
        if let Some(t) = catalog.tables.get_mut(&table) {
            t.constraints.push(CatalogConstraint {
                name: row.try_get("name")?,
                kind,
                columns: row.try_get("columns")?,
                references: references_schema.zip(references_table),
                referenced_columns: row.try_get("referenced_columns")?,
                on_delete: if kind == ConstraintKind::ForeignKey {
                    on_delete_code.as_deref().and_then(on_delete)
                } else {
                    None
                },
                set_null_columns: row.try_get("set_null_columns")?,
                expression: row.try_get("expression")?,
            });
        }
    }
    for row in sqlx::query(
        "SELECT t.relname::text AS table_name, i.relname::text AS name, x.indisunique AS is_unique, \
                ARRAY(SELECT a.attname::text FROM unnest(x.indkey::int2[]) WITH ORDINALITY u(n, o) \
                      JOIN pg_attribute a ON a.attrelid = x.indrelid AND a.attnum = u.n ORDER BY u.o) AS columns, \
                EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = x.indexrelid \
                        AND k.contype IN ('p', 'u', 'x')) AS backs_constraint \
         FROM pg_index x \
         JOIN pg_class i ON i.oid = x.indexrelid JOIN pg_class t ON t.oid = x.indrelid \
         JOIN pg_namespace n ON n.oid = t.relnamespace \
         WHERE n.nspname = $1 \
         ORDER BY t.relname, i.relname",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table: String = row.try_get("table_name")?;
        if let Some(t) = catalog.tables.get_mut(&table) {
            t.indexes.push(CatalogIndex {
                name: row.try_get("name")?,
                unique: row.try_get("is_unique")?,
                columns: row.try_get("columns")?,
                backs_constraint: row.try_get("backs_constraint")?,
            });
        }
    }
    let contract = contract_policy(conn).await?;
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, p.polname::text AS name, p.polcmd::text AS command, \
                p.polpermissive AS permissive, p.polroles = '{0}'::oid[] AS public, \
                pg_get_expr(p.polqual, p.polrelid) AS using_expr, \
                pg_get_expr(p.polwithcheck, p.polrelid) AS check_expr \
         FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 ORDER BY c.relname, p.polname",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table: String = row.try_get("table_name")?;
        let command: String = row.try_get("command")?;
        let permissive: bool = row.try_get("permissive")?;
        let public: bool = row.try_get("public")?;
        let using: Option<String> = row.try_get("using_expr")?;
        let check: Option<String> = row.try_get("check_expr")?;
        let contract_form =
            command == "*" && permissive && public && contract.is_some() && using == contract && check == contract;
        if let Some(t) = catalog.tables.get_mut(&table) {
            t.policies.push(CatalogPolicy {
                name: row.try_get("name")?,
                contract_form,
            });
        }
    }
    Ok(catalog)
}

/// The contract policy on `tenant_id` as this server deparses it: written on a scratch temp
/// table inside a savepoint that is rolled back. `None` when `kn_pinned_tenant()` is missing.
pub(crate) async fn contract_policy(conn: &mut sqlx::PgConnection) -> std::result::Result<Option<String>, sqlx::Error> {
    conn.execute("SAVEPOINT kn_policy_probe").await?;
    let expression = policy_expression("tenant_id");
    let probe = format!(
        "CREATE TEMP TABLE kn_policy_probe (tenant_id uuid) ON COMMIT DROP; \
         CREATE POLICY probe ON pg_temp.kn_policy_probe USING {expression} WITH CHECK {expression}"
    );
    let expected = if conn.execute(AssertSqlSafe(probe)).await.is_ok() {
        sqlx::query_scalar(
            "SELECT pg_get_expr(polqual, polrelid) FROM pg_policy \
             WHERE polrelid = 'pg_temp.kn_policy_probe'::regclass",
        )
        .fetch_optional(&mut *conn)
        .await?
    } else {
        None
    };
    conn.execute("ROLLBACK TO SAVEPOINT kn_policy_probe; RELEASE SAVEPOINT kn_policy_probe")
        .await?;
    Ok(expected)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const TENANT: &str = "0192f1a2-b3c4-d5e6-f708-192a3b4c5d6e";

    fn schema() -> TenantScope {
        TenantScope::new(
            TenantId::parse(TENANT).unwrap(),
            SchemaName::parse("t_0192f1a2b3c4d5e6f708192a3b4c5d6e").unwrap(),
        )
    }

    #[test]
    fn statements_are_rendered_from_the_op() {
        let s = schema();
        let one = |op: DdlOp| render(&s, &op).unwrap().join(";\n");
        assert_eq!(
            one(DdlOp::CreateSchema),
            r#"CREATE SCHEMA IF NOT EXISTS "t_0192f1a2b3c4d5e6f708192a3b4c5d6e" AUTHORIZATION kn_platform"#
        );
        assert_eq!(
            one(DdlOp::CreateTable {
                table: "work-orders".into()
            }),
            "CREATE TABLE \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"work-orders\" (\"id\" uuid NOT NULL, \
             \"tenant_id\" uuid NOT NULL, \"created_at\" timestamp with time zone NOT NULL DEFAULT now(), \
             \"created_by\" uuid, \"updated_at\" timestamp with time zone NOT NULL, \"updated_by\" uuid, \
             CONSTRAINT \"pk_work-orders\" PRIMARY KEY (\"id\"), \
             CONSTRAINT \"tk_work-orders\" UNIQUE (\"tenant_id\", \"id\"), \
             CONSTRAINT \"ck_work-orders_tenant\" CHECK (\"tenant_id\" = '0192f1a2-b3c4-d5e6-f708-192a3b4c5d6e'::uuid))"
        );
        assert_eq!(
            one(DdlOp::AddColumn {
                table: "orders".into(),
                column: "due_on".into(),
                column_type: ColumnType::Date,
            }),
            r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" ADD COLUMN "due_on" date"#
        );
        assert_eq!(
            one(DdlOp::AddColumn {
                table: "orders".into(),
                column: "choices".into(),
                column_type: ColumnType::TextArray,
            }),
            r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" ADD COLUMN "choices" text[]"#
        );
        assert_eq!(
            one(DdlOp::AddReference {
                table: "lines".into(),
                column: "order_id".into(),
                target: ReferenceTarget::UserTable("orders".into()),
                on_delete: OnDelete::Cascade,
            }),
            "ALTER TABLE \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"lines\" ADD CONSTRAINT \"fk_lines_order_id\" \
             FOREIGN KEY (\"tenant_id\", \"order_id\") REFERENCES \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"orders\" \
             (\"tenant_id\", \"id\") ON DELETE CASCADE"
        );
        assert_eq!(
            one(DdlOp::AddReference {
                table: "lines".into(),
                column: "owner".into(),
                target: ReferenceTarget::PublicTable("platform_user".into()),
                on_delete: OnDelete::SetNull,
            }),
            "ALTER TABLE \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"lines\" ADD CONSTRAINT \"fk_lines_owner\" \
             FOREIGN KEY (\"tenant_id\", \"owner\") REFERENCES \"public\".\"platform_user\" (\"tenant_id\", \"id\") \
             ON DELETE SET NULL (\"owner\")"
        );
        assert_eq!(
            one(DdlOp::CreateIndex {
                table: "lines".into(),
                column: "sku".into(),
                unique: true,
            }),
            r#"CREATE UNIQUE INDEX "uq_lines_sku" ON "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."lines" ("tenant_id", "sku")"#
        );
        assert_eq!(
            one(DdlOp::LockTableShare { table: "lines".into() }),
            r#"LOCK TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."lines" IN SHARE MODE"#
        );
        assert_eq!(
            one(DdlOp::DropIndex {
                table: "lines".into(),
                column: "sku".into(),
                unique: false,
            }),
            r#"DROP INDEX "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."ix_lines_sku""#
        );
        assert_eq!(
            one(DdlOp::EnableRls { table: "lines".into() }),
            "ALTER TABLE \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"lines\" ENABLE ROW LEVEL SECURITY;\n\
             ALTER TABLE ONLY \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"lines\" FORCE ROW LEVEL SECURITY"
        );
        assert!(one(DdlOp::CreatePolicy { table: "lines".into() }).starts_with(
            "CREATE POLICY tenant_isolation ON \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"lines\" FOR ALL USING \
             (tenant_id = COALESCE((SELECT kn_pinned_tenant())"
        ));
    }

    #[test]
    fn identifiers_are_validated() {
        let s = schema();
        for op in [
            DdlOp::CreateTable {
                table: "x\".\"public\".\"tenant".into(),
            },
            DdlOp::CreateTable { table: String::new() },
            DdlOp::CreateTable { table: "t".repeat(64) },
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "Name".into(),
                column_type: ColumnType::Text,
            },
            DdlOp::AddColumn {
                table: "orders".into(),
                column: "tenant_id".into(),
                column_type: ColumnType::Uuid,
            },
            DdlOp::DropColumn {
                table: "orders".into(),
                column: "id".into(),
            },
            DdlOp::AddReference {
                table: "orders".into(),
                column: "tenant_ref".into(),
                target: ReferenceTarget::PublicTable("tenant".into()),
                on_delete: OnDelete::SetNull,
            },
            DdlOp::AddReference {
                table: "orders".into(),
                column: "x".into(),
                target: ReferenceTarget::PublicTable("pg_catalog\".\"pg_class".into()),
                on_delete: OnDelete::SetNull,
            },
        ] {
            assert!(render(&s, &op).is_err(), "{op:?} must be refused");
        }
    }

    /// Spec p2/12 R1: the template's `CREATE TABLE` has no foreign key to `public.tenant`; the
    /// tenant is pinned by `ck_<t>_tenant` with the scope's own tenant.
    #[test]
    fn create_table_has_no_tenant_foreign_key() {
        let s = schema();
        let sql = render(&s, &DdlOp::CreateTable { table: "orders".into() })
            .unwrap()
            .join(";\n");
        assert!(!sql.contains("FOREIGN KEY"), "{sql}");
        assert!(!sql.contains("\"tenant\""), "{sql}");
        assert!(!sql.contains("fk_orders_tenant"), "{sql}");
        assert!(
            sql.ends_with(&format!(
                "CONSTRAINT \"ck_orders_tenant\" CHECK (\"tenant_id\" = '{TENANT}'::uuid))"
            )),
            "{sql}"
        );
        // Another tenant's scope renders its own id.
        let other = TenantScope::new(TenantId::generate(), s.data_schema().clone());
        let sql = render(&other, &DdlOp::CreateTable { table: "orders".into() })
            .unwrap()
            .join(";\n");
        assert!(sql.contains(&other.id().to_string()) && !sql.contains(TENANT), "{sql}");
    }

    /// Spec p2/12 R7: the template's keys are `pk_<t>`, `tk_<t>` and `ck_<t>_tenant`; `AddKey`
    /// adds the check to an existing table with the session's tenant, and the catalog form of
    /// its expression is [`tenant_check_expression`].
    #[test]
    fn table_keys_are_the_template() {
        let s = schema();
        let names: Vec<String> = TableKey::ALL.iter().map(|k| k.name("orders")).collect();
        assert_eq!(names, ["pk_orders", "tk_orders", "ck_orders_tenant"]);
        assert_eq!(names::tenant_check("orders"), "ck_orders_tenant");
        assert_eq!(names::tenant_check(&"a".repeat(63)).len(), 63);
        assert_eq!(
            render(
                &s,
                &DdlOp::AddKey {
                    table: "orders".into(),
                    key: TableKey::TenantCheck
                }
            )
            .unwrap(),
            [format!(
                "ALTER TABLE \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"orders\" ADD CONSTRAINT \"ck_orders_tenant\" \
                 CHECK (\"tenant_id\" = '{TENANT}'::uuid)"
            )]
        );
        assert_eq!(
            tenant_check_expression(s.id()),
            format!("(tenant_id = '{TENANT}'::uuid)")
        );
    }

    /// Spec p1/07, Storage contract item 9: a long name keeps its first bytes and a hash.
    #[test]
    fn object_names_are_bounded() {
        assert_eq!(names::primary_key("orders"), "pk_orders");
        assert_eq!(names::reference("orders", "owner_id"), "fk_orders_owner_id");
        let table = "a".repeat(63);
        let name = names::unique(&table, "customer_reference_number");
        assert_eq!(name.len(), 63);
        assert!(name.starts_with(&format!("uq_{}", "a".repeat(51))), "{name}");
        let digest = Sha256::digest(format!("uq_{table}_customer_reference_number").as_bytes());
        let hex: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        assert!(name.ends_with(&format!("_{hex}")), "{name}");
        assert_ne!(name, names::unique(&table, "customer_reference_numbe2"));
        assert_eq!(names::bounded(&"x".repeat(63)), "x".repeat(63));
    }

    #[test]
    fn a_deadline_caps_a_lock_timeout() {
        let long = Duration::from_secs(3600);
        assert_eq!(capped(None, long).unwrap(), long);
        let near = Instant::now() + Duration::from_secs(60);
        assert!(capped(Some(near), long).unwrap() <= Duration::from_secs(60));
        let far = Instant::now() + long;
        assert_eq!(
            capped(Some(far), Duration::from_secs(1)).unwrap(),
            Duration::from_secs(1)
        );
        assert!(matches!(
            capped(Some(Instant::now()), long),
            Err(DbError::SecurityBoundary(_))
        ));
    }

    #[test]
    fn lock_key_is_stable_per_tenant() {
        let a = TenantId::parse("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").unwrap();
        let b = TenantId::parse("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d7").unwrap();
        assert_eq!(ddl_lock_key(a), ddl_lock_key(a));
        assert_ne!(ddl_lock_key(a), ddl_lock_key(b));
    }

    #[test]
    fn column_types_round_trip_through_the_catalog_name() {
        for t in ColumnType::ALL.into_iter().chain([ColumnType::Numeric {
            precision: 18,
            scale: 2,
        }]) {
            assert_eq!(ColumnType::from_catalog(&t.sql()), Some(t));
        }
        assert_eq!(ColumnType::TextArray.sql(), "text[]");
        assert_eq!(ColumnType::from_catalog("text[]"), Some(ColumnType::TextArray));
        assert_eq!(ColumnType::from_catalog("text[][]"), None);
        assert_eq!(ColumnType::from_catalog("character varying(36)"), None);
        let money = ColumnType::numeric(18, 2).unwrap();
        assert_eq!(money.sql(), "numeric(18,2)");
        assert_eq!(money.to_string(), "numeric(18,2)");
        assert_eq!(ColumnType::from_catalog("numeric(18,2)"), Some(money));
        assert_eq!(
            ColumnType::from_catalog("numeric(38,0)"),
            Some(ColumnType::Numeric {
                precision: 38,
                scale: 0
            })
        );
        for other in [
            "numeric",
            "numeric(18)",
            "numeric(39,2)",
            "numeric(2,3)",
            "numeric(+1,0)",
            "numeric(18, 2)",
        ] {
            assert_eq!(ColumnType::from_catalog(other), None, "{other}");
        }
    }

    /// Spec p2/05: precision 1 to 38, scale 0 to the precision; anything else never reaches
    /// the database.
    #[test]
    fn numeric_bounds_are_checked() {
        let s = schema();
        for (precision, scale) in [(1, 0), (1, 1), (38, 0), (38, 38), (18, 2)] {
            assert!(ColumnType::numeric(precision, scale).is_ok(), "{precision},{scale}");
        }
        for (precision, scale) in [(0, 0), (39, 2), (2, 3), (u8::MAX, 0)] {
            assert!(ColumnType::numeric(precision, scale).is_err(), "{precision},{scale}");
            let op = DdlOp::AddColumn {
                table: "orders".into(),
                column: "amount".into(),
                column_type: ColumnType::Numeric { precision, scale },
            };
            assert!(
                matches!(
                    render(&s, &op),
                    Err(DbError::InvalidName {
                        kind: "column type",
                        ..
                    })
                ),
                "{op:?} must be refused"
            );
        }
        assert_eq!(
            render(
                &s,
                &DdlOp::AddColumn {
                    table: "orders".into(),
                    column: "amount".into(),
                    column_type: ColumnType::numeric(18, 2).unwrap(),
                }
            )
            .unwrap(),
            [r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" ADD COLUMN "amount" numeric(18,2)"#]
        );
    }

    /// Spec p2/05 D6: `uc_<t>_<h>`, `<h>` the first 12 hex digits of the SHA-256 of the columns
    /// joined by `,`. Joined names that would collide differ, the order matters, a long name is
    /// bounded to 63 bytes, and the name is the same every time.
    #[test]
    fn unique_key_names_hash_the_columns() {
        let name = names::unique_key("orders", &["region", "qty"]);
        let digest = Sha256::digest(b"region,qty");
        let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        assert_eq!(name, format!("uc_orders_{hex}"));
        assert_eq!(
            name,
            names::unique_key("orders", &["region".to_owned(), "qty".to_owned()])
        );

        assert_ne!(
            names::unique_key("t", &["a_b", "c"]),
            names::unique_key("t", &["a", "b_c"]),
            "joined column names collide; their hashes do not"
        );
        assert_ne!(names::unique_key("t", &["a", "b"]), names::unique_key("t", &["b", "a"]));
        assert_ne!(names::unique_key("t", &["a"]), names::unique_key("u", &["a"]));

        let table = "a".repeat(63);
        let long = names::unique_key(&table, &["x"]);
        assert_eq!(long.len(), 63);
        assert!(long.starts_with("uc_aaa"), "{long}");
        assert_eq!(long, names::unique_key(&table, &["x"]));
        assert_ne!(long, names::unique_key(&table, &["y"]));
    }

    #[test]
    fn unique_keys_are_rendered_and_checked() {
        let s = schema();
        let columns = vec!["region".to_owned(), "created_at".to_owned()];
        let name = names::unique_key("orders", &columns);
        assert_eq!(
            render(
                &s,
                &DdlOp::CreateUniqueKey {
                    table: "orders".into(),
                    columns: columns.clone(),
                }
            )
            .unwrap(),
            [format!(
                r#"CREATE UNIQUE INDEX "{name}" ON "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" ("tenant_id", "region", "created_at")"#
            )]
        );
        assert_eq!(
            render(
                &s,
                &DdlOp::DropUniqueKey {
                    table: "orders".into(),
                    columns,
                }
            )
            .unwrap(),
            [format!(r#"DROP INDEX "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."{name}""#)]
        );
        let max: Vec<String> = (0..UNIQUE_KEY_MAX_COLUMNS).map(|i| format!("c{i}")).collect();
        assert!(
            render(
                &s,
                &DdlOp::CreateUniqueKey {
                    table: "orders".into(),
                    columns: max,
                }
            )
            .is_ok()
        );

        let too_many: Vec<String> = (0..=UNIQUE_KEY_MAX_COLUMNS).map(|i| format!("c{i}")).collect();
        for columns in [
            vec![],
            too_many,
            vec!["region".to_owned(), "region".to_owned()],
            vec!["id".to_owned()],
            vec!["region".to_owned(), "tenant_id".to_owned()],
            vec!["Region".to_owned()],
            vec!["x\" ON pg_class (\"oid".to_owned()],
        ] {
            for op in [
                DdlOp::CreateUniqueKey {
                    table: "orders".into(),
                    columns: columns.clone(),
                },
                DdlOp::DropUniqueKey {
                    table: "orders".into(),
                    columns: columns.clone(),
                },
            ] {
                assert!(
                    matches!(render(&s, &op), Err(DbError::InvalidName { .. })),
                    "{op:?} must be refused"
                );
            }
        }
    }
}
