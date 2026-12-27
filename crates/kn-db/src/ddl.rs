//! The DDL session (spec p1/07 Q4, spec p1/02 §9): the one scoped way to change a tenant's data
//! schema, inside the tenant's own transaction.
//!
//! [`crate::TenantTx::ddl`] sets `lock_timeout`, switches to `kn_platform` with `SET LOCAL ROLE`
//! and takes a transaction-scoped advisory lock keyed by the tenant, so a tenant's DDL is
//! serialized and never waits longer than the timeout. While the session lives it borrows the
//! transaction, so nothing else runs as `kn_platform`. It offers only [`DdlSession::catalog`]
//! (what the data schema holds) and [`DdlSession::apply`] of a closed [`DdlOp`]: `kn-db` renders
//! every statement, validates every identifier and names only the transaction's own data schema
//! (plus a `public` table as a reference target). No DML, no free SQL; the one exception is
//! `DdlOp::RebuildNodeMeter` (kn-dev spec p9/11 R10), whose fixed statements empty and rebuild a
//! quota's counter rows in `public.org_node_usage` or `public.member_quota_usage` for the session's
//! own tenant, beside the trigger `DdlOp::AddNodeMeter` installs. [`DdlSession::finish`]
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
pub use crate::policy::TreeScope;
pub(crate) use crate::policy::policy_expression;
use crate::tenant::{PG_IDENT_MAX_LEN, SchemaName, TenantId, TenantScope, check_identifier, quote_identifier};
use crate::tx::{PLATFORM_ROLE, TenantTx, before_statement, bounded, lock_statement_limit, remaining};

/// The first key of the per-tenant advisory lock every DDL session takes ("kndd" in ASCII); the
/// second is folded from the tenant id.
pub const DDL_LOCK_CLASS: i32 = 0x6B6E_6464;

/// The first key of the one platform advisory lock that DDL on a shared `public` target takes
/// ("kndp" in ASCII, spec p2/31 R30): such DDL locks the shared table for every tenant until
/// commit, so two applies must never hold those locks at once.
pub const PUBLIC_DDL_LOCK_CLASS: i32 = 0x6B6E_6470;
/// The one key of [`PUBLIC_DDL_LOCK_CLASS`]; the API takes no caller key.
pub const PUBLIC_DDL_LOCK_KEY: i32 = 1;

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
/// the table and `<c>` a column: `pk_<t>`, `tk_<t>`, `ck_<t>_tenant` (spec p2/12), `co_<t>`
/// (kn-dev spec ops/db-query-load B1), `fk_<t>_<c>`, `ix_<t>_<c>`, `uq_<t>_<c>`, and `uc_<t>_<h>`
/// for a unique key over several columns (spec p2/05 D6). A name over 63 bytes is bounded by [`names::bounded`].
pub mod names {
    use super::*;

    /// The policy every user table has.
    pub const POLICY: &str = crate::policy::POLICY;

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

    /// The creation-order index `(tenant_id, created_at, id)` every user table has (kn-dev spec
    /// ops/db-query-load B1): the default list order (spec p1/08 R11) and cursor pages read it.
    pub fn creation_order(table: &str) -> String {
        bounded(&format!("co_{table}"))
    }

    /// The `CHECK` that pins `tenant_id` to the data schema's tenant (spec p2/12).
    pub fn tenant_check(table: &str) -> String {
        bounded(&format!("ck_{table}_tenant"))
    }

    /// The node-order index `(tenant_id, org_node_id, created_at, id)` every tree-scoped table has
    /// (kn-dev spec p9/03 R15; spike 00's node-order index).
    pub fn node_order(table: &str) -> String {
        bounded(&format!("no_{table}"))
    }

    /// The `CHECK` that pins every row of a `tenant`-scoped table at the root (kn-dev spec p9/03
    /// R10).
    pub fn root_check(table: &str) -> String {
        bounded(&format!("ck_{table}_root"))
    }

    /// [`unique_key`] of a key with its scope (kn-dev spec p9/03 C9, R31): a `node` key hashes
    /// `org_node_id` before its columns, a `tenant` key is named as before.
    pub fn unique_key_scoped<S: AsRef<str>>(table: &str, columns: &[S], scope: UniqueScope) -> String {
        match scope {
            UniqueScope::Tenant => unique_key(table, columns),
            UniqueScope::Node => {
                let mut scoped = vec![crate::policy::ORG_NODE_COLUMN.to_owned()];
                scoped.extend(columns.iter().map(|c| c.as_ref().to_owned()));
                unique_key(table, &scoped)
            }
        }
    }

    /// The exclusion constraint of a range key ([`DdlOp::CreateRangeKey`], kn-dev spec p2/48
    /// R11): `rk_<t>_<h>`, where `<h>` is the first 12 hex digits of the SHA-256 of the item: its
    /// scope, its range kind, its `from` and `to` columns and its key columns, in order, each
    /// field followed by a NUL byte (so joined names cannot collide). Computed from the
    /// definition to find a constraint (reconcile, a `23P01`'s constraint), never parsed.
    pub fn range_key<S: AsRef<str>>(
        table: &str,
        key: &[S],
        from: &str,
        to: &str,
        kind: RangeKind,
        scope: UniqueScope,
    ) -> String {
        let mut hasher = Sha256::new();
        for part in [scope.tag(), kind.tag(), from, to] {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        for column in key {
            hasher.update(column.as_ref().as_bytes());
            hasher.update([0]);
        }
        let hex: String = hasher.finalize().iter().take(6).map(|b| format!("{b:02x}")).collect();
        bounded(&format!("rk_{table}_{hex}"))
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

    /// The expression index of a defined-values column's part ([`DdlOp::CreateExpressionIndex`],
    /// kn-dev spec p10/11 R34): `ex_<t>_<c>_<h>`, `<h>` the first 12 hex digits of the SHA-256 of
    /// the part's text (`set`, or `key:<key>:<cast>`). Compute it from the definition, never parse it.
    pub fn expression_index(table: &str, column: &str, part: &ExpressionPart) -> String {
        let digest = Sha256::digest(part.text().as_bytes());
        let hex: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
        bounded(&format!("ex_{table}_{column}_{hex}"))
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

/// The part of a `DEFINED_VALUES` column an expression index covers (kn-dev spec p10/11 R34).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExpressionPart {
    /// `(<c> ->> 'set')`: the pin, which finds the records of a set (R16).
    Set,
    /// `((<c> #>> '{values,<key>}')<cast>)`: one declared filter key.
    Key {
        /// The item key (`^[a-z][A-Za-z0-9_]{0,63}$`).
        key: String,
        /// The cast to the key's declared type.
        cast: KeyCast,
    },
}

/// The cast of an indexed key: only casts PostgreSQL marks immutable, so an index can hold them. A
/// date or an instant is indexed as its ISO text, which orders as the date does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyCast {
    /// No cast: text, and ISO dates and instants.
    Text,
    /// `::bigint`.
    Integer,
    /// `::numeric`.
    Numeric,
    /// `::double precision`.
    Float,
    /// `::boolean`.
    Boolean,
}

impl KeyCast {
    /// The cast's SQL suffix.
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Text => "",
            Self::Integer => "::bigint",
            Self::Numeric => "::numeric",
            Self::Float => "::double precision",
            Self::Boolean => "::boolean",
        }
    }
}

impl ExpressionPart {
    fn text(&self) -> String {
        match self {
            Self::Set => "set".to_owned(),
            Self::Key { key, cast } => format!("key:{key}:{}", cast.suffix()),
        }
    }

    /// The expression over `column` (already quoted, optionally table-qualified), as the index
    /// and every query that uses it write it.
    pub fn expression(&self, column: &str) -> Result<String> {
        Ok(match self {
            Self::Set => format!("(({column}) ->> 'set')"),
            Self::Key { key, cast } => {
                let valid = key.len() <= 64
                    && key.starts_with(|c: char| c.is_ascii_lowercase())
                    && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                if !valid {
                    return Err(DbError::InvalidName {
                        kind: "defined key",
                        reason: "a key is a lowercase letter and up to 63 letters, digits or underscores",
                    });
                }
                format!("((({column}) #>> '{{values,{key}}}'){})", cast.suffix())
            }
        })
    }
}

/// The most columns a unique key takes: PostgreSQL's 32 index columns, one taken by
/// `tenant_id` (spec p2/05, Unique constraints contract).
pub const UNIQUE_KEY_MAX_COLUMNS: usize = 31;

/// The most key columns a range key takes besides its range (kn-dev spec p2/48 R1, §5 Q4).
pub const RANGE_KEY_MAX_COLUMNS: usize = 8;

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
    /// `character(3)`: the currency code beside a money amount's minor units (spec p10/03 R3, C7).
    Char3,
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
    pub const ALL: [ColumnType; 12] = [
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
        ColumnType::Char3,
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
            ColumnType::Char3 => "character(3)",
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
    /// `erased_at timestamptz`, null until an erasure anonymizes the record (kn-dev spec p10/08
    /// R36).
    ErasedAt,
}

impl SystemColumn {
    /// The template's columns, in table order.
    pub const ALL: [SystemColumn; 7] = [
        SystemColumn::Id,
        SystemColumn::TenantId,
        SystemColumn::CreatedAt,
        SystemColumn::CreatedBy,
        SystemColumn::UpdatedAt,
        SystemColumn::UpdatedBy,
        SystemColumn::ErasedAt,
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
            SystemColumn::ErasedAt => "erased_at",
        }
    }

    /// The column type.
    pub fn column_type(self) -> ColumnType {
        match self {
            SystemColumn::CreatedAt | SystemColumn::UpdatedAt | SystemColumn::ErasedAt => ColumnType::Timestamptz,
            _ => ColumnType::Uuid,
        }
    }

    /// Whether the column is `NOT NULL`.
    pub fn not_null(self) -> bool {
        !matches!(
            self,
            SystemColumn::CreatedBy | SystemColumn::UpdatedBy | SystemColumn::ErasedAt
        )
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
    /// `ON DELETE RESTRICT`: any reference out of a ledger collection (kn-dev spec p10/04 R5), so
    /// a delete never updates or deletes an entry.
    Restrict,
}

/// Where a unique key or a unique field's index holds (kn-dev spec p9/03 R31, C15): per node
/// (`(tenant_id, org_node_id, …)`, the default of a `node` collection) or across the tenant.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UniqueScope {
    /// One value per node.
    #[default]
    Node,
    /// One value in the tenant.
    Tenant,
}

impl UniqueScope {
    /// The scope's name in a hashed item ([`names::range_key`]).
    fn tag(self) -> &'static str {
        match self {
            UniqueScope::Node => "node",
            UniqueScope::Tenant => "tenant",
        }
    }

    /// The index's leading columns after `tenant_id`.
    fn leading(self) -> &'static str {
        match self {
            UniqueScope::Node => "\"tenant_id\", \"org_node_id\"",
            UniqueScope::Tenant => "\"tenant_id\"",
        }
    }

    /// The index's leading key columns, as a catalog read lists them.
    pub fn leading_columns(self) -> &'static [&'static str] {
        match self {
            UniqueScope::Node => &["tenant_id", "org_node_id"],
            UniqueScope::Tenant => &["tenant_id"],
        }
    }
}

/// The type of a range key's `from` and `to` columns, and so its bounds (kn-dev spec p2/48 R5):
/// the stored value's meaning, not a setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RangeKind {
    /// `date` columns: `daterange(from, to, '[]')`, closed at both ends. An empty `to` is
    /// unbounded.
    Date,
    /// `timestamptz` columns: `tstzrange(from, to, '[)')`, half-open. An empty `to` is unbounded.
    DateTime,
}

impl RangeKind {
    /// The kind's name in a hashed item ([`names::range_key`]).
    fn tag(self) -> &'static str {
        match self {
            RangeKind::Date => "date",
            RangeKind::DateTime => "datetime",
        }
    }

    /// The range expression of `from` and `to` (quoted columns).
    fn expression(self, from: &str, to: &str) -> String {
        match self {
            RangeKind::Date => format!("daterange({from}, {to}, '[]')"),
            RangeKind::DateTime => format!("tstzrange({from}, {to}, '[)')"),
        }
    }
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
    /// `CREATE TABLE` with the template's system columns and keys, then its creation-order
    /// index ([`names::creation_order`]). Row-level security and the policy are
    /// [`DdlOp::EnableRls`] and [`DdlOp::CreatePolicy`].
    CreateTable {
        /// The table.
        table: String,
    },
    /// `co_<t>` ([`names::creation_order`]): `CREATE INDEX … ON <table> (tenant_id, created_at,
    /// id)`, on a table that lacks it (kn-dev spec ops/db-query-load B2: reconcile).
    CreateCreationOrderIndex {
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
    /// Renames a field column to a name no column has (kn-dev spec ops/ui-portability R31: a
    /// column converted to another type is built beside the old one, which is then replaced).
    RenameColumn {
        /// The table.
        table: String,
        /// The column (not a system column).
        column: String,
        /// Its new name (not a system column).
        to: String,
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
    /// `ix_<t>_<c>` on `(tenant_id, <column>)` or, when `unique`, `uq_<t>_<c>` on
    /// `(tenant_id, <column>)`, or `(tenant_id, org_node_id, <column>)` with scope `node`
    /// (kn-dev spec p9/03 C9). A non-unique index ignores `scope`.
    CreateIndex {
        /// The table.
        table: String,
        /// The column.
        column: String,
        /// A unique index.
        unique: bool,
        /// A unique index's scope.
        scope: UniqueScope,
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
        /// Per node (`org_node_id` after `tenant_id`, [`names::unique_key_scoped`]) or tenant-wide
        /// (kn-dev spec p9/03 C9, R31).
        scope: UniqueScope,
    },
    /// Drops the index [`DdlOp::CreateUniqueKey`] made for the same columns, order and scope.
    DropUniqueKey {
        /// The table.
        table: String,
        /// The key's columns, as created.
        columns: Vec<String>,
        /// The key's scope, as created.
        scope: UniqueScope,
    },
    /// `rk_<t>_<h>` ([`names::range_key`], kn-dev spec p2/48 R7): `ALTER TABLE … ADD CONSTRAINT …
    /// EXCLUDE USING gist (tenant_id WITH =, [org_node_id WITH =,] <key columns> WITH =,
    /// <range of from and to> WITH &&)`. Needs the `btree_gist` extension. Rows that already
    /// overlap fail it with `23P01` ([`DbError::ExclusionViolation`] naming the constraint).
    CreateRangeKey {
        /// The table.
        table: String,
        /// 0 to 8 distinct key columns, in order: field columns or audit columns, never `id` or
        /// `tenant_id`.
        key: Vec<String>,
        /// The column that starts the range.
        from: String,
        /// The column that ends the range (empty is unbounded).
        to: String,
        /// The columns' type: `date` (closed) or `timestamptz` (half-open).
        kind: RangeKind,
        /// Per node (`org_node_id` after `tenant_id`) or tenant-wide, as a unique key.
        scope: UniqueScope,
    },
    /// Drops the constraint [`DdlOp::CreateRangeKey`] made for the same item.
    DropRangeKey {
        /// The table.
        table: String,
        /// The key columns, as created.
        key: Vec<String>,
        /// The column that starts the range, as created.
        from: String,
        /// The column that ends the range, as created.
        to: String,
        /// The columns' type, as created.
        kind: RangeKind,
        /// The scope, as created.
        scope: UniqueScope,
    },
    /// `ex_<t>_<c>_<h>` ([`names::expression_index`], kn-dev spec p10/11 R34): `CREATE INDEX … ON
    /// <table> (tenant_id, <expression of the column's part>)`, on a `jsonb` `DEFINED_VALUES`
    /// column. The part is the pin (R16) or one declared filter key (R34).
    CreateExpressionIndex {
        /// The table.
        table: String,
        /// The `DEFINED_VALUES` column.
        column: String,
        /// What it indexes.
        part: ExpressionPart,
    },
    /// Drops the index [`DdlOp::CreateExpressionIndex`] made for the same part.
    DropExpressionIndex {
        /// The table.
        table: String,
        /// The column.
        column: String,
        /// The part, as created.
        part: ExpressionPart,
    },
    /// The column `org_node_id uuid NOT NULL`, every existing row at the tenant's root, then no
    /// default: `ADD COLUMN … DEFAULT '<tenant>'` and `DROP DEFAULT` in one session, a fast
    /// default with no rewrite (kn-dev spec p9/03 C9, R15, R18). No foreign key (R15).
    AddOrgNodeColumn {
        /// The table.
        table: String,
    },
    /// `no_<t>` ([`names::node_order`]): `CREATE INDEX … ON <table> (tenant_id, org_node_id,
    /// created_at, id)` (kn-dev spec p9/03 R15).
    CreateNodeOrderIndex {
        /// The table.
        table: String,
    },
    /// Drops every tree policy of the table and `ck_<t>_root`, then creates `scope`'s set
    /// ([`crate::policy::tree_policies`]; with [`TreeScope::Tenant`], `ck_<t>_root` too, which
    /// validates every row under the table's lock) (kn-dev spec p9/03 C9, R11).
    ReplaceTreePolicies {
        /// The table.
        table: String,
        /// The tree settings the policies enforce.
        scope: TreeScope,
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
    /// The row trigger `kn_org_node_frozen` (kn-dev spec p9/12 R27): `BEFORE INSERT OR UPDATE OR
    /// DELETE … FOR EACH ROW EXECUTE FUNCTION public.kn_org_node_frozen()`, which refuses a write
    /// at a node an offboarding froze with SQLSTATE `KN409` ([`crate::DbError::OrgNodeOffboarding`]).
    /// Dropped first, so it is rerunnable.
    CreateFrozenTrigger {
        /// The table.
        table: String,
    },
    /// A ledger table's guards (kn-dev spec p10/04 R2, R21): the row trigger `kn_ledger_row_guard`
    /// (`BEFORE UPDATE OR DELETE`) and the statement trigger `kn_ledger_truncate_guard` (`BEFORE
    /// TRUNCATE`), both executing `public.kn_ledger_append_only()` (SQLSTATE `P0001`, message
    /// [`LEDGER_APPEND_ONLY_MESSAGE`]), the deferrable constraint trigger `kn_ledger_balance`
    /// (`AFTER INSERT`, `INITIALLY DEFERRED`) executing `public.kn_ledger_balanced(...)` (message
    /// [`LEDGER_UNBALANCED_MESSAGE`]), and the balance index `le_<table>` and the group index
    /// `lg_<table>`. Dropped first, so it is rerunnable. No role is exempt: the table's owner and
    /// the platform role fire them alike.
    CreateLedgerGuards {
        /// The table.
        table: String,
        /// The amount's column (signed minor units).
        amount_column: String,
        /// The amount's currency column.
        currency_column: String,
        /// The `postingKey` column.
        posting_key_column: String,
        /// The `entryGroup` column.
        entry_group_column: String,
        /// The `line` column.
        line_column: String,
        /// The balance index's columns after `tenant_id`: the account, the dimensions, the
        /// amount's currency, the effective date.
        balance_index: Vec<String>,
    },
    /// Drops [`DdlOp::CreateLedgerGuards`]'s triggers and indexes, those that exist.
    DropLedgerGuards {
        /// The table.
        table: String,
    },
    /// The three statement-level triggers that keep a table's meters (kn-dev spec p9/11 R9):
    /// `kn_node_meter_ins`, `_upd` and `_del`, `AFTER … FOR EACH STATEMENT` with their transition
    /// tables (`kn_new`, `kn_old`), each executing `public.kn_node_meter()`, the function core's
    /// migration defines. `CREATE OR REPLACE`, so it is rerunnable. No value is rendered.
    AddNodeMeter {
        /// The table.
        table: String,
    },
    /// Drops [`DdlOp::AddNodeMeter`]'s triggers, those that exist.
    DropNodeMeter {
        /// The table.
        table: String,
    },
    /// Rebuilds one meter's counters from the table's rows (kn-dev spec p9/11 R10): deletes the
    /// meter's counter rows, then, with `fill`, inserts one row per counted group from a grouped
    /// count of the rows the quota's stored `where` matches (`public.kn_meter_matches`), when the
    /// quota row is active. Run after [`DdlOp::LockTableShare`] on the table, so no writer is in
    /// flight. The only values rendered are the session's tenant and the quota's id.
    RebuildNodeMeter {
        /// The table counted.
        table: String,
        /// The meter rebuilt.
        meter: Meter,
        /// Count the rows again; `false` only empties the meter (a deactivated or deleted quota).
        fill: bool,
    },
    /// Rebuilds the session tenant's `seats` and `portal-seats` counters from `public.org_assignment`
    /// and `public.platform_user` (kn-dev spec p9/11 R10's recount), after taking both tables in
    /// `SHARE` mode, so no assignment or user write is in flight. The only value rendered is the
    /// session's tenant.
    RebuildSeatMeters,
    /// A published analytics schema's statements (kn-dev spec p10/17 C12): the schema, its views
    /// and grants, the cursor index. See [`crate::analytics`].
    Analytics(crate::analytics::AnalyticsOp),
}

/// A meter a [`DdlOp::RebuildNodeMeter`] rebuilds (kn-dev spec p9/11 R9, and the member counts of
/// p4/13 C6 decided with it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Meter {
    /// A `records` node quota's meter `quota:<id>` in `public.org_node_usage`: one row per non-root
    /// node.
    NodeQuota(uuid::Uuid),
    /// A member quota's counts in `public.member_quota_usage`: one row per owner, tenant-wide.
    MemberQuota(uuid::Uuid),
}

/// The names of [`DdlOp::AddNodeMeter`]'s triggers, with the event and the transition tables.
pub const NODE_METER_TRIGGERS: [(&str, &str, &str); 3] = [
    ("kn_node_meter_ins", "INSERT", "NEW TABLE AS kn_new"),
    ("kn_node_meter_upd", "UPDATE", "OLD TABLE AS kn_old NEW TABLE AS kn_new"),
    ("kn_node_meter_del", "DELETE", "OLD TABLE AS kn_old"),
];

/// The message of the ledger guard's `P0001` refusal of an update, a delete or a truncate.
pub const LEDGER_APPEND_ONLY_MESSAGE: &str = "kn.ledger.append_only";
/// The message of the deferred balance trigger's `P0001` refusal.
pub const LEDGER_UNBALANCED_MESSAGE: &str = "kn.ledger.unbalanced";
/// The row guard trigger, the truncate guard and the deferred balance trigger of
/// [`DdlOp::CreateLedgerGuards`].
pub const LEDGER_TRIGGERS: [&str; 3] = ["kn_ledger_row_guard", "kn_ledger_truncate_guard", "kn_ledger_balance"];

/// The name of the freeze trigger of [`DdlOp::CreateFrozenTrigger`] (kn-dev spec p9/12 R27).
pub const FROZEN_TRIGGER: &str = "kn_org_node_frozen";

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
    if SystemColumn::named(column).is_some() || column == crate::policy::ORG_NODE_COLUMN {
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

/// Checks a range key's columns: 0 to 8 distinct key columns, then `from` and `to`, all distinct,
/// each a field column or an audit column.
fn range_key_columns(key: &[String], from: &str, to: &str) -> Result<()> {
    if key.len() > RANGE_KEY_MAX_COLUMNS {
        return Err(DbError::InvalidName {
            kind: "range key",
            reason: "must have 0 to 8 key columns",
        });
    }
    let mut seen = BTreeSet::new();
    for column in key.iter().map(String::as_str).chain([from, to]) {
        match SystemColumn::named(column) {
            Some(SystemColumn::Id | SystemColumn::TenantId) => {
                return Err(DbError::InvalidName {
                    kind: "column",
                    reason: "id and tenant_id cannot be part of a range key",
                });
            }
            Some(_) => {}
            None => {
                field_column(column)?;
            }
        }
        if !seen.insert(column) {
            return Err(DbError::InvalidName {
                kind: "range key",
                reason: "lists a column twice",
            });
        }
    }
    Ok(())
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

/// The columns of [`names::creation_order`], in index order.
pub const CREATION_ORDER_COLUMNS: [&str; 3] = ["tenant_id", "created_at", "id"];

/// `CREATE INDEX co_<t> ON <qualified> (tenant_id, created_at, id)`.
fn creation_order_index(qualified: &str, table: &str) -> String {
    let columns: Vec<String> = CREATION_ORDER_COLUMNS.iter().map(|c| quote_identifier(c)).collect();
    format!(
        "CREATE INDEX {} ON {qualified} ({})",
        quote_identifier(&names::creation_order(table)),
        columns.join(", ")
    )
}

/// The columns of [`names::node_order`], in index order.
pub const NODE_ORDER_COLUMNS: [&str; 4] = ["tenant_id", "org_node_id", "created_at", "id"];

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
            vec![
                format!("CREATE TABLE {} ({})", qualified(&table), parts.join(", ")),
                creation_order_index(&qualified(&table), &table),
            ]
        }
        DdlOp::CreateCreationOrderIndex { table } => {
            let table = table_name(table)?;
            vec![creation_order_index(&qualified(&table), &table)]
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
        DdlOp::RenameColumn { table, column, to } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            let to = field_column(to)?;
            vec![format!(
                "ALTER TABLE {} RENAME COLUMN {} TO {}",
                qualified(&table),
                q(&column),
                q(&to)
            )]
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
                OnDelete::Restrict => "RESTRICT".to_owned(),
            };
            vec![format!(
                "ALTER TABLE {} ADD CONSTRAINT {} FOREIGN KEY (\"tenant_id\", {}) REFERENCES {target} (\"tenant_id\", \"id\") ON DELETE {action}",
                qualified(&table),
                q(&names::reference(&table, &column)),
                q(&column),
            )]
        }
        DdlOp::CreateIndex {
            table,
            column,
            unique,
            scope,
        } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            let (kind, name, leading) = if *unique {
                ("UNIQUE INDEX", names::unique(&table, &column), scope.leading())
            } else {
                ("INDEX", names::index(&table, &column), UniqueScope::Tenant.leading())
            };
            vec![format!(
                "CREATE {kind} {} ON {} ({leading}, {})",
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
        DdlOp::CreateExpressionIndex { table, column, part } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            vec![format!(
                "CREATE INDEX {} ON {} ({}, {})",
                q(&names::expression_index(&table, &column, part)),
                qualified(&table),
                q("tenant_id"),
                part.expression(&q(&column))?
            )]
        }
        DdlOp::DropExpressionIndex { table, column, part } => {
            let table = table_name(table)?;
            let column = field_column(column)?;
            vec![format!(
                "DROP INDEX {}.{}",
                schema.quoted(),
                q(&names::expression_index(&table, &column, part))
            )]
        }
        DdlOp::CreateUniqueKey { table, columns, scope } => {
            let table = table_name(table)?;
            let columns = unique_key_columns(columns)?;
            let list: Vec<String> = columns.iter().map(|c| q(c)).collect();
            vec![format!(
                "CREATE UNIQUE INDEX {} ON {} ({}, {})",
                q(&names::unique_key_scoped(&table, &columns, *scope)),
                qualified(&table),
                scope.leading(),
                list.join(", ")
            )]
        }
        DdlOp::DropUniqueKey { table, columns, scope } => {
            let table = table_name(table)?;
            let columns = unique_key_columns(columns)?;
            vec![format!(
                "DROP INDEX {}.{}",
                schema.quoted(),
                q(&names::unique_key_scoped(&table, &columns, *scope))
            )]
        }
        DdlOp::CreateRangeKey {
            table,
            key,
            from,
            to,
            kind,
            scope,
        } => {
            let table = table_name(table)?;
            range_key_columns(key, from, to)?;
            let mut parts = vec![format!("{} WITH =", scope.leading().replace(", ", " WITH =, "))];
            parts.extend(key.iter().map(|c| format!("{} WITH =", q(c))));
            parts.push(format!("{} WITH &&", kind.expression(&q(from), &q(to))));
            vec![format!(
                "ALTER TABLE {} ADD CONSTRAINT {} EXCLUDE USING gist ({})",
                qualified(&table),
                q(&names::range_key(&table, key, from, to, *kind, *scope)),
                parts.join(", ")
            )]
        }
        DdlOp::DropRangeKey {
            table,
            key,
            from,
            to,
            kind,
            scope,
        } => {
            let table = table_name(table)?;
            range_key_columns(key, from, to)?;
            vec![format!(
                "ALTER TABLE {} DROP CONSTRAINT {}",
                qualified(&table),
                q(&names::range_key(&table, key, from, to, *kind, *scope))
            )]
        }
        DdlOp::AddOrgNodeColumn { table } => {
            let table = qualified(&table_name(table)?);
            let column = q(crate::policy::ORG_NODE_COLUMN);
            vec![
                // A UUID's text is hex digits and hyphens only.
                format!(
                    "ALTER TABLE {table} ADD COLUMN {column} uuid NOT NULL DEFAULT '{}'::uuid",
                    tenant.as_uuid().hyphenated()
                ),
                format!("ALTER TABLE {table} ALTER COLUMN {column} DROP DEFAULT"),
            ]
        }
        DdlOp::CreateNodeOrderIndex { table } => {
            let table = table_name(table)?;
            let columns: Vec<String> = NODE_ORDER_COLUMNS.iter().map(|c| q(c)).collect();
            vec![format!(
                "CREATE INDEX {} ON {} ({})",
                q(&names::node_order(&table)),
                qualified(&table),
                columns.join(", ")
            )]
        }
        DdlOp::ReplaceTreePolicies { table, scope } => {
            let name = table_name(table)?;
            let table = qualified(&name);
            let mut statements: Vec<String> = crate::policy::TREE_POLICY_NAMES
                .iter()
                .map(|policy| format!("DROP POLICY IF EXISTS {policy} ON {table}"))
                .collect();
            statements.push(format!(
                "ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {}",
                q(&names::root_check(&name))
            ));
            statements.extend(crate::policy::tree_policies(*scope).iter().map(|p| p.create(&table)));
            if *scope == TreeScope::Tenant {
                statements.push(format!(
                    "ALTER TABLE {table} ADD CONSTRAINT {} CHECK ({})",
                    q(&names::root_check(&name)),
                    crate::policy::root_check(tenant)
                ));
            }
            statements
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
        DdlOp::CreateFrozenTrigger { table } => {
            let table = qualified(&table_name(table)?);
            vec![
                format!("DROP TRIGGER IF EXISTS {FROZEN_TRIGGER} ON {table}"),
                format!(
                    "CREATE TRIGGER {FROZEN_TRIGGER} BEFORE INSERT OR UPDATE OR DELETE ON {table} \
                     FOR EACH ROW EXECUTE FUNCTION public.{FROZEN_TRIGGER}()"
                ),
            ]
        }
        DdlOp::CreateLedgerGuards {
            table,
            amount_column,
            currency_column,
            posting_key_column,
            entry_group_column,
            line_column,
            balance_index,
        } => {
            let table_name = table_name(table)?;
            let table = qualified(&table_name);
            let [row, truncate, balance] = LEDGER_TRIGGERS;
            let mut index = Vec::new();
            for column in balance_index {
                index.push(q(&field_column(column)?));
            }
            let literal = |column: &String| -> Result<String> { Ok(format!("'{}'", field_column(column)?)) };
            let arguments = [amount_column, currency_column, posting_key_column]
                .into_iter()
                .map(literal)
                .collect::<Result<Vec<_>>>()?
                .join(", ");
            let entry_group = q(&field_column(entry_group_column)?);
            let line = q(&field_column(line_column)?);
            let balance_name = names::bounded(&format!("le_{table_name}"));
            let group_name = names::bounded(&format!("lg_{table_name}"));
            let schema_q = schema.quoted();
            vec![
                format!("DROP TRIGGER IF EXISTS {row} ON {table}"),
                format!("DROP TRIGGER IF EXISTS {truncate} ON {table}"),
                format!("DROP TRIGGER IF EXISTS {balance} ON {table}"),
                format!(
                    "CREATE TRIGGER {row} BEFORE UPDATE OR DELETE ON {table} \
                     FOR EACH ROW EXECUTE FUNCTION public.kn_ledger_append_only()"
                ),
                format!(
                    "CREATE TRIGGER {truncate} BEFORE TRUNCATE ON {table} \
                     FOR EACH STATEMENT EXECUTE FUNCTION public.kn_ledger_append_only()"
                ),
                format!(
                    "CREATE CONSTRAINT TRIGGER {balance} AFTER INSERT ON {table} DEFERRABLE INITIALLY DEFERRED \
                     FOR EACH ROW EXECUTE FUNCTION public.kn_ledger_balanced({arguments})"
                ),
                format!("DROP INDEX IF EXISTS {schema_q}.{}", q(&balance_name)),
                format!(
                    "CREATE INDEX {} ON {table} (\"tenant_id\", {})",
                    q(&balance_name),
                    index.join(", ")
                ),
                format!("DROP INDEX IF EXISTS {schema_q}.{}", q(&group_name)),
                format!(
                    "CREATE INDEX {} ON {table} (\"tenant_id\", \"org_node_id\", {entry_group}, {line})",
                    q(&group_name)
                ),
            ]
        }
        DdlOp::DropLedgerGuards { table } => {
            let table = qualified(&table_name(table)?);
            LEDGER_TRIGGERS
                .iter()
                .map(|name| format!("DROP TRIGGER IF EXISTS {name} ON {table}"))
                .collect()
        }
        DdlOp::AddNodeMeter { table } => {
            let table = qualified(&table_name(table)?);
            NODE_METER_TRIGGERS
                .iter()
                .map(|(name, event, transition)| {
                    format!(
                        "CREATE OR REPLACE TRIGGER {name} AFTER {event} ON {table} REFERENCING {transition} \
                         FOR EACH STATEMENT EXECUTE FUNCTION public.kn_node_meter()"
                    )
                })
                .collect()
        }
        DdlOp::DropNodeMeter { table } => {
            let table = qualified(&table_name(table)?);
            NODE_METER_TRIGGERS
                .iter()
                .map(|(name, _, _)| format!("DROP TRIGGER IF EXISTS {name} ON {table}"))
                .collect()
        }
        DdlOp::Analytics(op) => return crate::analytics::render_op(scope, op),
        DdlOp::RebuildSeatMeters => {
            let tenant = tenant.as_uuid();
            vec![
                "LOCK TABLE public.org_assignment, public.platform_user IN SHARE MODE".to_owned(),
                format!(
                    "DELETE FROM public.org_node_usage WHERE tenant_id = '{tenant}'::uuid \
                     AND meter IN ('seats', 'portal-seats')"
                ),
                format!(
                    "INSERT INTO public.org_node_usage (id, tenant_id, org_node_id, meter, used, updated_at) \
                     SELECT gen_random_uuid(), a.tenant_id, a.org_node_id, \
                     CASE u.user_type WHEN 'INTERNAL' THEN 'seats' ELSE 'portal-seats' END, count(*), now() \
                     FROM public.org_assignment AS a \
                     JOIN public.platform_user AS u ON u.tenant_id = a.tenant_id AND u.id = a.user_id \
                     WHERE a.tenant_id = '{tenant}'::uuid AND a.status = 'ACTIVE' AND a.org_node_id <> a.tenant_id \
                     AND u.user_type IN ('INTERNAL', 'PORTAL') \
                     AND u.status IN ('ACTIVE', 'LOCKED', 'PENDING_ACTIVATION') \
                     GROUP BY a.tenant_id, a.org_node_id, \
                     CASE u.user_type WHEN 'INTERNAL' THEN 'seats' ELSE 'portal-seats' END"
                ),
            ]
        }
        DdlOp::RebuildNodeMeter { table, meter, fill } => {
            let table = qualified(&table_name(table)?);
            let tenant = tenant.as_uuid();
            let mut statements = Vec::with_capacity(2);
            match meter {
                Meter::NodeQuota(quota) => {
                    statements.push(format!(
                        "DELETE FROM public.org_node_usage WHERE tenant_id = '{tenant}'::uuid AND meter = 'quota:{quota}'"
                    ));
                    if *fill {
                        statements.push(format!(
                            "INSERT INTO public.org_node_usage (id, tenant_id, org_node_id, meter, used, updated_at) \
                             SELECT gen_random_uuid(), t.tenant_id, t.org_node_id, 'quota:{quota}', count(*), now() FROM {table} AS t \
                             JOIN public.node_quota AS q ON q.tenant_id = t.tenant_id AND q.id = '{quota}'::uuid \
                             AND q.active AND q.meter = 'records' \
                             WHERE t.tenant_id = '{tenant}'::uuid AND t.org_node_id <> t.tenant_id \
                             AND public.kn_meter_matches(to_jsonb(t), q.where_columns) \
                             GROUP BY t.tenant_id, t.org_node_id"
                        ));
                    }
                }
                Meter::MemberQuota(quota) => {
                    statements.push(format!(
                        "DELETE FROM public.member_quota_usage WHERE tenant_id = '{tenant}'::uuid \
                         AND member_quota_id = '{quota}'::uuid"
                    ));
                    if *fill {
                        statements.push(format!(
                            "INSERT INTO public.member_quota_usage (id, tenant_id, member_quota_id, owner_id, used, updated_at) \
                             SELECT gen_random_uuid(), t.tenant_id, q.id, (to_jsonb(t) ->> q.owner_column)::uuid, count(*), now() FROM {table} AS t \
                             JOIN public.member_quota AS q ON q.tenant_id = t.tenant_id AND q.id = '{quota}'::uuid \
                             AND q.active AND q.owner_column IS NOT NULL \
                             WHERE t.tenant_id = '{tenant}'::uuid AND (to_jsonb(t) ->> q.owner_column) IS NOT NULL \
                             AND public.kn_meter_matches(to_jsonb(t), q.where_columns) \
                             GROUP BY t.tenant_id, q.id, (to_jsonb(t) ->> q.owner_column)::uuid"
                        ));
                    }
                }
            }
            statements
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
    /// The tree policy set the table carries (kn-dev spec p9/03 R11): `Some` when its tree
    /// policies are exactly one [`TreeScope`]'s set, `None` when it has none or another set
    /// ([`CatalogTable::has_tree_policies`] tells the two apart).
    pub tree_scope: Option<TreeScope>,
    /// Whether the table has any policy named like a tree policy.
    pub has_tree_policies: bool,
    /// The names of its user triggers (kn-dev spec p9/12 R27: [`FROZEN_TRIGGER`]).
    pub triggers: Vec<String>,
}

impl CatalogTable {
    /// Whether the table has `org_node_id uuid NOT NULL` (kn-dev spec p9/03 R15).
    pub fn has_org_node_column(&self) -> bool {
        self.column(crate::policy::ORG_NODE_COLUMN)
            .is_some_and(|c| c.data_type == "uuid" && c.not_null)
    }

    /// Whether the table has `no_<t>` on `(tenant_id, org_node_id, created_at, id)`.
    pub fn has_node_order_index(&self, table: &str) -> bool {
        self.index(&names::node_order(table))
            .is_some_and(|i| i.columns == NODE_ORDER_COLUMNS)
    }

    /// The table's tree settings when its column, index and policy set are complete: what
    /// reconcile compares with the collection's (kn-dev spec p9/03 C10).
    pub fn tree(&self, table: &str) -> Option<TreeScope> {
        (self.has_org_node_column() && self.has_node_order_index(table))
            .then_some(self.tree_scope)
            .flatten()
    }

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
    /// `EXCLUDE` (a range key's `rk_<t>_<h>`, kn-dev spec p2/48).
    Exclusion,
    /// Anything else (trigger).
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

    /// Ends the session: back to the bound role (the app role, or `kn_org_root` for a root
    /// binding) and the `lock_timeout` the session found, or, on
    /// a transaction without a deadline, the default. The transaction is usable again.
    pub async fn finish(self) -> Result<()> {
        // Only a number and the bound role (a constant or NONE) are interpolated. A root binding
        // goes back to kn_org_root (kn-dev spec p9/03 R4), any other to the app role.
        let role = self.tx.bound_role_statement();
        let sql: Cow<'static, str> = match self.restore_lock_timeout {
            Some(found) => Cow::Owned(format!("{role}; SET LOCAL lock_timeout = '{found}'")),
            None => Cow::Owned(format!("{role}; SET LOCAL lock_timeout TO DEFAULT")),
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
    let mut oids: BTreeMap<String, u32> = BTreeMap::new();
    for row in sqlx::query(
        "SELECT c.relname::text AS name, pg_get_userbyid(c.relowner)::text AS owner, \
                c.relrowsecurity AS rls, c.relforcerowsecurity AS forced, c.oid::bigint AS oid \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND c.relkind IN ('r', 'p')",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let name: String = row.try_get("name")?;
        let oid: i64 = row.try_get("oid")?;
        oids.insert(name.clone(), u32::try_from(oid).unwrap_or_default());
        catalog.tables.insert(
            name,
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
            "x" => ConstraintKind::Exclusion,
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
    for row in sqlx::query(
        "SELECT c.relname::text AS table_name, t.tgname::text AS name \
         FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = $1 AND NOT t.tgisinternal ORDER BY c.relname, t.tgname",
    )
    .bind(schema)
    .fetch_all(&mut *conn)
    .await?
    {
        let table: String = row.try_get("table_name")?;
        if let Some(t) = catalog.tables.get_mut(&table) {
            t.triggers.push(row.try_get("name")?);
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
    // Kn-dev spec p9/03 R11: which tree set each table carries, compared with this server's
    // deparse of every set.
    let forms = crate::policy::tree_policy_forms(&mut *conn).await?;
    for (name, table) in &mut catalog.tables {
        let Some(oid) = oids.get(name) else { continue };
        let found = crate::policy::read_tree_policies(&mut *conn, *oid).await?;
        table.has_tree_policies = !found.is_empty();
        table.tree_scope = if found.is_empty() {
            None
        } else {
            crate::policy::tree_scope_of(&found, &forms)
        };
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

    /// Kn-dev spec p9/11 R9: the node meter's triggers render no value: the table, the fixed
    /// trigger names and the one function, statement-level with their transition tables.
    #[test]
    fn node_meter_renders_no_value() {
        let s = schema();
        let add = render(&s, &DdlOp::AddNodeMeter { table: "orders".into() }).unwrap();
        assert_eq!(add.len(), 3);
        assert_eq!(
            add[0],
            "CREATE OR REPLACE TRIGGER kn_node_meter_ins AFTER INSERT ON \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"orders\" \
             REFERENCING NEW TABLE AS kn_new FOR EACH STATEMENT EXECUTE FUNCTION public.kn_node_meter()"
        );
        assert!(add[1].contains("AFTER UPDATE") && add[1].contains("OLD TABLE AS kn_old NEW TABLE AS kn_new"));
        assert!(add[2].contains("AFTER DELETE") && add[2].contains("OLD TABLE AS kn_old"));
        for statement in &add {
            assert!(!statement.contains(TENANT), "no tenant in a trigger: {statement}");
            assert!(statement.contains("FOR EACH STATEMENT"));
        }
        let drop = render(&s, &DdlOp::DropNodeMeter { table: "orders".into() }).unwrap();
        assert_eq!(
            drop,
            NODE_METER_TRIGGERS
                .iter()
                .map(|(name, _, _)| format!(
                    "DROP TRIGGER IF EXISTS {name} ON \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"orders\""
                ))
                .collect::<Vec<_>>()
        );
        assert!(render(&s, &DdlOp::AddNodeMeter { table: "a\"b".into() }).is_err());
    }

    /// Kn-dev spec p10/04 R2, R21: the ledger's guards, golden: the row guard, the truncate guard,
    /// the deferred balance trigger naming its three columns, the balance and group indexes (each
    /// dropped first, so it reruns), and the matching drop.
    #[test]
    fn ledger_guard_golden_sql() {
        let s = schema();
        let op = DdlOp::CreateLedgerGuards {
            table: "books".into(),
            amount_column: "f_amount".into(),
            currency_column: "f_amount_currency".into(),
            posting_key_column: "f_posting_key".into(),
            entry_group_column: "f_entry_group".into(),
            line_column: "f_line".into(),
            balance_index: vec!["f_account".into(), "f_amount_currency".into(), "f_effective".into()],
        };
        let table = "\"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"books\"";
        let sql = render(&s, &op).unwrap();
        assert_eq!(
            sql,
            vec![
                format!("DROP TRIGGER IF EXISTS kn_ledger_row_guard ON {table}"),
                format!("DROP TRIGGER IF EXISTS kn_ledger_truncate_guard ON {table}"),
                format!("DROP TRIGGER IF EXISTS kn_ledger_balance ON {table}"),
                format!(
                    "CREATE TRIGGER kn_ledger_row_guard BEFORE UPDATE OR DELETE ON {table} \
                     FOR EACH ROW EXECUTE FUNCTION public.kn_ledger_append_only()"
                ),
                format!(
                    "CREATE TRIGGER kn_ledger_truncate_guard BEFORE TRUNCATE ON {table} \
                     FOR EACH STATEMENT EXECUTE FUNCTION public.kn_ledger_append_only()"
                ),
                format!(
                    "CREATE CONSTRAINT TRIGGER kn_ledger_balance AFTER INSERT ON {table} DEFERRABLE INITIALLY DEFERRED \
                     FOR EACH ROW EXECUTE FUNCTION public.kn_ledger_balanced('f_amount', 'f_amount_currency', 'f_posting_key')"
                ),
                "DROP INDEX IF EXISTS \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"le_books\"".to_owned(),
                format!(
                    "CREATE INDEX \"le_books\" ON {table} (\"tenant_id\", \"f_account\", \"f_amount_currency\", \"f_effective\")"
                ),
                "DROP INDEX IF EXISTS \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"lg_books\"".to_owned(),
                format!(
                    "CREATE INDEX \"lg_books\" ON {table} (\"tenant_id\", \"org_node_id\", \"f_entry_group\", \"f_line\")"
                ),
            ]
        );
        let drop = render(&s, &DdlOp::DropLedgerGuards { table: "books".into() }).unwrap();
        assert_eq!(
            drop,
            LEDGER_TRIGGERS
                .iter()
                .map(|name| format!("DROP TRIGGER IF EXISTS {name} ON {table}"))
                .collect::<Vec<_>>()
        );
        // A hostile column name never reaches the statement.
        let hostile = DdlOp::CreateLedgerGuards {
            table: "books".into(),
            amount_column: "f_amount'); DROP".into(),
            currency_column: "c".into(),
            posting_key_column: "k".into(),
            entry_group_column: "g".into(),
            line_column: "l".into(),
            balance_index: vec!["a".into()],
        };
        assert!(render(&s, &hostile).is_err());
    }

    /// Kn-dev spec p9/11 R10: a rebuild names only the session's tenant and the quota's id, and
    /// without `fill` only empties the meter.
    #[test]
    fn node_meter_rebuild_names_the_tenant_and_the_quota() {
        let s = schema();
        let quota = uuid::Uuid::from_u128(7);
        let node = render(
            &s,
            &DdlOp::RebuildNodeMeter {
                table: "orders".into(),
                meter: Meter::NodeQuota(quota),
                fill: true,
            },
        )
        .unwrap();
        assert_eq!(node.len(), 2);
        assert!(node[0].starts_with("DELETE FROM public.org_node_usage WHERE tenant_id = '0192f1a2"));
        assert!(node[0].ends_with(&format!("meter = 'quota:{quota}'")));
        assert!(
            node[1].contains("t.org_node_id <> t.tenant_id"),
            "the root has no counter"
        );
        assert!(
            node[1]
                .starts_with("INSERT INTO public.org_node_usage (id, tenant_id, org_node_id, meter, used, updated_at)")
        );
        assert!(node[1].contains("public.kn_meter_matches(to_jsonb(t), q.where_columns)"));
        let empty = render(
            &s,
            &DdlOp::RebuildNodeMeter {
                table: "orders".into(),
                meter: Meter::MemberQuota(quota),
                fill: false,
            },
        )
        .unwrap();
        assert_eq!(empty.len(), 1);
        assert!(empty[0].starts_with("DELETE FROM public.member_quota_usage"));
    }

    /// Kn-dev spec p9/11 R10, R2: the seat rebuild locks the two tables it counts, empties only the
    /// session's tenant's seat meters and counts only that tenant's non-root `ACTIVE` assignments.
    #[test]
    fn seat_meter_rebuild_names_the_tenant() {
        let s = schema();
        let seats = render(&s, &DdlOp::RebuildSeatMeters).unwrap();
        assert_eq!(seats.len(), 3);
        assert_eq!(
            seats[0],
            "LOCK TABLE public.org_assignment, public.platform_user IN SHARE MODE"
        );
        assert!(seats[1].starts_with("DELETE FROM public.org_node_usage WHERE tenant_id = '0192f1a2"));
        assert!(seats[1].ends_with("AND meter IN ('seats', 'portal-seats')"));
        assert!(
            seats[2]
                .starts_with("INSERT INTO public.org_node_usage (id, tenant_id, org_node_id, meter, used, updated_at)")
        );
        assert!(seats[2].contains("WHERE a.tenant_id = '0192f1a2"));
        assert!(
            seats[2].contains("a.org_node_id <> a.tenant_id"),
            "the root has no counter"
        );
        assert!(seats[2].contains("a.status = 'ACTIVE'"));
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
             \"erased_at\" timestamp with time zone, \
             CONSTRAINT \"pk_work-orders\" PRIMARY KEY (\"id\"), \
             CONSTRAINT \"tk_work-orders\" UNIQUE (\"tenant_id\", \"id\"), \
             CONSTRAINT \"ck_work-orders_tenant\" CHECK (\"tenant_id\" = '0192f1a2-b3c4-d5e6-f708-192a3b4c5d6e'::uuid));\n\
             CREATE INDEX \"co_work-orders\" ON \"t_0192f1a2b3c4d5e6f708192a3b4c5d6e\".\"work-orders\" \
             (\"tenant_id\", \"created_at\", \"id\")"
        );
        assert_eq!(
            one(DdlOp::CreateCreationOrderIndex { table: "orders".into() }),
            r#"CREATE INDEX "co_orders" ON "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" ("tenant_id", "created_at", "id")"#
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
                scope: crate::UniqueScope::Tenant,
            }),
            r#"CREATE UNIQUE INDEX "uq_lines_sku" ON "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."lines" ("tenant_id", "sku")"#
        );
        assert_eq!(
            one(DdlOp::RenameColumn {
                table: "orders".into(),
                column: "notes_v1".into(),
                to: "notes".into(),
            }),
            r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" RENAME COLUMN "notes_v1" TO "notes""#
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
             (tenant_id = (SELECT COALESCE(kn_pinned_tenant(),"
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
            DdlOp::RenameColumn {
                table: "orders".into(),
                column: "notes".into(),
                to: "tenant_id".into(),
            },
            DdlOp::RenameColumn {
                table: "orders".into(),
                column: "id".into(),
                to: "notes".into(),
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
        let sql = render(&s, &DdlOp::CreateTable { table: "orders".into() }).unwrap()[0].clone();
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

    /// Kn-dev spec ops/db-query-load B1: `co_<t>` is bounded like every other name, so a
    /// 63-byte collection name still gives a 63-byte index name that keeps its prefix.
    #[test]
    fn creation_order_name_is_bounded() {
        assert_eq!(names::creation_order("orders"), "co_orders");
        let long = "a".repeat(63);
        let name = names::creation_order(&long);
        assert_eq!(name.len(), 63);
        assert!(name.starts_with("co_aaa"), "{name}");
        assert_eq!(name, names::bounded(&format!("co_{long}")));
        assert_ne!(name, names::creation_order(&"b".repeat(63)));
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

    /// Spec p10/03 C7: the currency column is `character(3)`.
    #[test]
    fn char3_column() {
        assert_eq!(ColumnType::Char3.sql(), "character(3)");
        assert_eq!(ColumnType::from_catalog("character(3)"), Some(ColumnType::Char3));
        assert_eq!(ColumnType::from_catalog("character(4)"), None);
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

    /// Spec p10/03 C1, C7: a money field's two columns, `bigint` and `character(3)`.
    #[test]
    fn golden_money_column_sql() {
        let s = schema();
        for (column, column_type, sql) in [
            ("price", ColumnType::BigInt, "bigint"),
            ("price_currency", ColumnType::Char3, "character(3)"),
        ] {
            let op = DdlOp::AddColumn {
                table: "orders".into(),
                column: column.into(),
                column_type,
            };
            assert_eq!(
                render(&s, &op).unwrap(),
                [format!(
                    r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders" ADD COLUMN "{column}" {sql}"#
                )]
            );
        }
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
    fn range_key_names_and_golden_sql() {
        let s = schema();
        let key = vec!["plan".to_owned(), "region".to_owned()];
        let name = |k: &[String], kind, scope| names::range_key("prices", k, "valid_from", "valid_to", kind, scope);
        let node = name(&key, RangeKind::Date, UniqueScope::Node);
        assert!(node.starts_with("rk_prices_"), "{node}");
        assert_eq!(node.len(), "rk_prices_".len() + 12);
        assert_eq!(node, name(&key, RangeKind::Date, UniqueScope::Node), "deterministic");
        // Every part of the item is in the hash.
        let reordered = vec!["region".to_owned(), "plan".to_owned()];
        for other in [
            name(&key, RangeKind::Date, UniqueScope::Tenant),
            name(&key, RangeKind::DateTime, UniqueScope::Node),
            name(&reordered, RangeKind::Date, UniqueScope::Node),
            name(&key[..1], RangeKind::Date, UniqueScope::Node),
            names::range_key(
                "prices",
                &key,
                "valid_to",
                "valid_from",
                RangeKind::Date,
                UniqueScope::Node,
            ),
            names::range_key(
                "other",
                &key,
                "valid_from",
                "valid_to",
                RangeKind::Date,
                UniqueScope::Node,
            ),
        ] {
            assert_ne!(node, other);
        }
        // Joined names cannot collide.
        assert_ne!(
            name(&["a_b".to_owned(), "c".to_owned()], RangeKind::Date, UniqueScope::Node),
            name(&["a".to_owned(), "b_c".to_owned()], RangeKind::Date, UniqueScope::Node)
        );

        let create = |key: Vec<String>, kind, scope| DdlOp::CreateRangeKey {
            table: "prices".into(),
            key,
            from: "valid_from".into(),
            to: "valid_to".into(),
            kind,
            scope,
        };
        assert_eq!(
            render(&s, &create(key.clone(), RangeKind::Date, UniqueScope::Node)).unwrap(),
            [format!(
                r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."prices" ADD CONSTRAINT "{node}" EXCLUDE USING gist ("tenant_id" WITH =, "org_node_id" WITH =, "plan" WITH =, "region" WITH =, daterange("valid_from", "valid_to", '[]') WITH &&)"#
            )]
        );
        let tenant = name(&[], RangeKind::DateTime, UniqueScope::Tenant);
        assert_eq!(
            render(&s, &create(vec![], RangeKind::DateTime, UniqueScope::Tenant)).unwrap(),
            [format!(
                r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."prices" ADD CONSTRAINT "{tenant}" EXCLUDE USING gist ("tenant_id" WITH =, tstzrange("valid_from", "valid_to", '[)') WITH &&)"#
            )]
        );
        assert_eq!(
            render(
                &s,
                &DdlOp::DropRangeKey {
                    table: "prices".into(),
                    key: vec![],
                    from: "valid_from".into(),
                    to: "valid_to".into(),
                    kind: RangeKind::DateTime,
                    scope: UniqueScope::Tenant,
                }
            )
            .unwrap(),
            [format!(
                r#"ALTER TABLE "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."prices" DROP CONSTRAINT "{tenant}""#
            )]
        );

        let too_many: Vec<String> = (0..=RANGE_KEY_MAX_COLUMNS).map(|i| format!("c{i}")).collect();
        let max: Vec<String> = (0..RANGE_KEY_MAX_COLUMNS).map(|i| format!("c{i}")).collect();
        assert!(render(&s, &create(max, RangeKind::Date, UniqueScope::Node)).is_ok());
        for key in [
            too_many,
            vec!["plan".to_owned(), "plan".to_owned()],
            vec!["valid_from".to_owned()],
            vec!["id".to_owned()],
            vec!["tenant_id".to_owned()],
            vec!["Plan".to_owned()],
            vec!["x\" ON pg_class (\"oid".to_owned()],
        ] {
            assert!(
                render(&s, &create(key.clone(), RangeKind::Date, UniqueScope::Node)).is_err(),
                "{key:?}"
            );
        }
        let same = DdlOp::CreateRangeKey {
            table: "prices".into(),
            key: vec![],
            from: "valid_from".into(),
            to: "valid_from".into(),
            kind: RangeKind::Date,
            scope: UniqueScope::Node,
        };
        assert!(render(&s, &same).is_err(), "from and to are distinct");
    }

    /// Kn-dev spec p10/11 R34: the expression indexes of a defined-values column are rendered from
    /// names alone, a key outside its pattern is refused, and the name is stable.
    #[test]
    fn expression_index_names_and_golden_sql() {
        let s = schema();
        let set = DdlOp::CreateExpressionIndex {
            table: "workers".into(),
            column: "details".into(),
            part: ExpressionPart::Set,
        };
        let name = names::expression_index("workers", "details", &ExpressionPart::Set);
        assert_eq!(
            render(&s, &set).unwrap(),
            [format!(
                r#"CREATE INDEX "{name}" ON "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."workers" ("tenant_id", (("details") ->> 'set'))"#
            )]
        );
        let part = ExpressionPart::Key {
            key: "taxId".into(),
            cast: KeyCast::Integer,
        };
        let create = DdlOp::CreateExpressionIndex {
            table: "workers".into(),
            column: "details".into(),
            part: part.clone(),
        };
        assert!(
            render(&s, &create).unwrap()[0].ends_with(r#"("tenant_id", ((("details") #>> '{values,taxId}')::bigint))"#)
        );
        assert_ne!(name, names::expression_index("workers", "details", &part));
        let drop = DdlOp::DropExpressionIndex {
            table: "workers".into(),
            column: "details".into(),
            part,
        };
        assert!(
            render(&s, &drop).unwrap()[0]
                .starts_with(r#"DROP INDEX "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."ex_workers_details_"#)
        );
        for key in ["", "Tax", "a'b", "a}b", "x\" y", "1a"] {
            let op = DdlOp::CreateExpressionIndex {
                table: "workers".into(),
                column: "details".into(),
                part: ExpressionPart::Key {
                    key: key.into(),
                    cast: KeyCast::Text,
                },
            };
            assert!(matches!(render(&s, &op), Err(DbError::InvalidName { .. })), "{key:?}");
        }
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
                    scope: crate::UniqueScope::Tenant,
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
                    scope: crate::UniqueScope::Tenant,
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
                    scope: crate::UniqueScope::Tenant,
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
                    scope: crate::UniqueScope::Tenant,
                },
                DdlOp::DropUniqueKey {
                    table: "orders".into(),
                    columns: columns.clone(),
                    scope: crate::UniqueScope::Tenant,
                },
            ] {
                assert!(
                    matches!(render(&s, &op), Err(DbError::InvalidName { .. })),
                    "{op:?} must be refused"
                );
            }
        }
    }

    const QUALIFIED: &str = r#""t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."orders""#;

    /// Kn-dev spec p9/03 R15, C9: the column with every existing row at the root, then no
    /// default; no foreign key.
    #[test]
    fn add_org_node_column_renders() {
        let s = schema();
        assert_eq!(
            render(&s, &DdlOp::AddOrgNodeColumn { table: "orders".into() }).unwrap(),
            [
                format!(r#"ALTER TABLE {QUALIFIED} ADD COLUMN "org_node_id" uuid NOT NULL DEFAULT '{TENANT}'::uuid"#),
                format!(r#"ALTER TABLE {QUALIFIED} ALTER COLUMN "org_node_id" DROP DEFAULT"#),
            ]
        );
        assert_eq!(
            render(&s, &DdlOp::CreateNodeOrderIndex { table: "orders".into() }).unwrap(),
            [format!(
                r#"CREATE INDEX "no_orders" ON {QUALIFIED} ("tenant_id", "org_node_id", "created_at", "id")"#
            )]
        );
        for op in [
            DdlOp::AddOrgNodeColumn {
                table: "x\" ON pg_class (\"oid".into(),
            },
            DdlOp::CreateNodeOrderIndex {
                table: "x\" ON pg_class (\"oid".into(),
            },
        ] {
            assert!(
                matches!(render(&s, &op), Err(DbError::InvalidName { .. })),
                "{op:?} must be refused"
            );
        }
    }

    /// Kn-dev spec p9/03 R11, C9: each `(treeScope, treeReads)` renders the drop of every tree
    /// policy and of `ck_<t>_root`, then exactly its own set (R7–R10), restrictive, each `TO` its
    /// role; a `tenant` set adds `ck_<t>_root`.
    #[test]
    fn replace_tree_policies_renders_each_set() {
        let s = schema();
        let tenant =
            "(SELECT COALESCE(kn_pinned_tenant(), NULLIF(current_setting('app.current_tenant_id', true), '')::uuid))";
        let node = "(SELECT NULLIF(current_setting('app.current_org_node', true), '')::uuid)";
        let e1 = format!(
            "EXISTS (SELECT 1 FROM public.org_node_closure c WHERE c.tenant_id = {tenant} AND c.ancestor_id = {node} AND c.descendant_id = org_node_id)"
        );
        let e2 = format!(
            "org_node_id IN (SELECT c.descendant_id FROM public.org_node_closure c WHERE c.tenant_id = {tenant} AND c.ancestor_id = {node})"
        );
        let node_value = "NULLIF(current_setting('app.current_org_node', true), '')::uuid";
        let own = format!(
            "EXISTS (SELECT 1 FROM public.org_node_closure c WHERE c.tenant_id = {tenant} AND c.ancestor_id = {node_value} AND c.descendant_id = org_node_id)"
        );
        let up = format!(
            "({own} OR EXISTS (SELECT 1 FROM public.org_node_closure c WHERE c.tenant_id = {tenant} AND c.ancestor_id = org_node_id AND c.descendant_id = {node_value}))"
        );
        let assignment = "(SELECT NULLIF(current_setting('app.current_org_assignment', true), '')::uuid)";
        let read_extras = crate::policy::extras_expression("org_node_id", tenant, assignment, false);
        let write_extras = crate::policy::extras_expression("org_node_id", tenant, assignment, true);
        let policy = |name: &str, command: &str, to: &str, rest: String| {
            format!("CREATE POLICY {name} ON {QUALIFIED} AS RESTRICTIVE FOR {command} TO {to} {rest}")
        };
        let root_writes = [
            policy(
                "org_node_root_insert",
                "INSERT",
                "kn_org_root",
                format!("WITH CHECK ({e1})"),
            ),
            policy(
                "org_node_root_update",
                "UPDATE",
                "kn_org_root",
                format!("USING (true) WITH CHECK ({e1})"),
            ),
        ];
        let writes = |down: &str| {
            vec![
                policy(
                    "org_node_reach",
                    "ALL",
                    "SESSION_USER",
                    format!("USING (({down} OR {read_extras})) WITH CHECK (({e1} OR {write_extras}))"),
                ),
                policy(
                    "org_node_reach_update",
                    "UPDATE",
                    "SESSION_USER",
                    format!("USING (({own} OR {write_extras}))"),
                ),
                policy(
                    "org_node_reach_delete",
                    "DELETE",
                    "SESSION_USER",
                    format!("USING (({e2} OR {write_extras}))"),
                ),
            ]
        };
        let mut down = writes(&own);
        down.extend(root_writes.clone());
        let mut down_and_up = writes(&up);
        down_and_up.extend(root_writes);
        let tenant_set = vec![
            policy(
                "org_node_tenant_insert",
                "INSERT",
                "SESSION_USER",
                "WITH CHECK (false)".into(),
            ),
            policy(
                "org_node_tenant_update",
                "UPDATE",
                "SESSION_USER",
                "USING (false)".into(),
            ),
            policy(
                "org_node_tenant_delete",
                "DELETE",
                "SESSION_USER",
                "USING (false)".into(),
            ),
            format!(
                r#"ALTER TABLE {QUALIFIED} ADD CONSTRAINT "ck_orders_root" CHECK (org_node_id = '{TENANT}'::uuid)"#
            ),
        ];
        let drops: Vec<String> = [
            "org_node_reach",
            "org_node_reach_update",
            "org_node_reach_delete",
            "org_node_root_insert",
            "org_node_root_update",
            "org_node_tenant_insert",
            "org_node_tenant_update",
            "org_node_tenant_delete",
        ]
        .iter()
        .map(|p| format!("DROP POLICY IF EXISTS {p} ON {QUALIFIED}"))
        .chain([format!(
            r#"ALTER TABLE {QUALIFIED} DROP CONSTRAINT IF EXISTS "ck_orders_root""#
        )])
        .collect();
        for (scope, set) in [
            (TreeScope::Node { up: false }, down),
            (TreeScope::Node { up: true }, down_and_up),
            (TreeScope::Tenant, tenant_set),
        ] {
            let statements = render(
                &s,
                &DdlOp::ReplaceTreePolicies {
                    table: "orders".into(),
                    scope,
                },
            )
            .unwrap();
            let mut expected = drops.clone();
            expected.extend(set);
            assert_eq!(statements, expected, "{scope:?}");
        }
        assert!(matches!(
            render(
                &s,
                &DdlOp::ReplaceTreePolicies {
                    table: "x\" ON pg_class (\"oid".into(),
                    scope: TreeScope::Tenant,
                }
            ),
            Err(DbError::InvalidName { .. })
        ));
    }

    /// Kn-dev spec p9/03 R31, C9: a `node` unique key or unique field leads with `(tenant_id,
    /// org_node_id)` and its name hashes `org_node_id`; a `tenant` one leads with `tenant_id`
    /// alone, named as before. A non-unique index ignores the scope.
    #[test]
    fn unique_key_scope_renders() {
        let s = schema();
        let columns = vec!["region".to_owned(), "qty".to_owned()];
        let node_name = names::unique_key_scoped("orders", &columns, UniqueScope::Node);
        let tenant_name = names::unique_key_scoped("orders", &columns, UniqueScope::Tenant);
        assert_eq!(
            node_name,
            names::unique_key("orders", &["org_node_id", "region", "qty"])
        );
        assert_eq!(tenant_name, names::unique_key("orders", &columns));
        assert_ne!(node_name, tenant_name, "the scope is part of the name");
        assert_eq!(UniqueScope::default(), UniqueScope::Node, "per node by default (§5 Q1)");
        let key = |op: fn(String, Vec<String>, UniqueScope) -> DdlOp, scope| {
            render(&s, &op("orders".into(), columns.clone(), scope)).unwrap()
        };
        let create = |table, columns, scope| DdlOp::CreateUniqueKey { table, columns, scope };
        let drop = |table, columns, scope| DdlOp::DropUniqueKey { table, columns, scope };
        assert_eq!(
            key(create, UniqueScope::Node),
            [format!(
                r#"CREATE UNIQUE INDEX "{node_name}" ON {QUALIFIED} ("tenant_id", "org_node_id", "region", "qty")"#
            )]
        );
        assert_eq!(
            key(create, UniqueScope::Tenant),
            [format!(
                r#"CREATE UNIQUE INDEX "{tenant_name}" ON {QUALIFIED} ("tenant_id", "region", "qty")"#
            )]
        );
        assert_eq!(
            key(drop, UniqueScope::Node),
            [format!(
                r#"DROP INDEX "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."{node_name}""#
            )]
        );
        assert_eq!(
            key(drop, UniqueScope::Tenant),
            [format!(
                r#"DROP INDEX "t_0192f1a2b3c4d5e6f708192a3b4c5d6e"."{tenant_name}""#
            )]
        );
        let index = |unique, scope| {
            render(
                &s,
                &DdlOp::CreateIndex {
                    table: "orders".into(),
                    column: "region".into(),
                    unique,
                    scope,
                },
            )
            .unwrap()
        };
        assert_eq!(
            index(true, UniqueScope::Node),
            [format!(
                r#"CREATE UNIQUE INDEX "uq_orders_region" ON {QUALIFIED} ("tenant_id", "org_node_id", "region")"#
            )]
        );
        assert_eq!(
            index(true, UniqueScope::Tenant),
            [format!(
                r#"CREATE UNIQUE INDEX "uq_orders_region" ON {QUALIFIED} ("tenant_id", "region")"#
            )]
        );
        for scope in [UniqueScope::Node, UniqueScope::Tenant] {
            assert_eq!(
                index(false, scope),
                [format!(
                    r#"CREATE INDEX "ix_orders_region" ON {QUALIFIED} ("tenant_id", "region")"#
                )]
            );
        }
    }
}
