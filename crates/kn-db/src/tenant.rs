use std::fmt;
use std::str::FromStr;

use uuid::Uuid;

use crate::error::{DbError, Result};

/// A tenant id that is a real, canonical UUID.
///
/// There is no `Default`, no `From<Uuid>`, no `From<&str>` and no public field: every
/// constructor validates. The empty string, the nil UUID (the classic "no tenant" sentinel) and
/// any other text cannot become a `TenantId`, so they cannot reach [`crate::Db::begin_tenant`].
/// `Display` is the lower-case hyphenated form, which is what the binding carries.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TenantId(Uuid);

impl TenantId {
    /// Parses the canonical 36-character hyphenated form, in either case. Braced, URN and
    /// unhyphenated forms are refused, so one tenant has one accepted spelling.
    pub fn parse(value: &str) -> Result<Self> {
        if value.is_empty() {
            return Err(DbError::InvalidTenantId("empty"));
        }
        if value.len() != 36 {
            return Err(DbError::InvalidTenantId("not a 36-character hyphenated UUID"));
        }
        let uuid = Uuid::try_parse(value).map_err(|_| DbError::InvalidTenantId("not a UUID"))?;
        Self::from_uuid(uuid)
    }

    /// Wraps a UUID read from a `uuid` column, refusing the nil UUID.
    pub fn from_uuid(uuid: Uuid) -> Result<Self> {
        if uuid.is_nil() {
            return Err(DbError::InvalidTenantId("the nil UUID is not a tenant"));
        }
        Ok(Self(uuid))
    }

    /// A new tenant id (UUIDv7, spec p1/02 convention 1).
    pub fn generate() -> Self {
        Self(Uuid::now_v7())
    }

    /// The UUID, to bind as a statement parameter.
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0.hyphenated(), f)
    }
}

impl fmt::Debug for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TenantId({})", self.0.hyphenated())
    }
}

impl FromStr for TenantId {
    type Err = DbError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Postgres truncates longer identifiers silently, so two names could collapse into one.
pub(crate) const PG_IDENT_MAX_LEN: usize = 63;

/// Checks an identifier: 1–63 bytes, a letter or `_` first, then letters, digits, `_` and
/// (where `extra` allows it) `-`.
pub(crate) fn check_identifier(kind: &'static str, value: &str, extra: &[char]) -> Result<()> {
    let invalid = |reason| DbError::InvalidName { kind, reason };
    if value.is_empty() {
        return Err(invalid("empty"));
    }
    if value.len() > PG_IDENT_MAX_LEN {
        return Err(invalid("longer than 63 bytes (Postgres would truncate it)"));
    }
    let mut chars = value.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
        return Err(invalid("must start with a letter or underscore"));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || extra.contains(&c)) {
        return Err(invalid("contains a character other than a letter, digit or '_'"));
    }
    Ok(())
}

/// `"name"`, with embedded quotes doubled. Validation already refuses quotes; this keeps a
/// validation bug from breaking out of the identifier.
pub(crate) fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// The name of a tenant's data schema (user collections, slice 07): a validated Postgres
/// identifier. `public`, `information_schema` and `pg_*` are refused, so a tenant's tables can
/// never resolve to a shared schema (C7).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SchemaName(String);

impl SchemaName {
    /// Checks and wraps a schema name.
    pub fn parse(value: &str) -> Result<Self> {
        check_identifier("schema", value, &[])?;
        let lower = value.to_ascii_lowercase();
        if lower == "public" || lower == "information_schema" || lower.starts_with("pg_") {
            return Err(DbError::InvalidName {
                kind: "schema",
                reason: "public, information_schema and pg_* are not tenant schemas",
            });
        }
        Ok(Self(value.to_owned()))
    }

    /// The name as stored in the tenant registry.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The double-quoted identifier, for SQL text.
    pub fn quoted(&self) -> String {
        quote_identifier(&self.0)
    }
}

impl fmt::Display for SchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for SchemaName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SchemaName({})", self.0)
    }
}

/// What a tenant transaction is bound to: the tenant and its data schema. The tenant registry
/// (slice 06) builds these from the `tenant` table; nothing else should.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantScope {
    id: TenantId,
    data_schema: SchemaName,
}

impl TenantScope {
    /// A tenant and its data schema.
    pub fn new(id: TenantId, data_schema: SchemaName) -> Self {
        Self { id, data_schema }
    }

    /// The tenant.
    pub fn id(&self) -> TenantId {
        self.id
    }

    /// The tenant's data schema.
    pub fn data_schema(&self) -> &SchemaName {
        &self.data_schema
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn tenant_id_refuses_nil_empty_and_non_uuid() {
        for bad in [
            "",
            " ",
            "                                    ",
            "00000000-0000-0000-0000-000000000000",
            "not-a-uuid",
            "a0000000000000000000000000000001",
            "{a0000000-0000-0000-0000-000000000001}",
            "urn:uuid:a0000000-0000-0000-0000-000000000001",
            "a0000000-0000-0000-0000-00000000000g",
            "x'; RESET app.current_tenant_id; --",
            "a0000000-0000-0000-0000-00000000001'",
        ] {
            assert!(TenantId::parse(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(TenantId::from_uuid(Uuid::nil()).is_err());
        let id = TenantId::parse("A0B1C2D3-E4F5-4A6B-8C7D-9E0F1A2B3C4D").unwrap();
        assert_eq!(id.to_string(), "a0b1c2d3-e4f5-4a6b-8c7d-9e0f1a2b3c4d");
        assert_eq!(TenantId::parse(&id.to_string()).unwrap(), id);
        let generated = TenantId::generate();
        assert_eq!(generated.as_uuid().get_version_num(), 7);
    }

    #[test]
    fn schema_name_is_a_tenant_identifier() {
        assert!(SchemaName::parse("t_0192f1a2b3c4d5e6f708192a3b4c5d6e").is_ok());
        assert!(SchemaName::parse(&"s".repeat(63)).is_ok());
        for bad in [
            "",
            "public",
            "PUBLIC",
            "information_schema",
            "pg_catalog",
            "pg_temp_1",
            "1abc",
            "a-b",
            "a\"b",
            "a b",
            "naïve",
            &"s".repeat(64),
        ] {
            assert!(SchemaName::parse(bad).is_err(), "{bad:?} must be refused");
        }
        assert_eq!(quote_identifier("x\"y"), "\"x\"\"y\"");
    }
}
