//! Where an outbox's queue tables live (spec p1/09b X3; spec p1/05 → Outbox contract).
//!
//! kn-core's outbox is the tables of its own migration, found on the search path (`public`).
//! A module that keeps its own outbox, such as kn-identity's revocation markers (spec p1/09b
//! O2), holds the same five tables in its own schema and names it with [`QueueSchema::named`].
//! Every statement of [`crate::Outbox`], [`crate::Relay`], [`crate::dead`] and
//! [`crate::testing`] then reads and writes that schema's tables.
//!
//! The SQL stays static text: each schema's statements are rendered once from this file's
//! constants and a validated [`SchemaName`], and kept for the life of the process, so sqlx sees
//! `&'static str` and no statement interpolates anything else.

use std::fmt;
use std::sync::{Mutex, PoisonError};

use kn_db::SchemaName;

/// The schema of an outbox's queue tables. Cheap to copy; two values for one schema are equal.
#[derive(Clone, Copy)]
pub struct QueueSchema {
    sql: &'static Statements,
}

impl QueueSchema {
    /// kn-core's queue tables: unqualified names, resolved on the search path (`public`).
    pub fn core() -> Self {
        named_or_core(None)
    }

    /// The queue tables in `schema` (a module's own outbox, spec p1/09b X3).
    pub fn named(schema: &SchemaName) -> Self {
        named_or_core(Some(schema))
    }

    /// The schema's name: `public` for [`QueueSchema::core`].
    pub fn name(&self) -> &'static str {
        self.sql.name
    }

    pub(crate) fn sql(&self) -> &'static Statements {
        self.sql
    }
}

impl Default for QueueSchema {
    fn default() -> Self {
        Self::core()
    }
}

impl PartialEq for QueueSchema {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.sql, other.sql)
    }
}

impl Eq for QueueSchema {}

impl fmt::Debug for QueueSchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "QueueSchema({})", self.sql.name)
    }
}

/// Every statement kn-outbox runs, for one schema.
pub(crate) struct Statements {
    /// The schema's name (`public` for kn-core's).
    pub(crate) name: &'static str,
    pub(crate) partitions: &'static str,
    pub(crate) insert_tenant: &'static str,
    pub(crate) insert_platform: &'static str,
    pub(crate) claim_partition: &'static str,
    pub(crate) startup_heads: &'static str,
    pub(crate) startup_remaining: &'static str,
    pub(crate) startup_partition: &'static str,
    pub(crate) claim_tenant_before: &'static str,
    pub(crate) claim_platform_before: &'static str,
    pub(crate) claim_tenant_rows: &'static str,
    pub(crate) claim_platform_rows: &'static str,
    pub(crate) delete_tenant: &'static str,
    pub(crate) delete_platform: &'static str,
    pub(crate) stats_depth: &'static str,
    pub(crate) stats_dead: &'static str,
    pub(crate) oldest_heads: &'static str,
    pub(crate) dead_list: &'static str,
    pub(crate) dead_replay_tenant: &'static str,
    pub(crate) dead_replay_platform: &'static str,
    pub(crate) dead_discard_tenant: &'static str,
    pub(crate) dead_discard_platform: &'static str,
    pub(crate) move_dead_tenant: &'static str,
    pub(crate) move_dead_platform: &'static str,
    pub(crate) depth: &'static str,
}

/// The statements rendered so far, one per schema: a handful per process, kept for its life.
static RENDERED: Mutex<Vec<&'static Statements>> = Mutex::new(Vec::new());

fn named_or_core(schema: Option<&SchemaName>) -> QueueSchema {
    let name = schema.map_or("public", SchemaName::as_str);
    let mut rendered = RENDERED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(sql) = rendered.iter().find(|s| s.name == name) {
        return QueueSchema { sql };
    }
    let prefix = schema.map(|s| format!("{}.", s.quoted())).unwrap_or_default();
    let sql: &'static Statements = Box::leak(Box::new(render(leak(name.to_owned()), &prefix)));
    rendered.push(sql);
    QueueSchema { sql }
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// The statements with every table name prefixed by `p` (empty, or `"schema".`).
fn render(name: &'static str, p: &str) -> Statements {
    let s = |text: String| leak(text);
    Statements {
        name,
        partitions: s(format!("SELECT partition FROM {p}outbox_partition ORDER BY partition")),
        insert_tenant: s(format!(
            "INSERT INTO {p}outbox (partition, id, tenant_id, org_node_id, kind, headers, payload) \
             VALUES ($1, $2, $3, $7, $4, $5::jsonb, $6) RETURNING seq"
        )),
        insert_platform: s(format!(
            "INSERT INTO {p}platform_outbox (partition, id, kind, headers, payload) \
             VALUES ($1, $2, $3, $4::jsonb, $5) RETURNING seq"
        )),
        claim_partition: s(format!(
            "SELECT p.partition FROM {p}outbox_partition p \
             WHERE EXISTS (SELECT 1 FROM {p}outbox o WHERE o.partition = p.partition) \
                OR EXISTS (SELECT 1 FROM {p}platform_outbox o WHERE o.partition = p.partition) \
             ORDER BY (p.partition::int - $1::int + $2::int) % $2::int \
             LIMIT 1 FOR UPDATE OF p SKIP LOCKED"
        )),
        startup_heads: s(format!(
            "SELECT p.partition, (SELECT max(seq) FROM {p}outbox o WHERE o.partition = p.partition), \
             (SELECT max(seq) FROM {p}platform_outbox o WHERE o.partition = p.partition) \
             FROM {p}outbox_partition p ORDER BY p.partition"
        )),
        startup_remaining: s(format!(
            "SELECT EXISTS (SELECT 1 FROM {p}outbox WHERE partition = $1 AND seq <= $2) \
                OR EXISTS (SELECT 1 FROM {p}platform_outbox WHERE partition = $1 AND seq <= $3)"
        )),
        startup_partition: s(format!(
            "SELECT partition FROM {p}outbox_partition WHERE partition = $1 FOR UPDATE SKIP LOCKED"
        )),
        claim_tenant_before: s(format!(
            "SELECT seq, id, tenant_id, org_node_id, kind, headers::text AS headers, payload, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
             FROM {p}outbox WHERE partition = $1 AND seq <= $3 ORDER BY seq LIMIT $2"
        )),
        claim_platform_before: s(format!(
            "SELECT seq, id, NULL::uuid AS tenant_id, NULL::uuid AS org_node_id, kind, headers::text AS headers, payload, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
             FROM {p}platform_outbox WHERE partition = $1 AND seq <= $3 ORDER BY seq LIMIT $2"
        )),
        claim_tenant_rows: s(format!(
            "SELECT seq, id, tenant_id, org_node_id, kind, headers::text AS headers, payload, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
             FROM {p}outbox WHERE partition = $1 ORDER BY seq LIMIT $2"
        )),
        claim_platform_rows: s(format!(
            "SELECT seq, id, NULL::uuid AS tenant_id, NULL::uuid AS org_node_id, kind, headers::text AS headers, payload, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
             FROM {p}platform_outbox WHERE partition = $1 ORDER BY seq LIMIT $2"
        )),
        delete_tenant: s(format!("DELETE FROM {p}outbox WHERE partition = $1 AND seq = ANY($2)")),
        delete_platform: s(format!(
            "DELETE FROM {p}platform_outbox WHERE partition = $1 AND seq = ANY($2)"
        )),
        stats_depth: s(format!(
            "SELECT 'tenant' AS queue, partition, count(*)::bigint AS depth, \
                    extract(epoch FROM now() - min(created_at))::float8 AS oldest \
             FROM {p}outbox GROUP BY partition \
             UNION ALL \
             SELECT 'platform', partition, count(*)::bigint, \
                    extract(epoch FROM now() - min(created_at))::float8 \
             FROM {p}platform_outbox GROUP BY partition"
        )),
        oldest_heads: s(format!(
            "SELECT extract(epoch FROM now() - (SELECT o.created_at FROM {p}outbox o \
                        WHERE o.partition = p.partition ORDER BY o.seq LIMIT 1))::float8, \
                    extract(epoch FROM now() - (SELECT o.created_at FROM {p}platform_outbox o \
                        WHERE o.partition = p.partition ORDER BY o.seq LIMIT 1))::float8 \
             FROM {p}outbox_partition p"
        )),
        stats_dead: s(format!(
            "SELECT (SELECT count(*) FROM {p}outbox_dead), (SELECT count(*) FROM {p}platform_outbox_dead)"
        )),
        dead_list: s(format!(
            "SELECT * FROM ( \
                SELECT 'tenant' AS queue, id, tenant_id, org_node_id, kind, partition, seq, \
                       octet_length(payload)::bigint AS bytes, \
                       reason, (extract(epoch FROM created_at) * 1000000)::bigint AS created_us, \
                       (extract(epoch FROM dead_at) * 1000000)::bigint AS dead_us \
                FROM {p}outbox_dead \
                UNION ALL \
                SELECT 'platform', id, NULL::uuid, NULL::uuid, kind, partition, seq, octet_length(payload)::bigint, \
                       reason, (extract(epoch FROM created_at) * 1000000)::bigint, \
                       (extract(epoch FROM dead_at) * 1000000)::bigint \
                FROM {p}platform_outbox_dead) d \
             ORDER BY dead_us, id LIMIT $1"
        )),
        dead_replay_tenant: s(format!(
            "WITH moved AS (DELETE FROM {p}outbox_dead WHERE id = $1 \
                            RETURNING partition, seq, id, tenant_id, org_node_id, kind, headers, payload, created_at) \
             INSERT INTO {p}outbox (partition, seq, id, tenant_id, org_node_id, kind, headers, payload, created_at) \
             OVERRIDING SYSTEM VALUE \
             SELECT partition, seq, id, tenant_id, org_node_id, kind, headers, payload, created_at FROM moved"
        )),
        dead_replay_platform: s(format!(
            "WITH moved AS (DELETE FROM {p}platform_outbox_dead WHERE id = $1 \
                            RETURNING partition, seq, id, kind, headers, payload, created_at) \
             INSERT INTO {p}platform_outbox (partition, seq, id, kind, headers, payload, created_at) \
             OVERRIDING SYSTEM VALUE \
             SELECT partition, seq, id, kind, headers, payload, created_at FROM moved"
        )),
        dead_discard_tenant: s(format!("DELETE FROM {p}outbox_dead WHERE id = $1")),
        dead_discard_platform: s(format!("DELETE FROM {p}platform_outbox_dead WHERE id = $1")),
        move_dead_tenant: s(format!(
            "WITH moved AS (DELETE FROM {p}outbox WHERE partition = $1 AND seq = $2 \
                            RETURNING partition, seq, id, tenant_id, org_node_id, kind, headers, payload, created_at) \
             INSERT INTO {p}outbox_dead (partition, seq, id, tenant_id, org_node_id, kind, headers, payload, created_at, reason) \
             SELECT partition, seq, id, tenant_id, org_node_id, kind, headers, payload, created_at, $3 FROM moved"
        )),
        move_dead_platform: s(format!(
            "WITH moved AS (DELETE FROM {p}platform_outbox WHERE partition = $1 AND seq = $2 \
                            RETURNING partition, seq, id, kind, headers, payload, created_at) \
             INSERT INTO {p}platform_outbox_dead (partition, seq, id, kind, headers, payload, created_at, reason) \
             SELECT partition, seq, id, kind, headers, payload, created_at, $3 FROM moved"
        )),
        depth: s(format!(
            "SELECT (SELECT count(*) FROM {p}outbox), (SELECT count(*) FROM {p}platform_outbox)"
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn core_is_unqualified_and_named_is_quoted() {
        let core = QueueSchema::core();
        assert_eq!(core.name(), "public");
        assert!(core.sql().insert_tenant.starts_with("INSERT INTO outbox "));
        let named = QueueSchema::named(&SchemaName::parse("mod_q").unwrap());
        assert_eq!(named.name(), "mod_q");
        assert!(named.sql().insert_tenant.starts_with("INSERT INTO \"mod_q\".outbox "));
        assert!(
            named
                .sql()
                .claim_partition
                .contains("FROM \"mod_q\".outbox_partition p")
        );
        assert!(!named.sql().claim_partition.contains(" outbox o"));
    }

    #[test]
    fn one_rendering_per_schema() {
        let a = QueueSchema::named(&SchemaName::parse("mod_r").unwrap());
        let b = QueueSchema::named(&SchemaName::parse("mod_r").unwrap());
        assert_eq!(a, b);
        assert!(std::ptr::eq(a.sql(), b.sql()));
        assert_ne!(a, QueueSchema::core());
        assert_eq!(QueueSchema::default(), QueueSchema::core());
    }

    #[test]
    fn every_table_name_is_qualified() {
        let named = QueueSchema::named(&SchemaName::parse("mod_s").unwrap());
        let sql = named.sql();
        for text in [
            sql.partitions,
            sql.insert_tenant,
            sql.insert_platform,
            sql.claim_partition,
            sql.startup_heads,
            sql.startup_remaining,
            sql.startup_partition,
            sql.claim_tenant_before,
            sql.claim_platform_before,
            sql.claim_tenant_rows,
            sql.claim_platform_rows,
            sql.delete_tenant,
            sql.delete_platform,
            sql.stats_depth,
            sql.stats_dead,
            sql.oldest_heads,
            sql.dead_list,
            sql.dead_replay_tenant,
            sql.dead_replay_platform,
            sql.dead_discard_tenant,
            sql.dead_discard_platform,
            sql.move_dead_tenant,
            sql.move_dead_platform,
            sql.depth,
        ] {
            for word in text.split_whitespace() {
                let bare = word.trim_matches(|c: char| c == '(' || c == ')' || c == ',');
                assert!(
                    !matches!(
                        bare,
                        "outbox" | "outbox_dead" | "platform_outbox" | "platform_outbox_dead" | "outbox_partition"
                    ),
                    "unqualified table in {text}"
                );
            }
        }
    }
}
