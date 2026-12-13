//! Where a queue's tables live, and every statement the queue runs on them.
//!
//! kn-core's queue is the tables of its own migration, found on the search path (`public`). A
//! module that keeps its own queue holds the same two tables in its own schema and names it with
//! [`crate::JobQueue::in_schema`]. As in kn-outbox, the SQL stays static text: each schema's
//! statements are rendered once from this file's constants and a validated [`SchemaName`], and
//! kept for the life of the process, so sqlx sees `&'static str` and no statement interpolates
//! anything else. Every statement a `TenantTx` runs names its tenant explicitly
//! (`tenant_id = $2`) besides the row-level policy.

use std::sync::{Mutex, PoisonError};

use kn_db::SchemaName;

/// Every statement kn-jobs runs, for one schema.
pub(crate) struct Statements {
    /// The schema's name (`public` for kn-core's).
    pub(crate) name: &'static str,
    pub(crate) enqueue: &'static str,
    pub(crate) claim_lock: &'static str,
    pub(crate) claim_candidates: &'static str,
    pub(crate) claim_one: &'static str,
    pub(crate) load: &'static str,
    pub(crate) renew: &'static str,
    pub(crate) complete: &'static str,
    pub(crate) retry: &'static str,
    pub(crate) release: &'static str,
    pub(crate) move_dead: &'static str,
    pub(crate) dead_list: &'static str,
    pub(crate) dead_replay: &'static str,
    pub(crate) dead_discard: &'static str,
    #[cfg_attr(not(any(test, feature = "testing")), allow(dead_code))]
    pub(crate) depth: &'static str,
}

/// The statements rendered so far, one per schema: a handful per process, kept for its life.
static RENDERED: Mutex<Vec<&'static Statements>> = Mutex::new(Vec::new());

pub(crate) fn statements(schema: Option<&SchemaName>) -> &'static Statements {
    let name = schema.map_or("public", SchemaName::as_str);
    let mut rendered = RENDERED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(sql) = rendered.iter().find(|s| s.name == name) {
        return sql;
    }
    let prefix = schema.map(|s| format!("{}.", s.quoted())).unwrap_or_default();
    let sql: &'static Statements = Box::leak(Box::new(render(leak(name.to_owned()), &prefix)));
    rendered.push(sql);
    sql
}

fn leak(text: String) -> &'static str {
    Box::leak(text.into_boxed_str())
}

/// Rows a claim may take: due and unheld, or held by a lease that ran out.
const CLAIMABLE: &str = "((lease IS NULL AND run_at <= now()) OR (lease IS NOT NULL AND leased_until <= now()))";

/// The advisory lock class of the claim: `kjob`.
const CLAIM_LOCK_CLASS: i32 = 0x6b6a_6f62;

/// The statements with every table name prefixed by `p` (empty, or `"schema".`).
fn render(name: &'static str, p: &str) -> Statements {
    let s = |text: String| leak(text);
    Statements {
        name,
        enqueue: s(format!(
            "INSERT INTO {p}job_queue (id, tenant_id, kind, payload, run_at, max_attempts, \
                                       backoff_seconds, timeout_seconds, org_node_id, org_assignment_id, bound_at) \
             VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5::float8), $6, $7, $8, $9, $10, \
                     to_timestamp(($11::bigint)::float8 / 1000000))"
        )),
        // One claimer at a time per queue: the running counts it reads stay true until it
        // commits, so the per-tenant limit is exact across replicas.
        claim_lock: s(format!(
            "SELECT pg_advisory_xact_lock({CLAIM_LOCK_CLASS}, hashtext('{name}'))"
        )),
        // The tenants with claimable work, the least busy first, then the longest waiting.
        claim_candidates: s(format!(
            "SELECT c.tenant_id, \
                    (SELECT count(*) FROM {p}job_queue r \
                      WHERE r.tenant_id = c.tenant_id AND r.lease IS NOT NULL AND r.leased_until > now())::bigint \
                      AS running \
             FROM (SELECT tenant_id, min(run_at) AS oldest FROM {p}job_queue WHERE {CLAIMABLE} \
                   GROUP BY tenant_id) c \
             ORDER BY running, c.oldest, c.tenant_id LIMIT $1"
        )),
        claim_one: s(format!(
            "UPDATE {p}job_queue SET lease = $2, leased_until = now() + make_interval(secs => $3::float8), \
                                     attempts = attempts + 1 \
             WHERE id = (SELECT id FROM {p}job_queue WHERE tenant_id = $1 AND {CLAIMABLE} \
                         ORDER BY run_at, id LIMIT 1 FOR UPDATE SKIP LOCKED) \
             RETURNING tenant_id, id, org_node_id, org_assignment_id"
        )),
        load: s(format!(
            "SELECT kind, payload, attempts, max_attempts, backoff_seconds, timeout_seconds, last_error, \
                    org_node_id, org_assignment_id, \
                    (extract(epoch FROM bound_at) * 1000000)::bigint AS bound_us, \
                    (extract(epoch FROM run_at) * 1000000)::bigint AS run_us, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us \
             FROM {p}job_queue WHERE id = $1 AND tenant_id = $2 AND lease = $3"
        )),
        renew: s(format!(
            "UPDATE {p}job_queue SET leased_until = now() + make_interval(secs => $4::float8) \
             WHERE id = $1 AND tenant_id = $2 AND lease = $3"
        )),
        complete: s(format!(
            "DELETE FROM {p}job_queue WHERE id = $1 AND tenant_id = $2 AND lease = $3"
        )),
        retry: s(format!(
            "UPDATE {p}job_queue SET lease = NULL, leased_until = NULL, \
                                     run_at = now() + make_interval(secs => $4::float8), last_error = $5 \
             WHERE id = $1 AND tenant_id = $2 AND lease = $3"
        )),
        // A graceful stop hands the job back without spending its attempt.
        release: s(format!(
            "UPDATE {p}job_queue SET lease = NULL, leased_until = NULL, attempts = greatest(attempts - 1, 0) \
             WHERE id = $1 AND tenant_id = $2 AND lease = $3"
        )),
        move_dead: s(format!(
            "WITH moved AS (DELETE FROM {p}job_queue WHERE id = $1 AND lease = $2 \
                            RETURNING id, tenant_id, kind, payload, attempts, max_attempts, backoff_seconds, \
                                      timeout_seconds, last_error, created_at, org_node_id, org_assignment_id, \
                                      bound_at) \
             INSERT INTO {p}job_queue_dead (id, tenant_id, kind, payload, attempts, max_attempts, \
                                            backoff_seconds, timeout_seconds, last_error, created_at, reason, \
                                            org_node_id, org_assignment_id, bound_at) \
             SELECT id, tenant_id, kind, payload, attempts, max_attempts, backoff_seconds, timeout_seconds, \
                    last_error, created_at, $3, org_node_id, org_assignment_id, bound_at FROM moved"
        )),
        dead_list: s(format!(
            "SELECT id, tenant_id, kind, attempts, max_attempts, last_error, reason, \
                    (extract(epoch FROM created_at) * 1000000)::bigint AS created_us, \
                    (extract(epoch FROM dead_at) * 1000000)::bigint AS dead_us \
             FROM {p}job_queue_dead ORDER BY dead_at, id LIMIT $1"
        )),
        dead_replay: s(format!(
            "WITH moved AS (DELETE FROM {p}job_queue_dead WHERE id = $1 \
                            RETURNING id, tenant_id, kind, payload, max_attempts, backoff_seconds, \
                                      timeout_seconds, last_error, created_at, org_node_id, org_assignment_id) \
             INSERT INTO {p}job_queue (id, tenant_id, kind, payload, run_at, max_attempts, backoff_seconds, \
                                       timeout_seconds, last_error, created_at, org_node_id, org_assignment_id, \
                                       bound_at) \
             SELECT id, tenant_id, kind, payload, now(), max_attempts, backoff_seconds, timeout_seconds, \
                    last_error, created_at, org_node_id, org_assignment_id, now() FROM moved"
        )),
        dead_discard: s(format!("DELETE FROM {p}job_queue_dead WHERE id = $1")),
        depth: s(format!(
            "SELECT (SELECT count(*) FROM {p}job_queue), (SELECT count(*) FROM {p}job_queue_dead)"
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn core_is_unqualified_and_named_is_quoted() {
        let core = statements(None);
        assert_eq!(core.name, "public");
        assert!(core.enqueue.starts_with("INSERT INTO job_queue "));
        let named = statements(Some(&SchemaName::parse("mod_j").unwrap()));
        assert_eq!(named.name, "mod_j");
        assert!(named.enqueue.starts_with("INSERT INTO \"mod_j\".job_queue "));
        assert!(std::ptr::eq(
            named,
            statements(Some(&SchemaName::parse("mod_j").unwrap()))
        ));
    }

    #[test]
    fn every_table_name_is_qualified() {
        let sql = statements(Some(&SchemaName::parse("mod_k").unwrap()));
        for text in [
            sql.enqueue,
            sql.claim_candidates,
            sql.claim_one,
            sql.load,
            sql.renew,
            sql.complete,
            sql.retry,
            sql.release,
            sql.move_dead,
            sql.dead_list,
            sql.dead_replay,
            sql.dead_discard,
            sql.depth,
        ] {
            for word in text.split_whitespace() {
                let bare = word.trim_matches(|c: char| c == '(' || c == ')' || c == ',');
                assert!(
                    !matches!(bare, "job_queue" | "job_queue_dead"),
                    "unqualified table in {text}"
                );
            }
        }
    }

    #[test]
    fn tenant_statements_name_their_tenant() {
        let sql = statements(None);
        for text in [sql.load, sql.renew, sql.complete, sql.retry, sql.release] {
            assert!(text.contains("tenant_id = $2"), "{text}");
        }
    }
}
