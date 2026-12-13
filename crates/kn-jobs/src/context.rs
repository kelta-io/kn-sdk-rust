//! The node context a unit of work carries (kn-dev spec p9/06 R1–R3): the node it runs at, the
//! assignment it acts through and when that context was last seen alive. Never a set of node ids:
//! every hop opens a fresh `TenantTx` bound at the node and reads reach from the closure there.
//!
//! A [`NodeContext`] is made in exactly one of three ways (R2), so new work narrows and never
//! widens: [`NodeContext::bound`] (the enqueuing transaction's own binding, checked alive in it),
//! [`NodeContext::narrowed`] (a node inside the transaction's reach, probed in it) and
//! [`NodeContext::system`] (the root, for work that acts for no user). Its fields are private and
//! it has no `Default`, `Deserialize` or other constructor.

use std::fmt;

use futures::future::BoxFuture;
use jiff::Timestamp;
use kn_db::{TenantId, TenantTx};
use uuid::Uuid;

/// Why a hop ended its work for good (R3, R4): `details.reason` of `Flow.OrgContextEnded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// (a) The node no longer exists.
    NodeDeleted,
    /// (b) The node or an ancestor is suspended, or was cut off after the context was bound.
    NodeSuspended,
    /// (c) The assignment is not live, is not the actor's, or was cut off after the binding.
    AssignmentEnded,
    /// (d) The assignment's node is no longer an ancestor-or-self of the work's node (a move).
    OutOfReach,
    /// A job's context differs from its run's: a defect (R18).
    Mismatch,
}

impl EndReason {
    /// The wire value.
    pub fn as_str(self) -> &'static str {
        match self {
            EndReason::NodeDeleted => "node-deleted",
            EndReason::NodeSuspended => "node-suspended",
            EndReason::AssignmentEnded => "assignment-ended",
            EndReason::OutOfReach => "out-of-reach",
            EndReason::Mismatch => "mismatch",
        }
    }

    /// The reason `text` names.
    pub fn parse(text: &str) -> Option<Self> {
        [
            EndReason::NodeDeleted,
            EndReason::NodeSuspended,
            EndReason::AssignmentEnded,
            EndReason::OutOfReach,
            EndReason::Mismatch,
        ]
        .into_iter()
        .find(|r| r.as_str() == text)
    }
}

impl fmt::Display for EndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a context could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ContextError {
    /// The enqueuing transaction's own context has ended (a request's `403 ORG_CONTEXT_ENDED`).
    #[error("the node context has ended: {0}")]
    Ended(EndReason),
    /// The node is outside the transaction's reach: nothing is enqueued.
    #[error("the node is outside the transaction's reach")]
    OutOfReach,
    /// A database error.
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

/// R3's check, the platform's (kn-core's `core_org_tree::hop`): kn-jobs knows no org tree table
/// beyond the closure. `None` when the context is alive; the first failure otherwise. For a
/// context without an assignment it checks only that the node exists.
pub trait ContextCheck: Send + Sync {
    /// Checks `context` in `tx`, which is bound at the context's node. `actor` is the work's
    /// user, when it has one: the assignment must be theirs.
    fn check<'a, 'db>(
        &'a self,
        tx: &'a mut TenantTx<'db>,
        context: &'a NodeContext,
        actor: Option<Uuid>,
    ) -> BoxFuture<'a, Result<Option<EndReason>, sqlx::Error>>;

    /// Records that `job`'s context ended with `reason` (R4: the audit event
    /// `work.org-context-ended`), in the transaction bound at its node that records the end. The
    /// default records nothing.
    fn ended<'a, 'db>(
        &'a self,
        tx: &'a mut TenantTx<'db>,
        job: &'a crate::Job,
        reason: EndReason,
    ) -> BoxFuture<'a, Result<(), sqlx::Error>> {
        let _ = (tx, job, reason);
        Box::pin(async { Ok(()) })
    }
}

/// The node context of one unit of work (R1). See the module docs for its three constructors.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NodeContext {
    node: Uuid,
    assignment: Option<Uuid>,
    bound_at: Timestamp,
}

impl fmt::Debug for NodeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeContext")
            .field("node", &self.node)
            .field("assignment", &self.assignment)
            .field("bound_at", &self.bound_at.to_string())
            .finish()
    }
}

/// E1 (kn-dev spec p9/03 R7): one probe of the closure's primary key.
const PROBE: &str = "SELECT EXISTS (SELECT 1 FROM public.org_node_closure c \
                     WHERE c.tenant_id = $1 AND c.ancestor_id = $2 AND c.descendant_id = $3)";

/// The database's clock now, in microseconds: the instant a check saw the context alive.
const NOW: &str = "SELECT (extract(epoch FROM clock_timestamp()) * 1000000)::bigint";

impl NodeContext {
    /// The enqueuing transaction's own binding (R2): its node and `assignment`, the caller's bound
    /// assignment at that node (`None` only at the root, for a caller with no assignment). It runs
    /// `check` in `tx`, so a context already ended is [`ContextError::Ended`], and stamps
    /// `boundAt` with the database clock after the check.
    pub async fn bound(
        tx: &mut TenantTx<'_>,
        assignment: Option<Uuid>,
        actor: Option<Uuid>,
        check: &dyn ContextCheck,
    ) -> Result<Self, ContextError> {
        let node = tx.node();
        if assignment.is_none() && !tx.is_root() {
            return Err(ContextError::Ended(EndReason::AssignmentEnded));
        }
        let draft = Self {
            node,
            assignment,
            bound_at: Timestamp::UNIX_EPOCH,
        };
        if let Some(reason) = check.check(tx, &draft, actor).await? {
            return Err(ContextError::Ended(reason));
        }
        let now: i64 = sqlx::query_scalar(NOW).fetch_one(tx.conn()).await?;
        Ok(Self {
            bound_at: micros(now),
            ..draft
        })
    }

    /// A node in `tx`'s reach (R2), checked with the E1 closure probe in `tx`, acting through
    /// `assignment` as last seen alive at `bound_at` (the actor's, carried from where it was
    /// checked, or the parent work's for work that continues other work, R17). A node outside the
    /// reach is [`ContextError::OutOfReach`]; a context without an assignment is the root's only.
    pub async fn narrowed(
        tx: &mut TenantTx<'_>,
        node: Uuid,
        assignment: Option<Uuid>,
        bound_at: Timestamp,
    ) -> Result<Self, ContextError> {
        let tenant = tx.tenant().as_uuid();
        if assignment.is_none() && node != tenant {
            return Err(ContextError::OutOfReach);
        }
        if node != tx.node() {
            let inside: bool = sqlx::query_scalar(PROBE)
                .bind(tenant)
                .bind(tx.node())
                .bind(node)
                .fetch_one(tx.conn())
                .await?;
            if !inside {
                return Err(ContextError::OutOfReach);
            }
        }
        Ok(Self {
            node,
            assignment,
            bound_at,
        })
    }

    /// The root of `tenant`, no assignment, `boundAt` now (R2): work that acts for no user.
    /// `label` names the path, as a root binding's label does; each one is listed in the
    /// service's `ROOT_BINDINGS` scan.
    pub fn system(tenant: TenantId, label: &'static str) -> Self {
        let _ = label;
        Self {
            node: tenant.as_uuid(),
            assignment: None,
            bound_at: Timestamp::now(),
        }
    }

    /// The context of a stored row (kn-jobs' own load): the row was written through one of the
    /// three constructors.
    pub(crate) fn stored(node: Uuid, assignment: Option<Uuid>, bound_at: Timestamp) -> Self {
        Self {
            node,
            assignment,
            bound_at,
        }
    }

    /// The same context with `boundAt` now: a retry or a replay is new work at the same context
    /// (R5), which passes the next check only if the context is alive now.
    #[must_use]
    pub fn renewed(self) -> Self {
        Self {
            bound_at: Timestamp::now(),
            ..self
        }
    }

    /// The node the work runs at.
    pub fn node(&self) -> Uuid {
        self.node
    }

    /// The assignment it acts through; `None` for system work (at the root).
    pub fn assignment(&self) -> Option<Uuid> {
        self.assignment
    }

    /// When the context was last seen alive.
    pub fn bound_at(&self) -> Timestamp {
        self.bound_at
    }

    /// Whether it is system work: no assignment, at the root.
    pub fn is_system(&self) -> bool {
        self.assignment.is_none()
    }

    /// The binding a transaction of this work opens with: its node, and the assignment it acts
    /// through when it has one (kn-dev spec p9/06 R3), so the hop reads that assignment's row
    /// wherever it sits above the node.
    pub fn binding(&self) -> kn_db::NodeBinding {
        match self.assignment {
            Some(assignment) => kn_db::NodeBinding::assigned(self.node, assignment),
            None => kn_db::NodeBinding::node(self.node),
        }
    }

    /// `boundAt` in microseconds since the epoch, as stored.
    pub fn bound_at_micros(&self) -> i64 {
        self.bound_at.as_microsecond()
    }
}

pub(crate) fn micros(us: i64) -> Timestamp {
    Timestamp::from_microsecond(us).unwrap_or(Timestamp::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_round_trip() {
        for reason in [
            EndReason::NodeDeleted,
            EndReason::NodeSuspended,
            EndReason::AssignmentEnded,
            EndReason::OutOfReach,
            EndReason::Mismatch,
        ] {
            assert_eq!(EndReason::parse(reason.as_str()), Some(reason));
        }
        assert_eq!(EndReason::parse("other"), None);
    }

    #[test]
    fn system_binds_root() {
        let tenant = TenantId::from_uuid(Uuid::now_v7()).expect("a tenant id");
        let context = NodeContext::system(tenant, "test");
        assert_eq!(context.node(), tenant.as_uuid());
        assert!(context.is_system());
        assert_eq!(context.assignment(), None);
    }

    #[test]
    fn renewed_keeps_node_and_assignment() {
        let context = NodeContext::stored(Uuid::now_v7(), Some(Uuid::now_v7()), Timestamp::UNIX_EPOCH);
        let renewed = context.renewed();
        assert_eq!(renewed.node(), context.node());
        assert_eq!(renewed.assignment(), context.assignment());
        assert!(renewed.bound_at() > context.bound_at());
    }
}
