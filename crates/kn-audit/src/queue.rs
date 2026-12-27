use std::sync::Arc;

use kn_db::{PlatformTx, TenantId, TenantTx};
use kn_outbox::{EventScope, Outbox, PendingReceipt};
use uuid::Uuid;

use crate::capacity::{CapacityView, LaneDecided};
use crate::catalog::Lane;
use crate::error::{AuditError, Result};
use crate::event::{AuditEvent, PlatformAuditEvent, SCHEMA_VERSION};
use crate::store::{NewPending, PendingStore};

const EDGE_PRODUCER: &str = "kn-edge";

/// A source's audit queue: its own `Outbox::in_schema` handle, its pending records and its
/// capacity view.
#[derive(Clone, Debug)]
pub struct AuditQueue {
    outbox: Outbox,
    store: PendingStore,
    producer: &'static str,
    capacity: Arc<CapacityView>,
}

/// What [`enqueue_intake`] did with an item.
#[derive(Debug)]
pub enum Intake {
    /// Enqueued; commit it.
    Accepted(PendingReceipt),
    /// The `intake` lane is closed: count it. The rest of the group commits.
    Dropped,
}

impl AuditQueue {
    /// The queue of `producer`.
    pub fn new(outbox: Outbox, store: PendingStore, producer: &'static str, capacity: Arc<CapacityView>) -> Self {
        Self {
            outbox,
            store,
            producer,
            capacity,
        }
    }

    /// The queue's outbox, for `Outbox::commit_all`.
    pub fn outbox(&self) -> &Outbox {
        &self.outbox
    }

    /// The capacity view.
    pub fn capacity(&self) -> &Arc<CapacityView> {
        &self.capacity
    }

    /// The pending records.
    pub fn store(&self) -> PendingStore {
        self.store
    }

    /// The producer.
    pub fn producer(&self) -> &'static str {
        self.producer
    }

    /// An attempt's step 2: the one `ordinary` lane decision of every failed outcome.
    pub fn decide_attempt(&self, tenant: TenantId) -> Result<LaneDecided> {
        self.capacity.check(tenant.as_uuid(), Lane::Ordinary)?;
        Ok(LaneDecided::mint())
    }

    /// Step 2 of a password change: the lane decision and the member count of `actor`, for
    /// `password.change-failed`.
    pub fn decide_member_attempt(&self, tenant: TenantId, actor: Uuid) -> Result<LaneDecided> {
        let decided = self.decide_attempt(tenant)?;
        self.capacity.count_member(tenant.as_uuid(), actor)?;
        Ok(decided)
    }

    /// The window closer's decision: a closed event's charge was taken with its repeats, so a
    /// closed lane cannot strand a window.
    pub fn decide_window_close(&self) -> LaneDecided {
        LaneDecided::mint()
    }

    /// The lane check and the member count of [`enqueue`].
    fn admit(&self, tenant: Uuid, event: &AuditEvent) -> Result<Lane> {
        let lane = event.lane().ok_or(AuditError::Invalid("a tenant entry has a lane"))?;
        if lane == Lane::Intake {
            return Err(AuditError::Invalid("an intake entry goes through enqueue_intake"));
        }
        if let Err(closed) = self.capacity.check(tenant, lane) {
            if lane == Lane::Containment {
                self.capacity.containment_refused(tenant, event.event_type());
            }
            return Err(closed);
        }
        if let Some(member) = event.member() {
            self.capacity.count_member(tenant, member)?;
        }
        Ok(lane)
    }

    async fn write(
        &self,
        tx: &mut TenantTx<'_>,
        event: &AuditEvent,
        lane: Lane,
        producer: &str,
    ) -> Result<PendingReceipt> {
        let tenant = tx.tenant();
        // Kn-dev spec p9/06 R56: the actor's node and assignment are the transaction's binding.
        let event = &event.placed(tenant.as_uuid(), tx.node(), tx.assignment());
        let rendered = event.render(Some(tenant.as_uuid()), producer)?;
        let receipt = self.outbox.enqueue(tx, rendered.message()).await?;
        let record = NewPending {
            id: rendered.id,
            lane: lane.as_str(),
            producer: &rendered.producer,
            schema_version: SCHEMA_VERSION,
            digest: rendered.digest.as_bytes(),
            payload: &rendered.body,
            platform_actor: rendered.platform_actor.as_deref(),
            charged_bytes: charged(self.capacity.charge(event.observations)),
            next_attempt: self.capacity.republish(),
        };
        self.store.insert(tx, record).await?;
        self.capacity.touch(tenant.as_uuid());
        Ok(receipt)
    }
}

fn charged(bytes: u64) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

/// Writes a tenant event on `queue` in `tx`: the lane check, the member count, the queue row and
/// the pending record. An `Err` must roll the action back.
pub async fn enqueue(queue: &AuditQueue, tx: &mut TenantTx<'_>, event: AuditEvent) -> Result<PendingReceipt> {
    let lane = queue.admit(tx.tenant().as_uuid(), &event)?;
    queue.write(tx, &event, lane, queue.producer).await
}

/// [`enqueue`] in a labelled platform transaction writing `tenant`'s rows: a package install or a
/// sweep that changes a user (a core write pipeline's `Tx::PlatformFor`).
pub async fn enqueue_for(
    queue: &AuditQueue,
    tx: &mut PlatformTx<'_>,
    tenant: TenantId,
    event: AuditEvent,
) -> Result<PendingReceipt> {
    let lane = queue.admit(tenant.as_uuid(), &event)?;
    // Kn-dev spec p9/06 R56: platform work for a tenant acts at its root.
    let event = event.placed(tenant.as_uuid(), tenant.as_uuid(), None);
    let rendered = event.render(Some(tenant.as_uuid()), queue.producer)?;
    let receipt = queue
        .outbox
        .enqueue_platform(tx, EventScope::Tenant(tenant), rendered.message())
        .await?;
    let record = NewPending {
        id: rendered.id,
        lane: lane.as_str(),
        producer: &rendered.producer,
        schema_version: SCHEMA_VERSION,
        digest: rendered.digest.as_bytes(),
        payload: &rendered.body,
        platform_actor: rendered.platform_actor.as_deref(),
        charged_bytes: charged(queue.capacity.charge(event.observations)),
        next_attempt: queue.capacity.republish(),
    };
    queue.store.insert_for(tx, tenant.as_uuid(), record).await?;
    queue.capacity.touch(tenant.as_uuid());
    Ok(receipt)
}

/// [`enqueue`] after the lane was decided: an attempt's outcome write and the window closer.
pub async fn enqueue_decided(
    queue: &AuditQueue,
    tx: &mut TenantTx<'_>,
    event: AuditEvent,
    _decided: LaneDecided,
) -> Result<PendingReceipt> {
    let lane = event.lane().ok_or(AuditError::Invalid("a tenant entry has a lane"))?;
    queue.write(tx, &event, lane, queue.producer).await
}

/// Writes a platform event: no lane, on the audit queue's platform table.
pub async fn enqueue_platform(
    queue: &AuditQueue,
    tx: &mut PlatformTx<'_>,
    event: PlatformAuditEvent,
) -> Result<PendingReceipt> {
    let event = event.0;
    let rendered = event.render(None, queue.producer)?;
    let receipt = queue
        .outbox
        .enqueue_platform(tx, EventScope::Platform, rendered.message())
        .await?;
    let record = NewPending {
        id: rendered.id,
        lane: "",
        producer: &rendered.producer,
        schema_version: SCHEMA_VERSION,
        digest: rendered.digest.as_bytes(),
        payload: &rendered.body,
        platform_actor: None,
        charged_bytes: charged(queue.capacity.charge(event.observations)),
        next_attempt: queue.capacity.republish(),
    };
    PendingStore::insert_platform(tx, record).await?;
    Ok(receipt)
}

/// Writes an edge report with the item's `id`, stamped `kn-edge`. It checks only the `intake`
/// lane; a closed lane drops this item alone.
pub async fn enqueue_intake(queue: &AuditQueue, tx: &mut TenantTx<'_>, id: Uuid, event: AuditEvent) -> Result<Intake> {
    if event.entry.lane != Some(Lane::Intake) {
        return Err(AuditError::Invalid("only an intake entry goes through enqueue_intake"));
    }
    if !queue.capacity.is_open(tx.tenant().as_uuid(), Lane::Intake) {
        return Ok(Intake::Dropped);
    }
    let event = AuditEvent { id, ..event };
    let receipt = queue.write(tx, &event, Lane::Intake, EDGE_PRODUCER).await?;
    Ok(Intake::Accepted(receipt))
}
