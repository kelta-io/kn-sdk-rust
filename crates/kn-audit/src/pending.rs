//! The pending pass (spec p2/11 → Audit capacity, Durable transfer): one supervised task per
//! source. It sums the lanes under one `TenantTx`, asks for receipts holding no transaction, and
//! a new `TenantTx` deletes what is STORED and re-publishes what is due. Core adds one labelled
//! `PlatformTx` for `platform_audit_pending`. A record this version cannot read as an audit event
//! is kept, logged and counted once per interval; it never fails the pass of the others.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::BoxFuture;
use kn_db::{Db, PlatformTx, TenantScope, TenantTx};
use kn_outbox::{EventScope, Headers, Outbox, OutboxMessage, PendingReceipt, Relay};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::capacity::{CapacitySettings, Levels};
use crate::catalog::Lane;
use crate::digest::Digest;
use crate::error::{AuditError, Result};
use crate::event::{AuditEnvelope, partition_key, subject_of};
use crate::headers;
use crate::queue::AuditQueue;
use crate::receipts::{Lookup, LookupItem, LookupRequest, MAX_ITEMS, ReceiptState};
use crate::store::{DueRecord, PendingStore};

/// The label of the platform pass's transaction.
pub const PLATFORM_PASS_LABEL: &str = "audit-pending-pass";

/// What a source gives its pass.
pub trait PassSource: Send + Sync {
    /// Every tenant the pass may visit.
    fn tenants(&self) -> BoxFuture<'_, Result<Vec<TenantScope>>>;
    /// The settings that apply to `tenant`.
    fn settings<'a>(&'a self, tenant: &'a TenantScope) -> BoxFuture<'a, Result<CapacitySettings>>;
    /// The receipt lookup: core reads its own tables, a module calls core. It holds no transaction
    /// of the pass.
    fn lookup<'a>(&'a self, tenant: &'a TenantScope, request: LookupRequest) -> BoxFuture<'a, Result<Lookup>>;
    /// Charged bytes the pending records do not hold, added to `ordinary`: open windows' repeats.
    fn extra_ordinary<'a, 'tx>(
        &'a self,
        tx: &'a mut TenantTx<'tx>,
        settings: CapacitySettings,
    ) -> BoxFuture<'a, Result<u64>>
    where
        'tx: 'a;
    /// Whether this source holds `platform_audit_pending`: core only.
    fn has_platform_records(&self) -> bool {
        false
    }
    /// The receipt lookup of platform events, on a source with platform records.
    fn platform_lookup(&self, _items: Vec<LookupItem>) -> BoxFuture<'_, Result<Lookup>> {
        Box::pin(async { Err(AuditError::Source("this source has no platform records".to_owned())) })
    }
}

/// One source's pending pass.
pub struct PendingPass<S> {
    db: Db,
    queue: AuditQueue,
    relay: Relay,
    source: Arc<S>,
}

impl<S: PassSource> PendingPass<S> {
    /// The pass of `queue`; `relay` is that queue's.
    pub fn new(db: Db, queue: AuditQueue, relay: Relay, source: Arc<S>) -> Self {
        Self {
            db,
            queue,
            relay,
            source,
        }
    }

    /// Runs until `cancel`.
    pub async fn run(self, cancel: CancellationToken) {
        let mut swept: Option<Instant> = None;
        let mut sleep = CapacitySettings::default().refresh;
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(sleep) => {}
            }
            match self.once(&mut swept).await {
                Ok(refresh) => sleep = refresh,
                Err(e) => tracing::warn!(error = %e, "audit pending pass failed"),
            }
        }
    }

    /// One pass; answers the time to the next. `swept` is when every tenant was last visited.
    pub async fn once(&self, swept: &mut Option<Instant>) -> Result<Duration> {
        let republish = self.queue.capacity().republish();
        let sweep = swept.is_none_or(|at| at.elapsed() >= republish);
        let due = self.queue.capacity().due();
        let tenants = self.source.tenants().await?;
        let may_publish = self.may_publish(republish).await;
        let mut refresh = None;
        for tenant in &tenants {
            if !sweep && !due.contains(&tenant.id().as_uuid()) {
                continue;
            }
            match self.pass_tenant(tenant, may_publish).await {
                Ok(settings) => refresh = Some(settings.refresh),
                Err(e) => {
                    self.queue.capacity().touch(tenant.id().as_uuid());
                    tracing::warn!(tenant = %tenant.id(), error = %e, "audit pending pass failed for a tenant");
                }
            }
        }
        if sweep {
            *swept = Some(Instant::now());
        }
        if let Err(e) = self.pass_platform(may_publish, republish).await {
            tracing::warn!(error = %e, "audit pending pass failed for platform records");
        }
        Ok(refresh.unwrap_or(CapacitySettings::default().refresh))
    }

    /// Re-publication stops while a head row of the audit queue is older than the interval: a
    /// full stream stalls the relay. A failed or timed-out probe skips it for this pass.
    async fn may_publish(&self, republish: Duration) -> bool {
        match tokio::time::timeout(CapacitySettings::default().refresh, self.relay.oldest_age()).await {
            Ok(Ok(age)) => age.is_none_or(|age| age < republish),
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "audit queue probe failed");
                false
            }
            Err(_) => {
                tracing::warn!("audit queue probe timed out");
                false
            }
        }
    }

    async fn pass_tenant(&self, scope: &TenantScope, may_publish: bool) -> Result<CapacitySettings> {
        let store = self.queue.store();
        let capacity = self.queue.capacity();
        let tenant = scope.id().as_uuid();
        let settings = self.source.settings(scope).await?;

        let mut tx = self
            .db
            .begin_tenant(scope, kn_db::NodeBinding::root("kn-audit:pending"))
            .await?;
        let mut levels = sum(store.lanes(&mut tx).await?);
        levels.ordinary = levels
            .ordinary
            .saturating_add(self.source.extra_ordinary(&mut tx, settings).await?);
        let asked = store.ask(&mut tx, MAX_ITEMS).await?;
        tx.commit().await?;
        capacity.record_levels(tenant, levels, settings);

        if asked.is_empty() && !capacity.any_closed(tenant) {
            return Ok(settings);
        }
        let request = LookupRequest {
            tenant_id: tenant,
            source: self.queue.producer().to_owned(),
            items: items(&asked),
        };
        let lookup = self.source.lookup(scope, request).await?;
        capacity.record_storage(tenant, lookup.storage);

        let stored = stored(&asked, &lookup);
        if stored.is_empty() && !may_publish {
            return Ok(settings);
        }
        let mut tx = self
            .db
            .begin_tenant(scope, kn_db::NodeBinding::root("kn-audit:pending"))
            .await?;
        store.delete(&mut tx, &stored).await?;
        let mut pending = Vec::new();
        if may_publish {
            let due = store.due(&mut tx, MAX_ITEMS).await?;
            let ids: Vec<Uuid> = due.iter().map(|record| record.event_id).collect();
            store.moved(&mut tx, &ids, settings.republish).await?;
            for message in self.publishable(Some(tenant), &due) {
                pending.push(self.queue.outbox().enqueue(&mut tx, message).await?);
            }
        }
        commit_tenant(self.queue.outbox(), tx, pending).await?;
        Ok(settings)
    }

    async fn pass_platform(&self, may_publish: bool, republish: Duration) -> Result<()> {
        if !self.source.has_platform_records() {
            return Ok(());
        }
        let mut tx = self.db.begin_platform(PLATFORM_PASS_LABEL).await?;
        let asked = PendingStore::platform_ask(&mut tx, MAX_ITEMS).await?;
        tx.commit().await?;
        if asked.is_empty() {
            return Ok(());
        }
        let lookup = self.source.platform_lookup(items(&asked)).await?;
        let stored = stored(&asked, &lookup);
        let mut tx = self.db.begin_platform(PLATFORM_PASS_LABEL).await?;
        PendingStore::platform_delete(&mut tx, &stored).await?;
        let mut pending = Vec::new();
        if may_publish {
            let due = PendingStore::platform_due(&mut tx, MAX_ITEMS).await?;
            let ids: Vec<Uuid> = due.iter().map(|record| record.event_id).collect();
            PendingStore::platform_moved(&mut tx, &ids, republish).await?;
            for message in self.publishable(None, &due) {
                let receipt = self
                    .queue
                    .outbox()
                    .enqueue_platform(&mut tx, EventScope::Platform, message)
                    .await?;
                pending.push(receipt);
            }
        }
        commit_platform(self.queue.outbox(), tx, pending).await
    }

    /// The messages of the `due` records. A record that is not an audit event of this version (one
    /// written before a payload change) is left out alone: failing the pass would roll back the
    /// deletes and the re-publication of every other record. It stays pending as evidence, and the
    /// caller moved its `next_attempt_at`, so it is reported once per interval. The line names ids
    /// only, never the payload.
    fn publishable(&self, tenant: Option<Uuid>, due: &[DueRecord]) -> Vec<OutboxMessage> {
        let mut messages = Vec::with_capacity(due.len());
        for record in due {
            match message(record) {
                Ok(message) => messages.push(message),
                Err(e) => {
                    self.queue.capacity().pending_malformed();
                    tracing::warn!(
                        event_id = %record.event_id,
                        tenant = tenant.map(tracing::field::display),
                        producer = record.producer,
                        error = %e,
                        "audit pending record cannot be re-published"
                    );
                }
            }
        }
        messages
    }
}

async fn commit_tenant(outbox: &Outbox, tx: TenantTx<'_>, pending: Vec<PendingReceipt>) -> Result<()> {
    outbox.commit(tx, pending).await?;
    Ok(())
}

async fn commit_platform(outbox: &Outbox, tx: PlatformTx<'_>, pending: Vec<PendingReceipt>) -> Result<()> {
    outbox.commit_platform(tx, pending).await?;
    Ok(())
}

fn sum(rows: Vec<(String, i64)>) -> Levels {
    let mut levels = Levels::default();
    for (lane, bytes) in rows {
        let bytes = u64::try_from(bytes).unwrap_or(0);
        match Lane::parse(&lane) {
            Some(Lane::Ordinary) => levels.ordinary = bytes,
            Some(Lane::Containment) => levels.containment = bytes,
            Some(Lane::Intake) => levels.intake = bytes,
            None => tracing::warn!(lane, "unknown audit lane"),
        }
    }
    levels
}

fn items(asked: &[(Uuid, Digest)]) -> Vec<LookupItem> {
    asked
        .iter()
        .map(|(id, digest)| LookupItem {
            event_id: *id,
            digest: digest.hex(),
        })
        .collect()
}

fn stored(asked: &[(Uuid, Digest)], lookup: &Lookup) -> Vec<(Uuid, Digest)> {
    let answered: HashSet<Uuid> = lookup
        .states
        .iter()
        .filter(|(_, state)| **state == ReceiptState::Stored)
        .map(|(id, _)| *id)
        .collect();
    asked.iter().filter(|(id, _)| answered.contains(id)).copied().collect()
}

/// The stored record as first published: the same id, headers and bytes, so the digest holds.
fn message(record: &DueRecord) -> Result<OutboxMessage> {
    let envelope: AuditEnvelope = serde_json::from_slice(&record.payload)
        .map_err(|_| AuditError::Invalid("a pending payload is not an audit event"))?;
    let subject = subject_of(envelope.tenant_id, &envelope.event_type)?;
    let mut headers = Headers::new();
    headers.insert(headers::PRODUCER, record.producer.as_str())?;
    headers.insert(headers::SCHEMA_VERSION, record.schema_version.as_str())?;
    if let Some(actor) = &record.platform_actor {
        headers.insert(headers::PLATFORM_ACTOR, actor.as_str())?;
    }
    let key = partition_key(envelope.tenant_id, envelope.payload.user);
    Ok(OutboxMessage::new(subject, Bytes::from(record.payload.clone()), key)
        .with_id(record.event_id)
        .with_headers(headers)
        .with_org_node(envelope.org_node_id))
}
