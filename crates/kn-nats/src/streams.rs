//! Stream declarations and their provisioning (spec p1/05 → Streams contract). A declaration
//! is code: the stream's name, the subjects it captures and the tenancy of each subject pattern.
//! Its max age and duplicate window are the seeded defaults of the platform settings
//! `events.stream.<slug>.max-age-ms` and `events.stream.<slug>.duplicate-window-ms`.
//! `kn-core migrate` creates or updates the streams (`provision-streams`); `serve` only checks
//! them ([`check`]).

use std::collections::BTreeSet;
use std::time::Duration;

use async_nats::jetstream::stream::{self, RetentionPolicy, StorageType};

use crate::connection::Nats;
use crate::error::{NatsError, Result};

/// The smallest duplicate window a stream that takes outbox messages may have, unless its max
/// age is shorter (R13, C2): a crash between ack and delete re-publishes within it.
pub const MIN_DUPLICATE_WINDOW: Duration = Duration::from_secs(120);

/// Whose messages a subject pattern carries; the consumers' tenant check reads it (spec p1/05
/// Q33).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tenancy {
    /// Envelope messages of one tenant: `X-Tenant-Id` and the envelope `tenantId` must be equal.
    Tenant,
    /// Envelope platform events: no `X-Tenant-Id` and a `null` `tenantId`.
    Platform,
    /// Either of the two.
    TenantOrPlatform,
    /// No envelope (external publishers): the tenant is the subject token at this index (0-based).
    Ingest {
        /// The token that holds the tenant id.
        tenant_token: usize,
    },
}

/// One stream, as code declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamDecl {
    /// The stream name.
    pub name: &'static str,
    /// The subjects it captures.
    pub subjects: &'static [&'static str],
    /// The tenancy of each subject pattern; the first pattern that matches a subject wins. A
    /// subject no pattern matches is discarded by the consumers.
    pub tenancy: &'static [(&'static str, Tenancy)],
    /// The default max age.
    pub max_age: Duration,
    /// The default duplicate window.
    pub duplicate_window: Duration,
}

const DAY: Duration = Duration::from_secs(24 * 3600);

/// Record events (internal): `kelta.record.changed.<tenantId>.<collection>`, one per record
/// write (the realtime bridge forwards them to clients); and an offboarding's batches (kn-dev
/// spec p9/12 R54), `kelta.record.purged.<tenantId>.<collection>` (`records.purged`) and
/// `kelta.record.erased.<tenantId>.<collection>` (`records.erased`); and a lifecycle firing (kn-dev spec p10/01 R20), `kelta.record.transitioned.<tenantId>.<collection>` (`record.transitioned`). Every consumer filters the
/// subjects it takes; none takes the whole stream.
pub const KELTA_RECORDS: StreamDecl = StreamDecl {
    name: "KELTA_RECORDS",
    subjects: &[
        "kelta.record.changed.>",
        "kelta.record.purged.>",
        "kelta.record.erased.>",
        "kelta.record.transitioned.>",
    ],
    tenancy: &[
        ("kelta.record.changed.>", Tenancy::Tenant),
        ("kelta.record.purged.>", Tenancy::Tenant),
        ("kelta.record.erased.>", Tenancy::Tenant),
        ("kelta.record.transitioned.>", Tenancy::Tenant),
    ],
    max_age: DAY,
    duplicate_window: MIN_DUPLICATE_WINDOW,
};

/// `ConfigChanged`: tenant events on `kn.config.<collection>.changed.<tenantId>`, platform
/// events on `kn.config.<resource>.changed`; `kn.config.reload` (spec p2/41), a tenant or a
/// platform event on its one subject, which `kn.config.>` already holds.
pub const KN_CONFIG: StreamDecl = StreamDecl {
    name: "KN_CONFIG",
    subjects: &["kn.config.>"],
    tenancy: &[
        ("kn.config.*.changed.*", Tenancy::Tenant),
        ("kn.config.*.changed", Tenancy::Platform),
        ("kn.config.reload", Tenancy::TenantOrPlatform),
    ],
    max_age: DAY,
    duplicate_window: MIN_DUPLICATE_WINDOW,
};

/// Cache invalidations, `kn.inval.<cache>.<key>`: tenant or platform events.
pub const KN_INVAL: StreamDecl = StreamDecl {
    name: "KN_INVAL",
    subjects: &["kn.inval.>"],
    tenancy: &[("kn.inval.>", Tenancy::TenantOrPlatform)],
    max_age: Duration::from_secs(5 * 60),
    duplicate_window: MIN_DUPLICATE_WINDOW,
};

/// The streams kn-core declares in Phase 1. Later slices and modules declare theirs and
/// provision them in their own migrate job.
pub const CORE_STREAMS: [StreamDecl; 3] = [KELTA_RECORDS, KN_CONFIG, KN_INVAL];

/// Audit events (spec p2/11 → Durable transfer): tenant events on
/// `kn.audit.<tenantId>.<eventType>`, platform events on `kn.audit.platform.<eventType>`. Not in
/// [`CORE_STREAMS`]: it is a no-expiry WorkQueue stream, so [`audit::provision`] owns it and the
/// generic TTL helper never touches it. `max_age` is zero: nothing expires.
pub const KN_AUDIT: StreamDecl = StreamDecl {
    name: "KN_AUDIT",
    subjects: &["kn.audit.>"],
    tenancy: &[
        ("kn.audit.platform.>", Tenancy::Platform),
        ("kn.audit.*.>", Tenancy::Tenant),
    ],
    max_age: Duration::ZERO,
    duplicate_window: MIN_DUPLICATE_WINDOW,
};

/// Module event deliveries (kn-dev spec p4/05 C9): one message per event and subscribed install
/// on `kn.module.delivery.<tenantId>.<installId>.<key>`. A WorkQueue stream: an acknowledged
/// delivery is removed. Not in [`CORE_STREAMS`]: [`deliveries::provision`] owns its shape. Its max
/// age (7 days) and duplicate window (2 minutes) are the settings
/// `events.stream.kn-module-deliveries.*`. Only kn-core publishes to it.
pub const KN_MODULE_DELIVERIES: StreamDecl = StreamDecl {
    name: "KN_MODULE_DELIVERIES",
    subjects: &["kn.module.delivery.>"],
    tenancy: &[("kn.module.delivery.>", Tenancy::Tenant)],
    max_age: Duration::from_secs(7 * 24 * 3600),
    duplicate_window: MIN_DUPLICATE_WINDOW,
};

/// The two values of a stream that are settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamValues {
    /// `events.stream.<slug>.max-age-ms`.
    pub max_age: Duration,
    /// `events.stream.<slug>.duplicate-window-ms`.
    pub duplicate_window: Duration,
}

impl StreamDecl {
    /// The setting slug: the name in lower case with `-` for `_` (`kelta-records`).
    pub fn slug(&self) -> String {
        self.name.to_ascii_lowercase().replace('_', "-")
    }

    /// The keys of its two settings: `(max age, duplicate window)`.
    pub fn setting_keys(&self) -> (String, String) {
        let slug = self.slug();
        (
            format!("events.stream.{slug}.max-age-ms"),
            format!("events.stream.{slug}.duplicate-window-ms"),
        )
    }

    /// The declared values: the settings' seeded defaults.
    pub fn defaults(&self) -> StreamValues {
        StreamValues {
            max_age: self.max_age,
            duplicate_window: self.duplicate_window,
        }
    }

    /// The stream configuration for `values`. A duplicate window below 2 minutes (or below the
    /// max age, when that is shorter) is refused, and so is one longer than the max age.
    pub fn config(&self, values: StreamValues) -> Result<stream::Config> {
        let StreamValues {
            max_age,
            duplicate_window,
        } = values;
        let floor = MIN_DUPLICATE_WINDOW.min(max_age);
        if max_age.is_zero() {
            return Err(NatsError::Stream(format!(
                "stream {}: max age must be above zero",
                self.name
            )));
        }
        if duplicate_window < floor {
            return Err(NatsError::Stream(format!(
                "stream {}: duplicate window {duplicate_window:?} is below {floor:?}; a re-published \
                 outbox message would be stored twice",
                self.name
            )));
        }
        if duplicate_window > max_age {
            return Err(NatsError::Stream(format!(
                "stream {}: duplicate window {duplicate_window:?} is longer than the max age {max_age:?}",
                self.name
            )));
        }
        Ok(stream::Config {
            name: self.name.to_owned(),
            subjects: self.subjects.iter().map(|s| (*s).to_owned()).collect(),
            max_age,
            duplicate_window,
            storage: StorageType::File,
            retention: RetentionPolicy::Limits,
            ..Default::default()
        })
    }

    /// The tenancy of `subject`: the first declared pattern that matches it.
    pub fn tenancy_of(&self, subject: &str) -> Option<Tenancy> {
        self.tenancy
            .iter()
            .find(|(pattern, _)| subject_matches(pattern, subject))
            .map(|(_, tenancy)| *tenancy)
    }
}

/// NATS subject matching: `*` is one token, `>` one or more trailing tokens.
pub fn subject_matches(pattern: &str, subject: &str) -> bool {
    let mut subject_tokens = subject.split('.');
    for p in pattern.split('.') {
        match (p, subject_tokens.next()) {
            (">", Some(_)) => return true,
            ("*", Some(_)) => {}
            (p, Some(s)) if p == s => {}
            _ => return false,
        }
    }
    subject_tokens.next().is_none()
}

/// What [`provision`] did to one stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Provisioned {
    /// It did not exist.
    Created(String),
    /// Its subjects, max age or duplicate window changed.
    Updated(String),
    /// It already matched.
    Unchanged(String),
}

/// Creates every missing stream and updates the mutable fields (subjects, max age, duplicate
/// window) of the others to `values(decl)`. A stream whose storage or retention differs from the
/// declaration fails, naming both values; nothing about that stream changes. The others are
/// still provisioned, and every failure is reported in one error.
pub async fn provision(
    nats: &Nats,
    decls: &[StreamDecl],
    values: impl Fn(&StreamDecl) -> StreamValues,
) -> Result<Vec<Provisioned>> {
    let mut done = Vec::new();
    let mut failures = Vec::new();
    for decl in decls {
        match provision_one(nats, decl, values(decl)).await {
            Ok(outcome) => done.push(outcome),
            Err(e) => failures.push(e.to_string()),
        }
    }
    if failures.is_empty() {
        Ok(done)
    } else {
        Err(NatsError::Stream(failures.join("; ")))
    }
}

async fn provision_one(nats: &Nats, decl: &StreamDecl, values: StreamValues) -> Result<Provisioned> {
    let wanted = decl.config(values)?;
    let js = nats.jetstream();
    let existing = match js.get_stream(decl.name).await {
        Ok(mut stream) => Some(
            stream
                .info()
                .await
                .map_err(|e| NatsError::Stream(format!("stream {}: {e}", decl.name)))?
                .config
                .clone(),
        ),
        Err(e) if is_not_found(&e) => None,
        Err(e) => return Err(NatsError::Stream(format!("stream {}: {e}", decl.name))),
    };
    let Some(existing) = existing else {
        js.create_stream(wanted)
            .await
            .map_err(|e| NatsError::Stream(format!("create stream {}: {e}", decl.name)))?;
        return Ok(Provisioned::Created(decl.name.to_owned()));
    };
    let mut immutable = Vec::new();
    if existing.storage != wanted.storage {
        immutable.push(format!(
            "storage is {:?}, declared {:?}",
            existing.storage, wanted.storage
        ));
    }
    if existing.retention != wanted.retention {
        immutable.push(format!(
            "retention is {:?}, declared {:?}",
            existing.retention, wanted.retention
        ));
    }
    if !immutable.is_empty() {
        return Err(NatsError::Stream(format!(
            "stream {}: {}; delete and recreate it to change this",
            decl.name,
            immutable.join(", ")
        )));
    }
    let same_subjects = existing.subjects.iter().collect::<BTreeSet<_>>() == wanted.subjects.iter().collect();
    if same_subjects && existing.max_age == wanted.max_age && existing.duplicate_window == wanted.duplicate_window {
        return Ok(Provisioned::Unchanged(decl.name.to_owned()));
    }
    let updated = stream::Config {
        subjects: wanted.subjects,
        max_age: wanted.max_age,
        duplicate_window: wanted.duplicate_window,
        ..existing
    };
    js.update_stream(updated)
        .await
        .map_err(|e| NatsError::Stream(format!("update stream {}: {e}", decl.name)))?;
    Ok(Provisioned::Updated(decl.name.to_owned()))
}

fn is_not_found(error: &async_nats::jetstream::context::GetStreamError) -> bool {
    matches!(
        error.kind(),
        async_nats::jetstream::context::GetStreamErrorKind::JetStream(e)
            if e.error_code() == async_nats::jetstream::ErrorCode::STREAM_NOT_FOUND
    )
}

/// `serve`'s startup check: every declared stream exists with its declared subjects. It creates
/// nothing; a missing stream means the migrate job has not run (C15), so the error names
/// `migrate_command` (`kn-core migrate`, or `kn migrate` in the all-in-one binary).
pub async fn check(nats: &Nats, decls: &[StreamDecl], migrate_command: &str) -> Result<()> {
    let mut problems = Vec::new();
    for decl in decls {
        match nats.jetstream().get_stream(decl.name).await {
            Ok(mut stream) => match stream.info().await {
                Ok(info) => {
                    let found: BTreeSet<&str> = info.config.subjects.iter().map(String::as_str).collect();
                    let declared: BTreeSet<&str> = decl.subjects.iter().copied().collect();
                    if found != declared {
                        problems.push(format!(
                            "stream {} has subjects {found:?}, declared {declared:?}",
                            decl.name
                        ));
                    }
                }
                Err(e) => problems.push(format!("stream {}: {e}", decl.name)),
            },
            Err(e) => problems.push(format!("stream {}: {e}", decl.name)),
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(NatsError::Stream(format!(
            "{}; run `{migrate_command}` (provision-streams)",
            problems.join("; ")
        )))
    }
}

/// `KN_AUDIT`'s own declaration: WorkQueue retention, file storage, DiscardNew at a byte bound,
/// no max age and no message limit. A full stream refuses publication and the source keeps its
/// pending SQL record, so nothing is ever evicted (spec p2/11 D9).
pub mod audit {
    use std::time::Duration;

    use async_nats::jetstream::stream::{self, DiscardPolicy, RetentionPolicy, StorageType};

    use super::{KN_AUDIT, Provisioned, is_not_found};
    use crate::connection::Nats;
    use crate::error::{NatsError, Result};

    /// The stream's configuration for `audit.queue.max-bytes` and
    /// `events.stream.kn-audit.duplicate-window-ms`.
    pub fn config(max_bytes: u64, duplicate_window: Duration) -> Result<stream::Config> {
        if duplicate_window.is_zero() {
            return Err(NatsError::Stream(
                "stream KN_AUDIT: duplicate window must be above zero".into(),
            ));
        }
        let max_bytes = i64::try_from(max_bytes)
            .ok()
            .filter(|bytes| *bytes > 0)
            .ok_or_else(|| NatsError::Stream("stream KN_AUDIT: max bytes out of range".into()))?;
        Ok(stream::Config {
            name: KN_AUDIT.name.to_owned(),
            subjects: KN_AUDIT.subjects.iter().map(|s| (*s).to_owned()).collect(),
            retention: RetentionPolicy::WorkQueue,
            storage: StorageType::File,
            discard: DiscardPolicy::New,
            max_bytes,
            max_age: Duration::ZERO,
            duplicate_window,
            ..Default::default()
        })
    }

    fn shape_problems(found: &stream::Config, wanted: &stream::Config) -> Vec<String> {
        let mut problems = Vec::new();
        if found.retention != wanted.retention {
            problems.push(format!("retention is {:?}", found.retention));
        }
        if found.storage != wanted.storage {
            problems.push(format!("storage is {:?}", found.storage));
        }
        if found.discard != wanted.discard {
            problems.push(format!("discard is {:?}", found.discard));
        }
        if !found.max_age.is_zero() {
            problems.push(format!("max age is {:?}", found.max_age));
        }
        if found.max_messages > 0 || found.max_messages_per_subject > 0 {
            problems.push("it has a message limit".to_owned());
        }
        problems
    }

    /// Creates the stream, or updates its byte bound and duplicate window. Run only by `migrate`.
    /// An existing stream of another retention or storage is refused, never recreated: its
    /// messages must not disappear.
    pub async fn provision(nats: &Nats, max_bytes: u64, duplicate_window: Duration) -> Result<Provisioned> {
        let wanted = config(max_bytes, duplicate_window)?;
        let js = nats.jetstream();
        let name = KN_AUDIT.name;
        let found = match js.get_stream(name).await {
            Ok(mut stream) => Some(
                stream
                    .info()
                    .await
                    .map_err(|e| NatsError::Stream(format!("stream {name}: {e}")))?
                    .config
                    .clone(),
            ),
            Err(e) if is_not_found(&e) => None,
            Err(e) => return Err(NatsError::Stream(format!("stream {name}: {e}"))),
        };
        let Some(found) = found else {
            js.create_stream(wanted)
                .await
                .map_err(|e| NatsError::Stream(format!("create stream {name}: {e}")))?;
            return Ok(Provisioned::Created(name.to_owned()));
        };
        if found.retention != wanted.retention || found.storage != wanted.storage {
            return Err(NatsError::Stream(format!(
                "stream {name}: {}; it is not changed, since its messages must not disappear",
                shape_problems(&found, &wanted).join(", ")
            )));
        }
        if shape_problems(&found, &wanted).is_empty()
            && found.max_bytes == wanted.max_bytes
            && found.duplicate_window == wanted.duplicate_window
            && found.subjects == wanted.subjects
        {
            return Ok(Provisioned::Unchanged(name.to_owned()));
        }
        js.update_stream(wanted)
            .await
            .map_err(|e| NatsError::Stream(format!("update stream {name}: {e}")))?;
        Ok(Provisioned::Updated(name.to_owned()))
    }

    /// `serve`'s startup check: the stream exists with the no-expiry shape. It changes nothing.
    pub async fn check(nats: &Nats, migrate_command: &str) -> Result<()> {
        let name = KN_AUDIT.name;
        let wanted = config(1, Duration::from_secs(1))?;
        let mut stream = nats
            .jetstream()
            .get_stream(name)
            .await
            .map_err(|e| NatsError::Stream(format!("stream {name}: {e}; run `{migrate_command}`")))?;
        let info = stream
            .info()
            .await
            .map_err(|e| NatsError::Stream(format!("stream {name}: {e}")))?;
        let problems = shape_problems(&info.config, &wanted);
        if problems.is_empty() {
            Ok(())
        } else {
            Err(NatsError::Stream(format!(
                "stream {name}: {}; run `{migrate_command}`",
                problems.join(", ")
            )))
        }
    }
}

/// Removes every message of `stream` on `subject` (a filter subject, wildcards allowed) and
/// answers how many went. A missing stream purges nothing.
pub async fn purge_subject(nats: &Nats, stream: &str, subject: &str) -> Result<u64> {
    let found = match nats.jetstream().get_stream(stream).await {
        Ok(found) => found,
        Err(e) if is_not_found(&e) => return Ok(0),
        Err(e) => return Err(NatsError::Stream(format!("stream {stream}: {e}"))),
    };
    let purged = found
        .purge()
        .filter(subject)
        .await
        .map_err(|e| NatsError::Stream(format!("purge {stream} {subject}: {e}")))?;
    Ok(purged.purged)
}

/// `KN_MODULE_DELIVERIES`' own declaration (kn-dev spec p4/05 C9): WorkQueue retention, file
/// storage, the declaration's subjects, and a max age and duplicate window from its settings.
pub mod deliveries {
    use async_nats::jetstream::stream::{self, RetentionPolicy};

    use super::{KN_MODULE_DELIVERIES, Provisioned, StreamValues, is_not_found};
    use crate::connection::Nats;
    use crate::error::{NatsError, Result};

    /// The stream's configuration for `values`: [`super::StreamDecl::config`]'s checks, with
    /// WorkQueue retention.
    pub fn config(values: StreamValues) -> Result<stream::Config> {
        Ok(stream::Config {
            retention: RetentionPolicy::WorkQueue,
            ..KN_MODULE_DELIVERIES.config(values)?
        })
    }

    /// Creates the stream, or updates its subjects, max age and duplicate window. Run only by
    /// `migrate`. An existing stream of another retention or storage is refused, never recreated.
    pub async fn provision(nats: &Nats, values: StreamValues) -> Result<Provisioned> {
        let wanted = config(values)?;
        let js = nats.jetstream();
        let name = KN_MODULE_DELIVERIES.name;
        let found = match js.get_stream(name).await {
            Ok(mut found) => Some(
                found
                    .info()
                    .await
                    .map_err(|e| NatsError::Stream(format!("stream {name}: {e}")))?
                    .config
                    .clone(),
            ),
            Err(e) if is_not_found(&e) => None,
            Err(e) => return Err(NatsError::Stream(format!("stream {name}: {e}"))),
        };
        let Some(found) = found else {
            js.create_stream(wanted)
                .await
                .map_err(|e| NatsError::Stream(format!("create stream {name}: {e}")))?;
            return Ok(Provisioned::Created(name.to_owned()));
        };
        if found.retention != wanted.retention || found.storage != wanted.storage {
            return Err(NatsError::Stream(format!(
                "stream {name}: retention is {:?} and storage {:?}, declared {:?} and {:?}; it is not \
                 changed, since its messages must not disappear",
                found.retention, found.storage, wanted.retention, wanted.storage
            )));
        }
        if found.subjects == wanted.subjects
            && found.max_age == wanted.max_age
            && found.duplicate_window == wanted.duplicate_window
        {
            return Ok(Provisioned::Unchanged(name.to_owned()));
        }
        let updated = stream::Config {
            subjects: wanted.subjects,
            max_age: wanted.max_age,
            duplicate_window: wanted.duplicate_window,
            ..found
        };
        js.update_stream(updated)
            .await
            .map_err(|e| NatsError::Stream(format!("update stream {name}: {e}")))?;
        Ok(Provisioned::Updated(name.to_owned()))
    }

    /// `serve`'s startup check: the stream exists as a WorkQueue with its subjects. It changes
    /// nothing.
    pub async fn check(nats: &Nats, migrate_command: &str) -> Result<()> {
        let name = KN_MODULE_DELIVERIES.name;
        let mut found = nats
            .jetstream()
            .get_stream(name)
            .await
            .map_err(|e| NatsError::Stream(format!("stream {name}: {e}; run `{migrate_command}`")))?;
        let info = found
            .info()
            .await
            .map_err(|e| NatsError::Stream(format!("stream {name}: {e}")))?;
        let subjects: Vec<&str> = info.config.subjects.iter().map(String::as_str).collect();
        if info.config.retention != RetentionPolicy::WorkQueue || subjects != KN_MODULE_DELIVERIES.subjects {
            return Err(NatsError::Stream(format!(
                "stream {name}: retention {:?}, subjects {subjects:?}; run `{migrate_command}`",
                info.config.retention
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn kn_audit_is_a_no_expiry_work_queue() {
        let config = audit::config(1 << 20, Duration::from_secs(120)).unwrap();
        assert_eq!(config.retention, RetentionPolicy::WorkQueue);
        assert_eq!(config.storage, StorageType::File);
        assert_eq!(config.discard, stream::DiscardPolicy::New);
        assert_eq!(config.max_bytes, 1 << 20);
        assert!(config.max_age.is_zero());
        assert_eq!(config.max_messages, 0);
        assert!(audit::config(0, Duration::from_secs(1)).is_err());
        assert!(audit::config(1, Duration::ZERO).is_err());
        assert_eq!(
            KN_AUDIT.tenancy_of("kn.audit.platform.tenant.created"),
            Some(Tenancy::Platform)
        );
        assert_eq!(
            KN_AUDIT.tenancy_of("kn.audit.019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a00.sign-in.failed"),
            Some(Tenancy::Tenant)
        );
    }

    #[test]
    fn kn_module_deliveries_is_a_work_queue_with_setting_values() {
        let config = deliveries::config(KN_MODULE_DELIVERIES.defaults()).unwrap();
        assert_eq!(config.retention, RetentionPolicy::WorkQueue);
        assert_eq!(config.storage, StorageType::File);
        assert_eq!(config.max_age, Duration::from_secs(7 * 24 * 3600));
        assert_eq!(config.duplicate_window, Duration::from_secs(120));
        assert_eq!(config.subjects, ["kn.module.delivery.>"]);
        assert_eq!(
            KN_MODULE_DELIVERIES.setting_keys().0,
            "events.stream.kn-module-deliveries.max-age-ms"
        );
        let short = StreamValues {
            max_age: DAY,
            duplicate_window: Duration::from_secs(1),
        };
        assert!(deliveries::config(short).is_err());
    }

    #[test]
    fn duplicate_window_below_floor_is_refused() {
        let ok = KELTA_RECORDS.config(KELTA_RECORDS.defaults()).unwrap();
        assert_eq!(ok.duplicate_window, Duration::from_secs(120));
        assert_eq!(ok.max_age, DAY);
        assert_eq!(ok.storage, StorageType::File);
        let short = StreamValues {
            max_age: DAY,
            duplicate_window: Duration::from_secs(60),
        };
        assert!(KELTA_RECORDS.config(short).is_err());
        // A max age below 2 minutes lowers the floor to the max age.
        let tiny = StreamValues {
            max_age: Duration::from_secs(60),
            duplicate_window: Duration::from_secs(60),
        };
        assert!(KN_INVAL.config(tiny).is_ok());
        let longer = StreamValues {
            max_age: Duration::from_secs(60),
            duplicate_window: Duration::from_secs(120),
        };
        assert!(KN_INVAL.config(longer).is_err());
    }

    #[test]
    fn setting_keys_use_the_lower_case_slug() {
        assert_eq!(
            KELTA_RECORDS.setting_keys(),
            (
                "events.stream.kelta-records.max-age-ms".to_owned(),
                "events.stream.kelta-records.duplicate-window-ms".to_owned()
            )
        );
        assert_eq!(KN_INVAL.slug(), "kn-inval");
    }

    #[test]
    fn core_streams_keep_the_reference_values() {
        assert_eq!(
            KELTA_RECORDS.subjects,
            [
                "kelta.record.changed.>",
                "kelta.record.purged.>",
                "kelta.record.erased.>",
                "kelta.record.transitioned.>"
            ]
        );
        assert_eq!(KN_CONFIG.max_age, DAY);
        assert_eq!(KN_INVAL.max_age, Duration::from_secs(300));
        for decl in CORE_STREAMS {
            assert!(decl.config(decl.defaults()).is_ok(), "{}", decl.name);
        }
    }

    /// kn-dev spec p9/12 R54: an offboarding's `records.purged` and `records.erased` are tenant
    /// events on `KELTA_RECORDS`, beside the record changes, and the stream's config carries them.
    #[test]
    fn kelta_records_holds_the_offboarding_subjects_as_tenant_events() {
        let tenant = "019a3d6e-5f00-7c3a-9b1e-4d2f8a6c0a00";
        for kind in ["changed", "purged", "erased"] {
            let subject = format!("kelta.record.{kind}.{tenant}.cases");
            assert!(
                KELTA_RECORDS
                    .subjects
                    .iter()
                    .any(|pattern| subject_matches(pattern, &subject)),
                "{subject}"
            );
            assert_eq!(KELTA_RECORDS.tenancy_of(&subject), Some(Tenancy::Tenant), "{subject}");
        }
        assert_eq!(
            KELTA_RECORDS.tenancy_of(&format!("kelta.record.other.{tenant}.cases")),
            None
        );
        let config = KELTA_RECORDS.config(KELTA_RECORDS.defaults()).unwrap();
        assert_eq!(config.subjects, KELTA_RECORDS.subjects);
        for (pattern, _) in KELTA_RECORDS.tenancy {
            assert!(KELTA_RECORDS.subjects.contains(pattern), "{pattern}");
        }
    }

    #[test]
    fn subjects_match_nats_wildcards() {
        assert!(subject_matches("kn.config.*.changed", "kn.config.tiers.changed"));
        assert!(!subject_matches("kn.config.*.changed", "kn.config.fields.changed.t1"));
        assert!(subject_matches("kn.config.*.changed.*", "kn.config.fields.changed.t1"));
        assert!(subject_matches("kn.inval.>", "kn.inval.c.k"));
        assert!(!subject_matches("kn.inval.>", "kn.inval"));
        assert!(!subject_matches("a.b", "a.b.c"));
        assert_eq!(KN_CONFIG.tenancy_of("kn.config.tiers.changed"), Some(Tenancy::Platform));
        assert_eq!(
            KN_CONFIG.tenancy_of("kn.config.fields.changed.t1"),
            Some(Tenancy::Tenant)
        );
        assert_eq!(KN_CONFIG.tenancy_of("kn.config.fields"), None);
        assert_eq!(
            KN_CONFIG.tenancy_of("kn.config.reload"),
            Some(Tenancy::TenantOrPlatform)
        );
    }
}
