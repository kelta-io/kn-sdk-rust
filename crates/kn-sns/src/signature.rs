//! The SNS signature (kn-dev spec p5/13 C17, p6/05 C17, a security path): the envelope and its
//! string to sign, the signing certificate's checks and the per-process certificate cache.
//!
//! The certificate must be one PEM X.509 certificate, valid now, chaining to a trusted root (the
//! roots the caller passes: kn-egress's, the webpki roots plus `KN_TLS_EXTRA_CA_FILE`), naming a
//! listed subject in a DNS subject alternative name, with an RSA key of 2048 to 8192 bits.
//! `SignatureVersion` `1` is RSASSA-PKCS1-v1_5 with SHA-1, `2` with SHA-256.
//!
//! The cache keeps at most [`MAX_ENTRIES`] certificates per process, each for the caller's cache
//! seconds, least recently used out, keyed by the certificate URL **and** the subject list it was
//! accepted under, so a certificate accepted under one policy is never served to another. Fetches
//! are single-flight per key and run in their own task, so a caller that goes away cancels
//! nothing; at most [`MAX_FETCHES`] run at once, at most [`SCOPE_FETCHES`] for one fetch scope
//! (a tenant, an install), and a post that would start another is [`CertError::Busy`]. A failed
//! fetch is remembered for [`FAILED_FOR`]: a post naming that key then is refused without a fetch.
use aws_lc_rs::signature::{
    RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey,
};
use base64::Engine as _;
use futures::{FutureExt as _, future::BoxFuture, future::Shared};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName, SignatureVerificationAlgorithm, TrustAnchor,
    UnixTime, alg_id, pem::PemObject as _,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};
use url::Url;

/// The most certificates a process caches (a memory bound of the mechanism).
pub const MAX_ENTRIES: usize = 32;
/// The most certificate fetches a process runs at once.
pub const MAX_FETCHES: usize = 4;
/// The most of those one fetch scope holds, so one tenant's fresh certificate URLs cannot keep
/// another's misses busy.
pub const SCOPE_FETCHES: usize = 1;
/// How long a failed fetch is remembered.
pub const FAILED_FOR: Duration = Duration::from_secs(60);
/// The largest certificate document read.
pub const MAX_CERT_BYTES: usize = 16384;

/// An SNS message's members that the signature covers or the route reads. No Debug: `Message`
/// holds recipients' addresses.
pub struct Envelope {
    /// `Notification`, `SubscriptionConfirmation` or `UnsubscribeConfirmation`.
    pub kind: Kind,
    /// `MessageId`.
    pub message_id: String,
    /// `TopicArn`.
    pub topic_arn: String,
    /// `Message`.
    pub message: String,
    /// `Subject`, only on a notification that has one.
    pub subject: Option<String>,
    /// `Timestamp` (RFC 3339).
    pub timestamp: String,
    /// `SignatureVersion`.
    pub signature_version: String,
    /// `Signature` (base64).
    pub signature: String,
    /// `SigningCertURL`.
    pub signing_cert_url: String,
    /// `Token`, on a confirmation.
    pub token: Option<String>,
    /// `SubscribeURL`, on a confirmation.
    pub subscribe_url: Option<String>,
}

/// An SNS message type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// An SES event.
    Notification,
    /// A new subscription to confirm.
    SubscriptionConfirmation,
    /// An operator's unsubscribe, never acted on.
    UnsubscribeConfirmation,
}

impl Kind {
    /// The metric label of the type.
    pub fn label(self) -> &'static str {
        match self {
            Self::Notification => "notification",
            Self::SubscriptionConfirmation => "subscription_confirmation",
            Self::UnsubscribeConfirmation => "unsubscribe_confirmation",
        }
    }
}

impl Envelope {
    /// C14 step 1: a JSON object with the string members of its type, else `None`.
    pub fn parse(body: &[u8]) -> Option<Self> {
        let value: serde_json::Value = serde_json::from_slice(body).ok()?;
        let object = value.as_object()?;
        let text = |name: &str| object.get(name).and_then(serde_json::Value::as_str).map(str::to_owned);
        let kind = match text("Type")?.as_str() {
            "Notification" => Kind::Notification,
            "SubscriptionConfirmation" => Kind::SubscriptionConfirmation,
            "UnsubscribeConfirmation" => Kind::UnsubscribeConfirmation,
            _ => return None,
        };
        let confirmation = kind != Kind::Notification;
        let subject = match object.get("Subject") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(value.as_str()?.to_owned()),
        };
        Some(Self {
            kind,
            message_id: text("MessageId")?,
            topic_arn: text("TopicArn")?,
            message: text("Message")?,
            subject: if confirmation { None } else { subject },
            timestamp: text("Timestamp")?,
            signature_version: text("SignatureVersion")?,
            signature: text("Signature")?,
            signing_cert_url: text("SigningCertURL")?,
            token: if confirmation { Some(text("Token")?) } else { None },
            subscribe_url: if confirmation {
                Some(text("SubscribeURL")?)
            } else {
                None
            },
        })
    }

    /// AWS's string to sign: each signed member as its name, `\n`, its value, `\n`, in AWS's
    /// order; `Subject` only when present.
    pub fn string_to_sign(&self) -> String {
        let mut fields: Vec<(&str, &str)> = vec![("Message", &self.message), ("MessageId", &self.message_id)];
        match self.kind {
            Kind::Notification => {
                if let Some(subject) = &self.subject {
                    fields.push(("Subject", subject));
                }
                fields.extend([
                    ("Timestamp", self.timestamp.as_str()),
                    ("TopicArn", self.topic_arn.as_str()),
                    ("Type", "Notification"),
                ]);
            }
            Kind::SubscriptionConfirmation | Kind::UnsubscribeConfirmation => {
                fields.extend([
                    ("SubscribeURL", self.subscribe_url.as_deref().unwrap_or_default()),
                    ("Timestamp", self.timestamp.as_str()),
                    ("Token", self.token.as_deref().unwrap_or_default()),
                    ("TopicArn", self.topic_arn.as_str()),
                    (
                        "Type",
                        if self.kind == Kind::SubscriptionConfirmation {
                            "SubscriptionConfirmation"
                        } else {
                            "UnsubscribeConfirmation"
                        },
                    ),
                ]);
            }
        }
        fields.iter().fold(String::new(), |mut out, (name, value)| {
            out.push_str(name);
            out.push('\n');
            out.push_str(value);
            out.push('\n');
            out
        })
    }
}

/// RSASSA-PKCS1-v1_5 on aws-lc-rs, as webpki's trait: 2048 to 8192 bits, SHA-1 or SHA-256.
#[derive(Debug)]
struct Rsa {
    sha256: bool,
}

/// `sha1WithRSAEncryption` with its NULL parameters, as `alg_id` spells the others.
const RSA_PKCS1_SHA1: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
]);

impl SignatureVerificationAlgorithm for Rsa {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let algorithm = if self.sha256 {
            &RSA_PKCS1_2048_8192_SHA256
        } else {
            &RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
        };
        UnparsedPublicKey::new(algorithm, public_key)
            .verify(message, signature)
            .map_err(|_| InvalidSignature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        if self.sha256 {
            alg_id::RSA_PKCS1_SHA256
        } else {
            RSA_PKCS1_SHA1
        }
    }
}

/// A signing certificate that passed [`check_certificate`].
pub struct Cert {
    der: Vec<u8>,
}

/// The checks of a fetched certificate document: exactly one PEM certificate, valid at `now`,
/// chaining to `anchors` for server authentication, with a DNS name among `subjects`.
pub fn check_certificate(pem: &[u8], anchors: &[TrustAnchor<'_>], subjects: &[String], now: UnixTime) -> Option<Cert> {
    let mut certs = CertificateDer::pem_slice_iter(pem);
    let der = certs.next()?.ok()?;
    if certs.next().is_some() {
        return None;
    }
    let cert = webpki::EndEntityCert::try_from(&der).ok()?;
    cert.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        &[],
        now,
        webpki::KeyUsage::server_auth(),
        None,
        None,
    )
    .ok()?;
    let named = subjects.iter().any(|subject| {
        ServerName::try_from(subject.as_str()).ok().is_some_and(|name| {
            matches!(name, ServerName::DnsName(_)) && cert.verify_is_valid_for_subject_name(&name).is_ok()
        })
    });
    named.then(|| Cert { der: der.to_vec() })
}

/// Whether `signature` (base64) is `cert`'s signature over `message`, by `version` (`1` or `2`).
/// A key outside 2048 to 8192 bits, or a public key that is not RSA, never verifies.
pub fn verify(cert: &Cert, version: &str, message: &[u8], signature: &str) -> bool {
    let sha256 = match version {
        "1" => false,
        "2" => true,
        _ => return false,
    };
    let Ok(signature) = base64::engine::general_purpose::STANDARD.decode(signature) else {
        return false;
    };
    let der = CertificateDer::from(cert.der.as_slice());
    webpki::EndEntityCert::try_from(&der)
        .is_ok_and(|end| end.verify_signature(&Rsa { sha256 }, message, &signature).is_ok())
}

/// Why no certificate was handed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    /// The fetch failed, the document failed its checks, or it failed within [`FAILED_FOR`]: `403`.
    Refused,
    /// [`MAX_FETCHES`] fetches are running, or the scope holds its [`SCOPE_FETCHES`]: `503`, the
    /// sender redelivers.
    Busy,
}

/// Fetches a certificate document. The caller's: kn-sns makes no network call of its own.
pub type Fetch = Arc<dyn Fn(Url) -> BoxFuture<'static, Option<Vec<u8>>> + Send + Sync>;
/// Checks a fetched document ([`check_certificate`] with the call's roots, subjects and time).
pub type Check = Arc<dyn Fn(&[u8]) -> Option<Cert> + Send + Sync>;

type Pending = Shared<BoxFuture<'static, Option<Arc<Cert>>>>;

#[derive(Default)]
struct State {
    ready: Vec<Ready>,
    failed: HashMap<String, Instant>,
    pending: HashMap<String, Pending>,
    /// Fetches running per scope.
    scopes: HashMap<String, usize>,
    tick: u64,
}

struct Ready {
    key: String,
    cert: Arc<Cert>,
    fetched: Instant,
    used: u64,
}

/// One cache key: the URL and the subject list, sorted and deduplicated, so a narrowed list is
/// a different key and takes effect at once.
fn cache_key(url: &Url, subjects: &[String]) -> String {
    let mut subjects: Vec<&str> = subjects.iter().map(String::as_str).collect();
    subjects.sort_unstable();
    subjects.dedup();
    let mut key = url.as_str().to_owned();
    for subject in subjects {
        key.push('\n');
        key.push_str(subject);
    }
    key
}

/// What one lookup asks of the cache.
pub struct Lookup<'a> {
    /// The certificate URL, already checked by [`crate::cert_url::cert_url`].
    pub url: &'a Url,
    /// The subjects the certificate must name (part of the key).
    pub subjects: &'a [String],
    /// The fetch scope: a tenant, an install.
    pub scope: &'a str,
    /// How long a fetched certificate is kept.
    pub ttl: Duration,
}

/// The per-process certificate cache.
pub struct Certs {
    state: Arc<Mutex<State>>,
    fetches: Arc<Semaphore>,
    fetch: Fetch,
}

impl Certs {
    /// A cache that fetches with `fetch`.
    pub fn new(fetch: Fetch) -> Self {
        Self {
            state: Arc::new(Mutex::new(State::default())),
            fetches: Arc::new(Semaphore::new(MAX_FETCHES)),
            fetch,
        }
    }

    /// How many certificates are cached.
    pub fn len(&self) -> usize {
        self.state.lock().map(|state| state.ready.len()).unwrap_or_default()
    }

    /// Whether nothing is cached.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The certificate of `lookup`: cached for its `ttl`, else fetched once and checked by
    /// `check`.
    pub async fn get(&self, lookup: &Lookup<'_>, check: Check) -> Result<Arc<Cert>, CertError> {
        let key = cache_key(lookup.url, lookup.subjects);
        let ttl = lookup.ttl;
        let pending = {
            let Ok(mut state) = self.state.lock() else {
                return Err(CertError::Busy);
            };
            state.tick += 1;
            let tick = state.tick;
            let now = Instant::now();
            state.ready.retain(|entry| now.duration_since(entry.fetched) < ttl);
            state.failed.retain(|_, at| now.duration_since(*at) < FAILED_FOR);
            if let Some(entry) = state.ready.iter_mut().find(|entry| entry.key == key) {
                entry.used = tick;
                return Ok(entry.cert.clone());
            }
            if state.failed.contains_key(&key) {
                return Err(CertError::Refused);
            }
            if let Some(pending) = state.pending.get(&key) {
                pending.clone()
            } else {
                let scope = lookup.scope.to_owned();
                if state.scopes.get(&scope).copied().unwrap_or_default() >= SCOPE_FETCHES {
                    return Err(CertError::Busy);
                }
                let Ok(permit) = self.fetches.clone().try_acquire_owned() else {
                    return Err(CertError::Busy);
                };
                *state.scopes.entry(scope.clone()).or_default() += 1;
                let fetch = (self.fetch)(lookup.url.clone());
                let shared = self.state.clone();
                let task_key = key.clone();
                let task = tokio::spawn(async move {
                    let cert = fetch.await.and_then(|bytes| check(&bytes)).map(Arc::new);
                    if let Ok(mut state) = shared.lock() {
                        state.pending.remove(&task_key);
                        if let Some(count) = state.scopes.get_mut(&scope) {
                            *count = count.saturating_sub(1);
                            if *count == 0 {
                                state.scopes.remove(&scope);
                            }
                        }
                        match &cert {
                            Some(cert) => {
                                if state.ready.len() >= MAX_ENTRIES
                                    && let Some(oldest) = state
                                        .ready
                                        .iter()
                                        .enumerate()
                                        .min_by_key(|(_, entry)| entry.used)
                                        .map(|(index, _)| index)
                                {
                                    state.ready.swap_remove(oldest);
                                }
                                state.tick += 1;
                                let used = state.tick;
                                state.ready.push(Ready {
                                    key: task_key,
                                    cert: cert.clone(),
                                    fetched: Instant::now(),
                                    used,
                                });
                            }
                            None => {
                                if state.failed.len() >= MAX_ENTRIES
                                    && let Some(oldest) = state
                                        .failed
                                        .iter()
                                        .min_by_key(|(_, at)| **at)
                                        .map(|(key, _)| key.clone())
                                {
                                    state.failed.remove(&oldest);
                                }
                                state.failed.insert(task_key, Instant::now());
                            }
                        }
                    }
                    drop(permit);
                    cert
                });
                let pending: Pending = task.map(|joined| joined.ok().flatten()).boxed().shared();
                state.pending.insert(key, pending.clone());
                pending
            }
        };
        pending.await.ok_or(CertError::Refused)
    }
}

#[cfg(test)]
mod tests;
