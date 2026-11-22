//! The Amazon SNS message verifier (kn-dev spec p6/05 C17, p5/13 C14–C18; a security path).
//!
//! kn-notify's SES feedback route and kn-support's inbound route share it, so one tested
//! implementation guards both. [`Verifier::verify`] runs C14's steps 1–6 in order with the
//! caller's [`Policy`]: (1) the shape, (2) the topic pin, (3) the signature version, (4) the
//! timestamp, (5) the certificate URL, (6) the certificate and the signature. Every check that
//! needs no certificate runs before the certificate is fetched.
//!
//! kn-sns holds no settings and makes no network call: the caller passes its trust roots and a
//! [`Fetch`] closure (kn-notify fetches through the platform's `net.egress.*` policy, kn-support
//! through its own), and builds a [`Policy`] per request from its own settings.
pub mod cert_url;
pub mod signature;

pub use signature::{
    Cert, CertError, Certs, Check, Envelope, FAILED_FOR, Fetch, Kind, Lookup, MAX_CERT_BYTES, MAX_ENTRIES, MAX_FETCHES,
    SCOPE_FETCHES,
};

use rustls_pki_types::{TrustAnchor, UnixTime};
use std::{sync::Arc, time::Duration};
use url::Url;

/// How far ahead of this process's clock a `Timestamp` may be (C14 step 4): clock-skew
/// tolerance.
pub const FUTURE_SKEW: Duration = Duration::from_secs(300);

/// What one caller accepts, built per request from its own settings.
#[derive(Clone, Debug)]
pub struct Policy {
    /// The fetch scope: the tenant whose route was called (kn-notify), the install (kn-support).
    /// One scope holds at most [`SCOPE_FETCHES`] of the [`MAX_FETCHES`] slots.
    pub scope: String,
    /// The pinned topics: `TopicArn` must be one of them. An empty list refuses every message.
    pub topics: Vec<String>,
    /// The lowest `SignatureVersion` accepted (`1` or `2`).
    pub min_signature_version: u64,
    /// The oldest `Timestamp` accepted.
    pub max_age: Duration,
    /// The certificate hosts ([`cert_url`]'s grammar, the `{region}` token).
    pub cert_hosts: Vec<String>,
    /// The subjects the signing certificate must name in a DNS subject alternative name.
    pub cert_subjects: Vec<String>,
    /// How long a fetched certificate is kept.
    pub cert_cache: Duration,
}

/// Why a message is refused. No value of the message rides along.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Step 1: not an SNS message: `400`.
    Invalid,
    /// Step 2: the topic is not pinned: `403`.
    Topic,
    /// Steps 3 and 6: the signature version, or the signature itself: `403`.
    Signature,
    /// Step 4: the timestamp is too old or too far ahead: `403`.
    Stale,
    /// Steps 5 and 6: the certificate URL, or the certificate failed its checks: `403`.
    Cert,
    /// Step 6: the certificate cache is busy: `503`, the sender redelivers.
    Busy,
}

impl Refusal {
    /// The HTTP status the refusal answers.
    pub fn status(self) -> u16 {
        match self {
            Self::Invalid => 400,
            Self::Topic | Self::Signature | Self::Stale | Self::Cert => 403,
            Self::Busy => 503,
        }
    }
}

/// A message whose six checks passed.
pub struct Verified {
    /// The verified envelope.
    pub envelope: Envelope,
}

impl Verified {
    /// The checked `SubscribeURL` of a confirmation (C18), else `None`.
    pub fn subscribe_url(&self, hosts: &[String]) -> Option<Url> {
        subscribe_url(&self.envelope, hosts)
    }
}

/// The verifier: the trust roots and the certificate cache of a process.
pub struct Verifier {
    anchors: Arc<Vec<TrustAnchor<'static>>>,
    certs: Certs,
}

impl Verifier {
    /// A verifier that trusts `anchors` and fetches certificates with `fetch`.
    pub fn new(anchors: Vec<TrustAnchor<'static>>, fetch: Fetch) -> Self {
        Self {
            anchors: Arc::new(anchors),
            certs: Certs::new(fetch),
        }
    }

    /// How many certificates are cached.
    pub fn cached(&self) -> usize {
        self.certs.len()
    }

    /// C14 steps 1–6 on `body` under `policy`, now.
    pub async fn verify(&self, policy: &Policy, body: &[u8]) -> Result<Verified, Refusal> {
        self.verify_at(policy, body, jiff::Timestamp::now()).await
    }

    /// [`Verifier::verify`] at `now` (the timestamp rule's clock).
    pub async fn verify_at(&self, policy: &Policy, body: &[u8], now: jiff::Timestamp) -> Result<Verified, Refusal> {
        // (1) The shape.
        let envelope = Envelope::parse(body).ok_or(Refusal::Invalid)?;
        // (2) The topic pin.
        if !policy.topics.contains(&envelope.topic_arn) {
            return Err(Refusal::Topic);
        }
        // (3) The signature version.
        let version = match envelope.signature_version.as_str() {
            "1" => 1,
            "2" => 2,
            _ => return Err(Refusal::Signature),
        };
        if version < policy.min_signature_version {
            return Err(Refusal::Signature);
        }
        // (4) The timestamp.
        if !fresh(&envelope.timestamp, policy.max_age, now) {
            return Err(Refusal::Stale);
        }
        // (5) The certificate URL.
        let url = cert_url::cert_url(&envelope.signing_cert_url, &policy.cert_hosts).ok_or(Refusal::Cert)?;
        // (6) The certificate and the signature.
        let anchors = self.anchors.clone();
        let subjects = policy.cert_subjects.clone();
        let check: Check =
            Arc::new(move |pem: &[u8]| signature::check_certificate(pem, &anchors, &subjects, UnixTime::now()));
        let lookup = Lookup {
            url: &url,
            subjects: &policy.cert_subjects,
            scope: &policy.scope,
            ttl: policy.cert_cache,
        };
        let cert = match self.certs.get(&lookup, check).await {
            Ok(cert) => cert,
            Err(CertError::Refused) => return Err(Refusal::Cert),
            Err(CertError::Busy) => return Err(Refusal::Busy),
        };
        if !signature::verify(
            &cert,
            &envelope.signature_version,
            envelope.string_to_sign().as_bytes(),
            &envelope.signature,
        ) {
            return Err(Refusal::Signature);
        }
        Ok(Verified { envelope })
    }
}

/// C14 step 4: RFC 3339, at most `max_age` old and at most [`FUTURE_SKEW`] ahead of `now`.
pub fn fresh(timestamp: &str, max_age: Duration, now: jiff::Timestamp) -> bool {
    let Ok(at) = timestamp.parse::<jiff::Timestamp>() else {
        return false;
    };
    let age = now.duration_since(at);
    let max_age = jiff::SignedDuration::try_from(max_age).unwrap_or(jiff::SignedDuration::MAX);
    let skew = jiff::SignedDuration::try_from(FUTURE_SKEW).unwrap_or(jiff::SignedDuration::ZERO);
    age <= max_age && -age <= skew
}

/// C18: the `SubscribeURL` of a confirmation, when it is on a host of `hosts`, has no fragment,
/// and names exactly one `Action=ConfirmSubscription` and exactly this envelope's `TopicArn`.
pub fn subscribe_url(envelope: &Envelope, hosts: &[String]) -> Option<Url> {
    let url = Url::parse(envelope.subscribe_url.as_deref()?).ok()?;
    if !cert_url::host_allowed(&url, hosts) || url.fragment().is_some() {
        return None;
    }
    let mut action = None;
    let mut topic = None;
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "Action" if action.is_none() => action = Some(value.into_owned()),
            "TopicArn" if topic.is_none() => topic = Some(value.into_owned()),
            "Action" | "TopicArn" => return None,
            _ => {}
        }
    }
    (action.as_deref() == Some("ConfirmSubscription") && topic.as_deref() == Some(envelope.topic_arn.as_str()))
        .then_some(url)
}

#[cfg(test)]
mod tests;
