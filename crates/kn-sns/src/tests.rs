#![allow(clippy::unwrap_used, clippy::expect_used)]
//! kn-dev spec p6/05 C17: `Verifier::verify` runs C14's steps in order, and the `SubscribeURL`
//! rule of p5/13 C18.
use super::*;
use futures::FutureExt as _;
use rustls_pki_types::{CertificateDer, pem::PemObject as _};
use std::sync::atomic::{AtomicUsize, Ordering};

const CA: &str = include_str!("../tests/fixtures/sns-ca.test-only.pem");
const SIGNING: &str = include_str!("../tests/fixtures/sns-signing.test-only.pem");
/// The fixed version 2 signature of [`notification`] (see `signature/tests.rs`).
const V2: &str = "gBBA/lW8riUFsNTXaFjF/ZNzRjjRihMZrNiiyF+JU+QKK5JJoG2ZSmAAySuvy/hdLzaON4JKif9r+ImGJknGGbIxaGEb83BgPN+VkPKNjROJ7OAy2khEJHIcE/R89CPlEQn2OLtfmj0YOf/ufueELt+oFB2RmVtRpWTf57FZvPGuUo+Sp09wPeClmhatcleN2Mt9PiXd25vVsOkn0Z0Kg2y7dzsUBFMxlDVZ6g6xVlX15SbQRrRbc4XOfvv8QzbkPkOqxh8uJ/CGzH/qOfqmFZ8RmACJdURyeqShHhX9MWmgzIaCP1RIaNBZNIgWqcbn2xwoLxGZtewVnRNxlFLu1A==";
const TOPIC: &str = "arn:aws:sns:us-west-2:123456789012:MyTopic";

fn notification() -> serde_json::Value {
    serde_json::json!({
        "Type": "Notification",
        "MessageId": "22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324",
        "TopicArn": TOPIC,
        "Message": "{\"notificationType\":\"Bounce\"}",
        "Subject": "Amazon SES Email Event Notification",
        "Timestamp": "2026-11-17T12:00:00.000Z",
        "SignatureVersion": "2",
        "Signature": V2,
        "SigningCertURL": "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-0000.pem",
    })
}

fn policy() -> Policy {
    Policy {
        scope: "tenant-a".to_owned(),
        topics: vec![TOPIC.to_owned()],
        min_signature_version: 2,
        max_age: Duration::from_secs(3600),
        cert_hosts: vec!["sns.{region}.amazonaws.com".to_owned()],
        cert_subjects: vec!["sns-fixture".to_owned()],
        cert_cache: Duration::from_secs(3600),
    }
}

fn verifier() -> (Verifier, Arc<AtomicUsize>) {
    let anchors = CertificateDer::pem_slice_iter(CA.as_bytes())
        .map(|der| webpki::anchor_from_trusted_cert(&der.unwrap()).unwrap().to_owned())
        .collect();
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let fetch: Fetch = Arc::new(move |_url| {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Some(SIGNING.as_bytes().to_vec()) }.boxed()
    });
    (Verifier::new(anchors, fetch), calls)
}

fn now() -> jiff::Timestamp {
    "2026-11-17T12:10:00Z".parse().unwrap()
}

fn body(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

#[tokio::test]
async fn verify_runs_the_steps_in_order() {
    let (verifier, calls) = verifier();
    let good = notification();
    let at = |value: serde_json::Value, policy: Policy| {
        let verifier = &verifier;
        async move { verifier.verify_at(&policy, &body(&value), now()).await.err() }
    };
    // (1) Not an SNS message.
    assert_eq!(
        verifier.verify_at(&policy(), b"[]", now()).await.err(),
        Some(Refusal::Invalid)
    );
    // (2) The topic: not pinned, or nothing pinned.
    let mut other = good.clone();
    other["TopicArn"] = "arn:aws:sns:us-west-2:123456789012:Other".into();
    assert_eq!(at(other, policy()).await, Some(Refusal::Topic));
    assert_eq!(
        at(
            good.clone(),
            Policy {
                topics: Vec::new(),
                ..policy()
            }
        )
        .await,
        Some(Refusal::Topic)
    );
    // (3) The version: unknown, or below the minimum.
    let mut unknown = good.clone();
    unknown["SignatureVersion"] = "3".into();
    assert_eq!(at(unknown, policy()).await, Some(Refusal::Signature));
    let mut one = good.clone();
    one["SignatureVersion"] = "1".into();
    assert_eq!(at(one, policy()).await, Some(Refusal::Signature));
    // (4) The timestamp: too old, too far ahead, unparsable.
    assert_eq!(
        at(
            good.clone(),
            Policy {
                max_age: Duration::from_secs(60),
                ..policy()
            }
        )
        .await,
        Some(Refusal::Stale)
    );
    let mut ahead = good.clone();
    ahead["Timestamp"] = "2026-11-17T12:20:00.000Z".into();
    assert_eq!(at(ahead, policy()).await, Some(Refusal::Stale));
    let mut garbled = good.clone();
    garbled["Timestamp"] = "yesterday".into();
    assert_eq!(at(garbled, policy()).await, Some(Refusal::Stale));
    // (5) The certificate URL.
    let mut host = good.clone();
    host["SigningCertURL"] = "https://sns.us-west-2.example.com/SimpleNotificationService-0000.pem".into();
    assert_eq!(at(host, policy()).await, Some(Refusal::Cert));
    // No fetch ran before the cheap checks passed.
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // (6) The certificate's subject (a fetch), then the signature over the content.
    assert_eq!(
        at(
            good.clone(),
            Policy {
                cert_subjects: vec!["sns.amazonaws.com".to_owned()],
                ..policy()
            }
        )
        .await,
        Some(Refusal::Cert)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut tampered = good.clone();
    tampered["Message"] = "{\"notificationType\":\"Complaint\"}".into();
    assert_eq!(at(tampered, policy()).await, Some(Refusal::Signature));
    // All six pass.
    let verified = verifier.verify_at(&policy(), &body(&good), now()).await.unwrap();
    assert_eq!(verified.envelope.kind, Kind::Notification);
    assert_eq!(verified.envelope.topic_arn, TOPIC);
    // The certificate was fetched once under this policy's subjects and is cached.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(verifier.cached(), 1);
}

#[test]
fn refusals_map_to_status() {
    assert_eq!(Refusal::Invalid.status(), 400);
    for refusal in [Refusal::Topic, Refusal::Signature, Refusal::Stale, Refusal::Cert] {
        assert_eq!(refusal.status(), 403);
    }
    assert_eq!(Refusal::Busy.status(), 503);
}

fn confirmation(subscribe: &str) -> Envelope {
    Envelope::parse(&body(&serde_json::json!({
        "Type": "SubscriptionConfirmation", "MessageId": "m", "TopicArn": TOPIC, "Message": "x",
        "Timestamp": "2026-11-17T12:00:00.000Z", "SignatureVersion": "2", "Signature": "s",
        "SigningCertURL": "u", "Token": "k", "SubscribeURL": subscribe,
    })))
    .unwrap()
}

#[test]
fn subscribe_url_needs_action_and_topic() {
    let hosts = vec!["sns.{region}.amazonaws.com".to_owned()];
    let base = "https://sns.us-west-2.amazonaws.com/";
    let good = format!("{base}?Action=ConfirmSubscription&TopicArn={TOPIC}&Token=k");
    assert!(subscribe_url(&confirmation(&good), &hosts).is_some());
    for bad in [
        format!("{base}?TopicArn={TOPIC}"),
        format!("{base}?Action=Unsubscribe&TopicArn={TOPIC}"),
        format!("{base}?Action=ConfirmSubscription"),
        format!("{base}?Action=ConfirmSubscription&TopicArn=arn:aws:sns:us-west-2:1:Other"),
        format!("{base}?Action=ConfirmSubscription&Action=ConfirmSubscription&TopicArn={TOPIC}"),
        format!("{base}?Action=ConfirmSubscription&TopicArn={TOPIC}&TopicArn={TOPIC}"),
        format!("{base}?Action=ConfirmSubscription&TopicArn={TOPIC}#f"),
        format!("http://sns.us-west-2.amazonaws.com/?Action=ConfirmSubscription&TopicArn={TOPIC}"),
        format!("https://sns.us-west-2.example.com/?Action=ConfirmSubscription&TopicArn={TOPIC}"),
        "not a url".to_owned(),
    ] {
        assert!(subscribe_url(&confirmation(&bad), &hosts).is_none(), "{bad}");
    }
}
