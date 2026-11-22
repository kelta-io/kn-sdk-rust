#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const CA: &str = include_str!("../../tests/fixtures/sns-ca.test-only.pem");
const SIGNING: &str = include_str!("../../tests/fixtures/sns-signing.test-only.pem");
const SHORT: &str = include_str!("../../tests/fixtures/rsa-1024.test-only.pem");
/// `openssl dgst -sha1 -sign` and `-sha256 -sign` of [`notification`]'s string to sign with the
/// key of `sns-signing.test-only.pem` (the key is not kept).
const V1: &str = "AEO28E0tYc0MHHx/GEgwamGAedueSMLzEirsqFzt0/lpUk1UCEugcEMw3NxR1GzCvX1vnuePVfSAKf3lJy2G5ldbAbnk3khbB57hyjs7pYLLaULOVPU1xRGPqcBf3Khz87zagvtJsvwZw8bcRlzY4z0KpozMytdPVIpQz9O+OcuWkoZlmFOENoDWYhRm2sKqGluksX+ewz0klvc0JTx2QqnptbmtmeaQ/9QRhdz/Ro2yYzp/dIsBcBHLBIf0cmQAiyaZ0vAJ/WjwyvkD9cMWMLz6Sh43xFBCFwGatIhVYmLV7dIZ+z33KXD4nV35zZq27xmMU9B0LN0OE7MhjyPMvQ==";
const V2: &str = "gBBA/lW8riUFsNTXaFjF/ZNzRjjRihMZrNiiyF+JU+QKK5JJoG2ZSmAAySuvy/hdLzaON4JKif9r+ImGJknGGbIxaGEb83BgPN+VkPKNjROJ7OAy2khEJHIcE/R89CPlEQn2OLtfmj0YOf/ufueELt+oFB2RmVtRpWTf57FZvPGuUo+Sp09wPeClmhatcleN2Mt9PiXd25vVsOkn0Z0Kg2y7dzsUBFMxlDVZ6g6xVlX15SbQRrRbc4XOfvv8QzbkPkOqxh8uJ/CGzH/qOfqmFZ8RmACJdURyeqShHhX9MWmgzIaCP1RIaNBZNIgWqcbn2xwoLxGZtewVnRNxlFLu1A==";
/// `openssl dgst -sha256 -sign` of `short key\n` with the 1024-bit key of `rsa-1024.test-only.pem`.
const SHORT_SIGNATURE: &str = "2hY/71VAJBkys0CcwD4UqzPMRIHJ7eoEsn4zeBwjgTHNJ9zbymAKmFTbb3ONW6jvFiXtrWNaIw2Hi2OJZ/pI2kK7+C3ivynHxlKLwtZXWFLJhi7rg1yM2/kYRKmw2+SayMpFrKrm3EBnMwvLO/lkMPcldWQJVjfyTEw6cOi1ko4=";

fn notification(subject: Option<&str>, version: &str, signature: &str) -> serde_json::Value {
    let mut body = serde_json::json!({
        "Type": "Notification",
        "MessageId": "22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324",
        "TopicArn": "arn:aws:sns:us-west-2:123456789012:MyTopic",
        "Message": "{\"notificationType\":\"Bounce\"}",
        "Timestamp": "2026-11-17T12:00:00.000Z",
        "SignatureVersion": version,
        "Signature": signature,
        "SigningCertURL": "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-0000.pem",
        "UnsubscribeURL": "https://sns.us-west-2.amazonaws.com/?Action=Unsubscribe",
    });
    if let Some(subject) = subject {
        body["Subject"] = subject.into();
    }
    body
}

fn envelope(value: &serde_json::Value) -> Envelope {
    Envelope::parse(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn anchors(pem: &str) -> Vec<TrustAnchor<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|der| webpki::anchor_from_trusted_cert(&der.unwrap()).unwrap().to_owned())
        .collect()
}

fn subjects(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn signing_cert() -> Cert {
    check_certificate(
        SIGNING.as_bytes(),
        &anchors(CA),
        &subjects(&["sns-fixture"]),
        UnixTime::now(),
    )
    .unwrap()
}

#[test]
fn aws_vectors_v1_v2() {
    // AWS's string to sign: name, newline, value, newline, in AWS's order (Message, MessageId,
    // Subject, Timestamp, TopicArn, Type), checked with fixed signatures of both versions.
    let cert = signing_cert();
    for (version, signature) in [("1", V1), ("2", V2)] {
        let message = envelope(&notification(
            Some("Amazon SES Email Event Notification"),
            version,
            signature,
        ));
        assert_eq!(
            message.string_to_sign(),
            "Message\n{\"notificationType\":\"Bounce\"}\nMessageId\n22b80b92-fdea-4c2c-8f9d-bdfb0c7bf324\n\
             Subject\nAmazon SES Email Event Notification\nTimestamp\n2026-11-17T12:00:00.000Z\n\
             TopicArn\narn:aws:sns:us-west-2:123456789012:MyTopic\nType\nNotification\n"
        );
        assert!(verify(
            &cert,
            &message.signature_version,
            message.string_to_sign().as_bytes(),
            &message.signature
        ));
    }
    // Each signature verifies only under its own version, and nothing else is a version.
    let message = envelope(&notification(Some("Amazon SES Email Event Notification"), "2", V2));
    let signed = message.string_to_sign();
    assert!(!verify(&cert, "1", signed.as_bytes(), V2));
    assert!(!verify(&cert, "2", signed.as_bytes(), V1));
    assert!(!verify(&cert, "3", signed.as_bytes(), V2));
    assert!(!verify(&cert, "2", format!("{signed}x").as_bytes(), V2));
    assert!(!verify(&cert, "2", signed.as_bytes(), "not base64!"));

    // A confirmation signs SubscribeURL and Token instead of Subject.
    let confirmation = envelope(&serde_json::json!({
        "Type": "SubscriptionConfirmation", "MessageId": "m", "TopicArn": "t", "Message": "x",
        "Timestamp": "ts", "SignatureVersion": "2", "Signature": "s", "SigningCertURL": "u",
        "Token": "k", "SubscribeURL": "https://sns.example.com/?Action=ConfirmSubscription",
        "Subject": "ignored",
    }));
    assert_eq!(
        confirmation.string_to_sign(),
        "Message\nx\nMessageId\nm\nSubscribeURL\nhttps://sns.example.com/?Action=ConfirmSubscription\n\
         Timestamp\nts\nToken\nk\nTopicArn\nt\nType\nSubscriptionConfirmation\n"
    );
}

#[test]
fn subject_only_when_present() {
    let without = envelope(&notification(None, "2", V2));
    assert!(!without.string_to_sign().contains("Subject"));
    let null = envelope(&{
        let mut body = notification(None, "2", V2);
        body["Subject"] = serde_json::Value::Null;
        body
    });
    assert!(!null.string_to_sign().contains("Subject"));
    let empty = envelope(&notification(Some(""), "2", V2));
    assert!(empty.string_to_sign().contains("Subject\n\nTimestamp"));
    // A signature over a message with a subject does not verify once it is dropped.
    assert!(!verify(&signing_cert(), "2", without.string_to_sign().as_bytes(), V2));
    // Not an SNS message.
    for body in [&b"[]"[..], b"{}", b"{\"Type\":\"Other\"}", b"not json"] {
        assert!(Envelope::parse(body).is_none());
    }
    let mut missing = notification(None, "2", V2);
    missing.as_object_mut().unwrap().remove("TopicArn");
    assert!(Envelope::parse(&serde_json::to_vec(&missing).unwrap()).is_none());
}

#[test]
fn short_rsa_key_refused() {
    let der = CertificateDer::pem_slice_iter(SHORT.as_bytes())
        .next()
        .unwrap()
        .unwrap();
    let cert = Cert { der: der.to_vec() };
    // The signature is good, but a 1024-bit key is below the 2048-bit minimum.
    assert!(!verify(&cert, "2", b"short key\n", SHORT_SIGNATURE));
}

#[test]
fn untrusted_chain_refused() {
    let subjects = subjects(&["sns-fixture"]);
    // Another root.
    let other = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/other-ca.test-only.pem"
    ))
    .unwrap();
    assert!(check_certificate(SIGNING.as_bytes(), &anchors(&other), &subjects, UnixTime::now()).is_none());
    // No root at all.
    assert!(check_certificate(SIGNING.as_bytes(), &[], &subjects, UnixTime::now()).is_none());
    // Expired: far past the fixture's validity.
    let later = UnixTime::since_unix_epoch(Duration::from_secs(4_102_444_800 * 2));
    assert!(check_certificate(SIGNING.as_bytes(), &anchors(CA), &subjects, later).is_none());
    // Two certificates, or none, or garbage, are not one certificate.
    let two = format!("{SIGNING}{CA}");
    assert!(check_certificate(two.as_bytes(), &anchors(CA), &subjects, UnixTime::now()).is_none());
    assert!(check_certificate(b"", &anchors(CA), &subjects, UnixTime::now()).is_none());
    assert!(
        check_certificate(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
            &anchors(CA),
            &subjects,
            UnixTime::now()
        )
        .is_none()
    );
}

#[test]
fn subject_not_listed_refused() {
    let anchors = anchors(CA);
    assert!(
        check_certificate(
            SIGNING.as_bytes(),
            &anchors,
            &subjects(&["sns.amazonaws.com"]),
            UnixTime::now()
        )
        .is_none()
    );
    assert!(check_certificate(SIGNING.as_bytes(), &anchors, &[], UnixTime::now()).is_none());
    // An IP or junk entry never matches a DNS name.
    assert!(
        check_certificate(
            SIGNING.as_bytes(),
            &anchors,
            &subjects(&["127.0.0.1", "not a name"]),
            UnixTime::now()
        )
        .is_none()
    );
    assert!(
        check_certificate(
            SIGNING.as_bytes(),
            &anchors,
            &subjects(&["other", "sns-fixture"]),
            UnixTime::now()
        )
        .is_some()
    );
}

/// A fetch that counts its calls and answers `body` after `delay`.
fn counting(body: Option<Vec<u8>>, delay: Duration) -> (Fetch, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let fetch: Fetch = Arc::new(move |_url| {
        counter.fetch_add(1, Ordering::SeqCst);
        let body = body.clone();
        async move {
            tokio::time::sleep(delay).await;
            body
        }
        .boxed()
    });
    (fetch, calls)
}

fn accept() -> Check {
    Arc::new(|bytes: &[u8]| (!bytes.is_empty()).then(|| Cert { der: bytes.to_vec() }))
}

fn url(n: usize) -> Url {
    Url::parse(&format!(
        "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-{n}.pem"
    ))
    .unwrap()
}

const TTL: Duration = Duration::from_secs(3600);

fn lookup<'a>(url: &'a Url, scope: &'a str, ttl: Duration) -> Lookup<'a> {
    Lookup {
        url,
        subjects: &[],
        scope,
        ttl,
    }
}

#[tokio::test]
async fn cache_is_bounded() {
    let (fetch, calls) = counting(Some(b"cert".to_vec()), Duration::ZERO);
    let certs = Certs::new(fetch);
    for n in 0..MAX_ENTRIES + 8 {
        certs.get(&lookup(&url(n), "s", TTL), accept()).await.unwrap();
    }
    assert_eq!(certs.len(), MAX_ENTRIES);
    assert_eq!(calls.load(Ordering::SeqCst), MAX_ENTRIES + 8);
    // The most recent is kept, the least recently used is gone.
    certs
        .get(&lookup(&url(MAX_ENTRIES + 7), "s", TTL), accept())
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), MAX_ENTRIES + 8);
    certs.get(&lookup(&url(0), "s", TTL), accept()).await.unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), MAX_ENTRIES + 9);
    // An expired entry is fetched again.
    certs
        .get(&lookup(&url(0), "s", Duration::ZERO), accept())
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), MAX_ENTRIES + 10);
}

#[tokio::test]
async fn fetches_are_single_flight() {
    let (fetch, calls) = counting(Some(b"cert".to_vec()), Duration::from_millis(50));
    let certs = Arc::new(Certs::new(fetch));
    let mut joins = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let certs = certs.clone();
        joins.spawn(async move { certs.get(&lookup(&url(1), "s", TTL), accept()).await.is_ok() });
    }
    while let Some(ok) = joins.join_next().await {
        assert!(ok.unwrap());
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A caller that goes away does not cancel the fetch for the others.
    let (fetch, calls) = counting(Some(b"cert".to_vec()), Duration::from_millis(50));
    let certs = Arc::new(Certs::new(fetch));
    let first = {
        let certs = certs.clone();
        tokio::spawn(async move { certs.get(&lookup(&url(2), "s", TTL), accept()).await.is_ok() })
    };
    tokio::time::sleep(Duration::from_millis(10)).await;
    first.abort();
    assert!(certs.get(&lookup(&url(2), "s", TTL), accept()).await.is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fifth_concurrent_fetch_is_busy() {
    let (fetch, calls) = counting(Some(b"cert".to_vec()), Duration::from_millis(200));
    let certs = Arc::new(Certs::new(fetch));
    let mut running = Vec::new();
    for n in 0..MAX_FETCHES {
        let certs = certs.clone();
        running.push(tokio::spawn(async move {
            let scope = format!("scope-{n}");
            certs.get(&lookup(&url(n), &scope, TTL), accept()).await
        }));
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        certs.get(&lookup(&url(99), "other", TTL), accept()).await.err(),
        Some(CertError::Busy)
    );
    // A post for a URL already being fetched joins it instead.
    let joined = certs.clone();
    let joined = tokio::spawn(async move { joined.get(&lookup(&url(0), "other", TTL), accept()).await.is_ok() });
    for task in running {
        assert!(task.await.unwrap().is_ok());
    }
    assert!(joined.await.unwrap());
    assert_eq!(calls.load(Ordering::SeqCst), MAX_FETCHES);
    // Once they finish, a new fetch runs.
    assert!(certs.get(&lookup(&url(99), "other", TTL), accept()).await.is_ok());
}

#[tokio::test]
async fn one_scope_holds_one_fetch_slot() {
    let (fetch, calls) = counting(Some(b"cert".to_vec()), Duration::from_millis(200));
    let certs = Arc::new(Certs::new(fetch));
    let first = {
        let certs = certs.clone();
        tokio::spawn(async move { certs.get(&lookup(&url(1), "a", TTL), accept()).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The scope's one slot is taken: its next miss is busy, another scope's is not.
    assert_eq!(
        certs.get(&lookup(&url(2), "a", TTL), accept()).await.err(),
        Some(CertError::Busy)
    );
    let other = {
        let certs = certs.clone();
        tokio::spawn(async move { certs.get(&lookup(&url(3), "b", TTL), accept()).await })
    };
    // The same URL in flight is joined, whatever the scope.
    assert!(certs.get(&lookup(&url(1), "a", TTL), accept()).await.is_ok());
    assert!(first.await.unwrap().is_ok());
    assert!(other.await.unwrap().is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // Once the scope's fetch ends, its slot is free again.
    assert!(certs.get(&lookup(&url(2), "a", TTL), accept()).await.is_ok());
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn cache_is_keyed_by_subjects() {
    let (fetch, calls) = counting(Some(b"cert".to_vec()), Duration::ZERO);
    let certs = Certs::new(fetch);
    let u = url(1);
    let wide = vec!["a.example".to_owned(), "b.example".to_owned()];
    let reordered = vec!["b.example".to_owned(), "a.example".to_owned(), "a.example".to_owned()];
    let narrow = vec!["a.example".to_owned()];
    async fn get(certs: &Certs, url: &Url, subjects: &[String]) -> bool {
        let lookup = Lookup {
            url,
            subjects,
            scope: "s",
            ttl: TTL,
        };
        certs.get(&lookup, accept()).await.is_ok()
    }
    assert!(get(&certs, &u, &wide).await);
    // The same list in another order is the same key.
    assert!(get(&certs, &u, &reordered).await);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // A narrowed list is another key: the certificate is fetched and checked again.
    assert!(get(&certs, &u, &narrow).await);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(certs.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn failed_fetch_remembered_60s() {
    let (fetch, calls) = counting(None, Duration::ZERO);
    let certs = Certs::new(fetch);
    assert_eq!(
        certs.get(&lookup(&url(1), "s", TTL), accept()).await.err(),
        Some(CertError::Refused)
    );
    assert_eq!(
        certs.get(&lookup(&url(1), "s", TTL), accept()).await.err(),
        Some(CertError::Refused)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(FAILED_FOR - Duration::from_secs(1)).await;
    assert_eq!(
        certs.get(&lookup(&url(1), "s", TTL), accept()).await.err(),
        Some(CertError::Refused)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        certs.get(&lookup(&url(1), "s", TTL), accept()).await.err(),
        Some(CertError::Refused)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // A document that fails its checks is a failed fetch too.
    let (fetch, calls) = counting(Some(Vec::new()), Duration::ZERO);
    let certs = Certs::new(fetch);
    assert_eq!(
        certs.get(&lookup(&url(2), "s", TTL), accept()).await.err(),
        Some(CertError::Refused)
    );
    assert_eq!(
        certs.get(&lookup(&url(2), "s", TTL), accept()).await.err(),
        Some(CertError::Refused)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(certs.is_empty());
}
