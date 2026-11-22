//! The SNS host rule (kn-dev spec p5/13 C16, p6/05 C17, a security path): which `SigningCertURL`
//! (and, by the host alone, which `SubscribeURL`) a caller may fetch. Pure: no I/O.
//!
//! An entry of the caller's host list (kn-notify's `notify.feedback.ses.cert-hosts`, kn-support's
//! `KN_SUPPORT_SNS_CERT_HOSTS`) is a literal `host[:port]` in which the one token
//! `{region}` may stand for exactly one DNS label shaped like an AWS region
//! (`^[a-z]{2}(-[a-z]+)+-[0-9]+$`). There is no other wildcard.
use url::Url;

/// The region token of a host pattern.
pub const REGION: &str = "{region}";

/// Whether `label` is region-shaped: two letters, one or more `-letters` groups, then `-digits`.
pub fn region_label(label: &str) -> bool {
    let parts: Vec<&str> = label.split('-').collect();
    if parts.len() < 3 {
        return false;
    }
    let (first, rest) = (parts[0], &parts[1..]);
    let (last, middle) = (rest[rest.len() - 1], &rest[..rest.len() - 1]);
    first.len() == 2
        && first.bytes().all(|b| b.is_ascii_lowercase())
        && middle
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase()))
        && !last.is_empty()
        && last.bytes().all(|b| b.is_ascii_digit())
}

/// Whether `authority` (lower-cased `host` or `host:port`) matches the pattern `entry`.
pub fn host_matches(entry: &str, authority: &str) -> bool {
    let entry = entry.to_ascii_lowercase();
    match entry.find(REGION) {
        None => entry == authority,
        Some(at) => {
            let (prefix, suffix) = (&entry[..at], &entry[at + REGION.len()..]);
            if suffix.contains(REGION) || prefix.contains(['{', '}']) || suffix.contains(['{', '}']) {
                return false;
            }
            // The token is a whole label: a dot (or the start) before it, a dot (or `:`/end) after.
            if !(prefix.is_empty() || prefix.ends_with('.'))
                || !(suffix.is_empty() || suffix.starts_with('.') || suffix.starts_with(':'))
            {
                return false;
            }
            authority.len() > prefix.len() + suffix.len()
                && authority.starts_with(prefix)
                && authority.ends_with(suffix)
                && region_label(&authority[prefix.len()..authority.len() - suffix.len()])
        }
    }
}

/// `url`'s `host[:port]` as an entry names it: the host lower-cased, the port only when the URL
/// spells one that is not the scheme's default.
fn authority(url: &Url) -> Option<String> {
    let host = url.host_str()?.to_ascii_lowercase();
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// The host rule alone: `https`, no user info, a host matching an entry of `hosts`.
pub fn host_allowed(url: &Url, hosts: &[String]) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && authority(url).is_some_and(|authority| hosts.iter().any(|entry| host_matches(entry, &authority)))
}

/// C16's whole rule for a `SigningCertURL`: the host rule, no query or fragment, and a path
/// `^/SimpleNotificationService-[A-Za-z0-9-]+\.pem$`.
pub fn cert_url(value: &str, hosts: &[String]) -> Option<Url> {
    let url = Url::parse(value).ok()?;
    let name = url
        .path()
        .strip_prefix("/SimpleNotificationService-")
        .and_then(|rest| rest.strip_suffix(".pem"))?;
    let shaped = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    (shaped && url.query().is_none() && url.fragment().is_none() && host_allowed(&url, hosts)).then_some(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Vec<String> {
        vec![
            "sns.{region}.amazonaws.com".to_owned(),
            "sns.{region}.amazonaws.com.cn".to_owned(),
        ]
    }

    #[test]
    fn region_token_is_one_region_label() {
        let hosts = defaults();
        for good in [
            "https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.us-gov-west-1.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.cn-north-1.amazonaws.com.cn/SimpleNotificationService-abc.pem",
            "https://SNS.EU-WEST-1.AMAZONAWS.COM/SimpleNotificationService-abc.pem",
        ] {
            assert!(cert_url(good, &hosts).is_some(), "{good}");
        }
        for bad in [
            "https://sns.eu.west.1.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns..amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.eu-west-1.evil.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.eu-west-1.amazonaws.com.evil.example/SimpleNotificationService-abc.pem",
            "https://sns.eu-west.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.e-west-1.amazonaws.com/SimpleNotificationService-abc.pem",
        ] {
            assert!(cert_url(bad, &hosts).is_none(), "{bad}");
        }
    }

    #[test]
    fn s3_bucket_host_refused() {
        let hosts = defaults();
        for bad in [
            "https://sns.s3.amazonaws.com/SimpleNotificationService-abc.pem",
            "https://sns.s3-us-west-2.amazonaws.com/SimpleNotificationService-abc.pem",
        ] {
            assert!(cert_url(bad, &hosts).is_none(), "{bad}");
        }
    }

    #[test]
    fn no_other_wildcard() {
        for entry in [
            "*.amazonaws.com",
            "sns.*.amazonaws.com",
            "sns.{region}{region}.amazonaws.com",
            "sns{region}.amazonaws.com",
            "{other}.example.com",
        ] {
            let hosts = vec![entry.to_owned()];
            assert!(
                cert_url(
                    "https://sns.eu-west-1.amazonaws.com/SimpleNotificationService-abc.pem",
                    &hosts
                )
                .is_none(),
                "{entry}"
            );
        }
        let literal = vec!["sns-fixture:8444".to_owned()];
        assert!(cert_url("https://sns-fixture:8444/SimpleNotificationService-x.pem", &literal).is_some());
        assert!(cert_url("https://other-fixture:8444/SimpleNotificationService-x.pem", &literal).is_none());
    }

    #[test]
    fn port_must_match() {
        let literal = vec!["sns-fixture:8444".to_owned()];
        assert!(cert_url("https://sns-fixture/SimpleNotificationService-x.pem", &literal).is_none());
        assert!(cert_url("https://sns-fixture:8445/SimpleNotificationService-x.pem", &literal).is_none());
        let regional = defaults();
        assert!(
            cert_url(
                "https://sns.eu-west-1.amazonaws.com:8443/SimpleNotificationService-x.pem",
                &regional
            )
            .is_none()
        );
        // The scheme's default port spelled out is the host alone.
        assert!(
            cert_url(
                "https://sns.eu-west-1.amazonaws.com:443/SimpleNotificationService-x.pem",
                &regional
            )
            .is_some()
        );
    }

    #[test]
    fn path_shape() {
        let hosts = defaults();
        let base = "https://sns.eu-west-1.amazonaws.com";
        for bad in [
            "/SimpleNotificationService-.pem",
            "/SimpleNotificationService-a_b.pem",
            "/SimpleNotificationService-abc.pem?x=1",
            "/SimpleNotificationService-abc.pem#f",
            "/other/SimpleNotificationService-abc.pem",
            "/SimpleNotificationService-abc.crt",
            "/SimpleNotificationService-abc.pem/",
        ] {
            assert!(cert_url(&format!("{base}{bad}"), &hosts).is_none(), "{bad}");
        }
        assert!(
            cert_url(
                "http://sns.eu-west-1.amazonaws.com/SimpleNotificationService-abc.pem",
                &hosts
            )
            .is_none()
        );
        assert!(
            cert_url(
                "https://user@sns.eu-west-1.amazonaws.com/SimpleNotificationService-abc.pem",
                &hosts
            )
            .is_none()
        );
    }
}
