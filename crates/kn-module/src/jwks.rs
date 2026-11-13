//! The JWKS source (kn-dev spec p4/10 C9), behind [`kn_jose::cache::JwksCache`]: it follows no
//! redirect, reads at most [`kn_jose::jwk::MAX_JWKS_BYTES`], has a 5 s deadline and sends
//! [`Jwks::Internal`]'s token only to that URL. The cache parses the set and keeps the old one on
//! a failure.

use std::time::Duration;

use kn_config::Secret;
use kn_jose::KeySource;
use kn_jose::cache::{FetchError, Fetched};
use kn_jose::jwk::{JWK_SET_MEDIA_TYPE, MAX_JWKS_BYTES};

use crate::config::{Jwks, ModuleConfig};

/// The fetch's deadline (C9): the connection, the head and the whole body.
pub const DEADLINE: Duration = Duration::from_secs(5);

/// Fetches the issuer's set (C9): no redirect, 64 KiB, 5 s.
pub struct Source {
    http: reqwest::Client,
    url: String,
    token: Option<Secret<String>>,
    deadline: Duration,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Source").field("url", &self.url).finish_non_exhaustive()
    }
}

impl Source {
    /// The source of `config.jwks`: `{issuer}/.well-known/jwks.json`, the override URL, or the
    /// internal route with its token.
    pub(crate) fn new(config: &ModuleConfig) -> Result<Self, FetchError> {
        let (url, token) = match &config.jwks {
            Jwks::Public => (
                format!("{}/.well-known/jwks.json", config.issuer.trim_end_matches('/')),
                None,
            ),
            Jwks::Url(url) => (url.clone(), None),
            Jwks::Internal { url, token } => (url.clone(), Some(token.clone())),
        };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .timeout(DEADLINE)
            .build()
            .map_err(|_| FetchError("the JWKS client cannot be built".into()))?;
        Ok(Self {
            http,
            url,
            token,
            deadline: DEADLINE,
        })
    }

    /// The URL the set is fetched from.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The same source with another deadline (tests).
    #[cfg(test)]
    pub(crate) fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }

    async fn fetch_once(&self) -> Result<Fetched, FetchError> {
        let mut request = self
            .http
            .get(&self.url)
            .header(http::header::ACCEPT, format!("{JWK_SET_MEDIA_TYPE}, application/json"));
        if let Some(token) = &self.token {
            let mut value = http::HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                .map_err(|_| FetchError("the internal token is not a header value".into()))?;
            value.set_sensitive(true);
            request = request.header(http::header::AUTHORIZATION, value);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| FetchError("the JWKS request failed".into()))?;
        let status = response.status();
        if !status.is_success() {
            return Err(FetchError(format!("the JWKS answer is {}", status.as_u16())));
        }
        let max_age = response
            .headers()
            .get_all(http::header::CACHE_CONTROL)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(max_age);
        if response
            .content_length()
            .is_some_and(|length| length > MAX_JWKS_BYTES as u64)
        {
            return Err(FetchError(format!("the JWKS answer is over {MAX_JWKS_BYTES} bytes")));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| FetchError("the JWKS answer failed".into()))?
        {
            if body.len() + chunk.len() > MAX_JWKS_BYTES {
                return Err(FetchError(format!("the JWKS answer is over {MAX_JWKS_BYTES} bytes")));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Fetched { body, max_age })
    }
}

impl KeySource for Source {
    async fn fetch(&self) -> Result<Fetched, FetchError> {
        tokio::time::timeout(self.deadline, self.fetch_once())
            .await
            .map_err(|_| FetchError("the JWKS fetch timed out".into()))?
    }
}

/// `max-age=<seconds>` of one `Cache-Control` value.
fn max_age(value: &str) -> Option<Duration> {
    value.split(',').find_map(|directive| {
        let (name, seconds) = directive.trim().split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| seconds.trim().trim_matches('"').parse().ok().map(Duration::from_secs))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::get;

    use super::*;
    use crate::config::Audience;

    type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

    async fn serve(seen: Seen) -> String {
        fn record(seen: &Seen, path: &str, headers: &HeaderMap) {
            let auth = headers
                .get(http::header::AUTHORIZATION)
                .map(|value| value.to_str().unwrap().to_owned());
            seen.lock().unwrap().push((path.to_owned(), auth));
        }
        let app = Router::new()
            .route(
                "/jwks",
                get({
                    let seen = seen.clone();
                    move |headers: HeaderMap| async move {
                        record(&seen, "/jwks", &headers);
                        ([(http::header::CACHE_CONTROL, "public, max-age=120")], r#"{"keys":[]}"#)
                    }
                }),
            )
            .route(
                "/redirect",
                get({
                    let seen = seen.clone();
                    move |headers: HeaderMap| async move {
                        record(&seen, "/redirect", &headers);
                        (StatusCode::FOUND, [(http::header::LOCATION, "/jwks")]).into_response()
                    }
                }),
            )
            .route("/big", get(|| async { vec![b' '; MAX_JWKS_BYTES + 1] }))
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    r#"{"keys":[]}"#
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{address}")
    }

    fn config(jwks: Jwks) -> ModuleConfig {
        let mut config = ModuleConfig::new("http://127.0.0.1/api/modules", Audience::Native("kn-notify".to_owned()));
        config.jwks = jwks;
        config
    }

    /// C9: a redirect is a failure and is not followed; a body over 64 KiB and a slow answer
    /// fail; `max-age` reaches the cache.
    #[tokio::test]
    async fn no_redirect_cap_and_deadline() {
        let seen = Seen::default();
        let base = serve(seen.clone()).await;

        let ok = Source::new(&config(Jwks::Url(format!("{base}/jwks")))).unwrap();
        let fetched = ok.fetch().await.unwrap();
        assert_eq!(fetched.body, br#"{"keys":[]}"#);
        assert_eq!(fetched.max_age, Some(Duration::from_secs(120)));

        let redirect = Source::new(&config(Jwks::Url(format!("{base}/redirect")))).unwrap();
        assert!(redirect.fetch().await.is_err());
        let paths: Vec<String> = seen.lock().unwrap().iter().map(|(path, _)| path.clone()).collect();
        assert_eq!(paths, ["/jwks", "/redirect"], "the redirect was followed");

        let big = Source::new(&config(Jwks::Url(format!("{base}/big")))).unwrap();
        assert!(big.fetch().await.unwrap_err().0.contains("over"));

        let slow = Source::new(&config(Jwks::Url(format!("{base}/slow"))))
            .unwrap()
            .with_deadline(Duration::from_millis(200));
        let started = std::time::Instant::now();
        assert!(slow.fetch().await.unwrap_err().0.contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(DEADLINE, Duration::from_secs(5));
    }

    /// C9: `Jwks::Internal`'s token goes only to its URL; the public set gets no token.
    #[tokio::test]
    async fn internal_token_only_to_its_url() {
        let seen = Seen::default();
        let base = serve(seen.clone()).await;

        let internal = Source::new(&config(Jwks::Internal {
            url: format!("{base}/jwks"),
            token: Secret::new("internal-token".to_owned()),
        }))
        .unwrap();
        assert!(!format!("{internal:?}").contains("internal-token"));
        internal.fetch().await.unwrap();

        let redirect = Source::new(&config(Jwks::Internal {
            url: format!("{base}/redirect"),
            token: Secret::new("internal-token".to_owned()),
        }))
        .unwrap();
        assert!(redirect.fetch().await.is_err());

        let mut public = config(Jwks::Public);
        public.issuer = format!("{base}/api/modules");
        let public = Source::new(&public).unwrap();
        assert_eq!(public.url(), format!("{base}/api/modules/.well-known/jwks.json"));
        let url = Source::new(&config(Jwks::Url(format!("{base}/jwks")))).unwrap();
        url.fetch().await.unwrap();

        let seen = seen.lock().unwrap().clone();
        assert_eq!(
            seen,
            [
                ("/jwks".to_owned(), Some("Bearer internal-token".to_owned())),
                ("/redirect".to_owned(), Some("Bearer internal-token".to_owned())),
                ("/jwks".to_owned(), None),
            ],
            "the token reached only its URL, and the redirect's target never"
        );
    }
}
