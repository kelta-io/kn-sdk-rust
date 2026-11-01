//! Authentication of internal calls between kn processes (spec p1/04 Q6): one shared secret,
//! `KN_INTERNAL_TOKEN`, sent as `Authorization: Bearer <token>`. Service-principal tokens
//! replace it in Phase 4. An `/internal/**` handler checks it before it reads anything else.

use http::HeaderMap;
use http::header::AUTHORIZATION;
use kn_config::Secret;

/// Whether `headers` carry `Authorization: Bearer <token>`. The comparison takes the same time
/// whatever the bytes are, so a caller cannot learn the token byte by byte.
pub fn is_internal_caller(headers: &HeaderMap, token: &Secret<String>) -> bool {
    let Some(presented) = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    let (a, b) = (presented.as_bytes(), token.expose().as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0_u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, value.parse().unwrap());
        headers
    }

    #[test]
    fn only_the_exact_bearer_token_passes() {
        let token = Secret::new("internal-token-0123456789abcdefghij".to_owned());
        assert!(is_internal_caller(
            &headers("Bearer internal-token-0123456789abcdefghij"),
            &token
        ));
        for wrong in [
            "Bearer internal-token-0123456789abcdefghiJ",
            "Bearer internal-token-0123456789abcdefghij ",
            "bearer internal-token-0123456789abcdefghij",
            "internal-token-0123456789abcdefghij",
            "Bearer ",
        ] {
            assert!(!is_internal_caller(&headers(wrong), &token), "{wrong}");
        }
        assert!(!is_internal_caller(&HeaderMap::new(), &token));
    }
}
