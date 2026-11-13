//! The `ws` route's opening handshake (kn-dev spec p4/10 C30 `route.ws-handshake`, RFC 6455 §4).
//!
//! The kit writes the signed upgrade request on a plain TCP connection and reads the answer's
//! head only: the status and the headers it checks. No frame is sent.

use std::time::Duration;

use base64::Engine;
use http::StatusCode;
use kn_module::testing::Prepared;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long the handshake may take (C27's call deadline).
const DEADLINE: Duration = Duration::from_secs(30);
/// The largest answer head the kit reads.
const MAX_HEAD: usize = 16 * 1024;
/// RFC 6455's key suffix.
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// An answer's head.
#[derive(Debug)]
pub(crate) struct Head {
    pub(crate) status: StatusCode,
    headers: Vec<(String, String)>,
}

impl Head {
    /// The header `name`'s value (lower-case name).
    pub(crate) fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
    }
}

/// `Sec-WebSocket-Accept` for `key` (RFC 6455 §4.2.2).
pub(crate) fn accept(key: &str) -> String {
    let digest = aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{GUID}").as_bytes(),
    );
    base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
}

/// Sends `prepared` to `base` (an `http://` URL) and reads the answer's head.
pub(crate) async fn handshake(base: &str, prepared: &Prepared) -> Result<Head, String> {
    tokio::time::timeout(DEADLINE, exchange(base, prepared))
        .await
        .map_err(|_| "no answer within 30 s".to_owned())?
}

async fn exchange(base: &str, prepared: &Prepared) -> Result<Head, String> {
    let url = url::Url::parse(base).map_err(|_| "the target is no URL".to_owned())?;
    if url.scheme() != "http" {
        return Err("the socket check needs an http:// target".to_owned());
    }
    let host = url.host_str().ok_or_else(|| "the target has no host".to_owned())?;
    let port = url.port_or_known_default().unwrap_or(80);
    let path = format!("{}{}", url.path().trim_end_matches('/'), prepared.path_and_query());
    let mut stream = tokio::net::TcpStream::connect((host, port))
        .await
        .map_err(|_| "the target does not connect".to_owned())?;
    let mut request = format!("{} {path} HTTP/1.1\r\nhost: {host}:{port}\r\n", prepared.method);
    for (name, value) in &prepared.headers {
        let value = value.to_str().map_err(|_| "a header is not text".to_owned())?;
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("content-length: {}\r\n\r\n", prepared.body.len()));
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| "the request was not written".to_owned())?;
    stream
        .write_all(&prepared.body)
        .await
        .map_err(|_| "the request was not written".to_owned())?;
    let mut head = Vec::new();
    let mut buffer = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if head.len() > MAX_HEAD {
            return Err("an answer head over 16 KiB".to_owned());
        }
        let read = stream
            .read(&mut buffer)
            .await
            .map_err(|_| "the answer was not read".to_owned())?;
        if read == 0 {
            break;
        }
        head.extend_from_slice(&buffer[..read]);
    }
    parse(&head)
}

fn parse(head: &[u8]) -> Result<Head, String> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or_else(|| "the answer has no status line".to_owned())?;
    let headers = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    Ok(Head { status, headers })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// RFC 6455 §1.3's example.
    #[test]
    fn accept_is_rfc_6455s() {
        assert_eq!(accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let head = parse(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: x\r\n\r\n")
            .unwrap();
        assert_eq!(head.status, StatusCode::SWITCHING_PROTOCOLS);
        assert_eq!(head.header("sec-websocket-accept").as_deref(), Some("x"));
    }
}
