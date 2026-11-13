//! The stub the platform must refuse: it implements the world `kn:extension/write` and opens a
//! TCP socket, so the component imports `wasi:sockets` (kn-dev spec p4/11 → The conformance
//! stub). The check refuses it with `WASM_IMPORT_NOT_ALLOWED` before it can run; nothing else is
//! wrong with it.

use std::net::TcpStream;

use kn_extension::{Extension, Problem, SaveVerdict, Write};

struct Net;

impl Extension for Net {
    /// Connects to the discard port of the local host and rejects with what happened.
    fn before_save(_: &Write) -> SaveVerdict {
        SaveVerdict::reject(Problem::new(match TcpStream::connect(("127.0.0.1", 9)) {
            Ok(_) => "connected".to_owned(),
            Err(error) => format!("{:?}", error.kind()),
        }))
    }
}

#[allow(unsafe_code, reason = "the world's exported functions are `unsafe extern \"C\"`")]
mod export {
    kn_extension::export!(super::Net);
}
