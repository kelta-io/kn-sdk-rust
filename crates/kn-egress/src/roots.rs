//! The TLS trust: the webpki roots plus the optional extra CA file `KN_TLS_EXTRA_CA_FILE` (spec
//! p3/05 C14, C18), read once at startup (rule 6). No setting skips verification.

use std::path::Path;
use std::sync::Arc;

use kn_config::VarSpec;
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

/// The bootstrap variable of the extra CA file, for a service's `kn_config::ServiceVars`
/// (kn-core's and kn-notify's).
pub const EXTRA_CA_VAR: VarSpec = VarSpec {
    name: "KN_TLS_EXTRA_CA_FILE",
    required: false,
    secret: false,
    default: None,
    format: "path of a PEM file of CA certificates trusted besides the webpki roots (test stacks)",
};

/// A refused extra CA file. Names the path, never the file's content.
#[derive(Debug, thiserror::Error)]
pub enum RootsError {
    /// The file could not be read.
    #[error("KN_TLS_EXTRA_CA_FILE {path}: cannot be read")]
    Read {
        /// The configured path.
        path: String,
    },
    /// No certificate, or one that is not a CA certificate rustls accepts.
    #[error("KN_TLS_EXTRA_CA_FILE {path}: no usable CA certificate")]
    Invalid {
        /// The configured path.
        path: String,
    },
}

/// The roots every verified outbound TLS session of a process trusts.
#[derive(Debug, Clone)]
pub struct Roots {
    store: Arc<RootCertStore>,
    extra: Vec<CertificateDer<'static>>,
}

impl Roots {
    /// The webpki roots only.
    pub fn webpki() -> Self {
        Self {
            store: Arc::new(webpki_store()),
            extra: Vec::new(),
        }
    }

    /// The webpki roots plus every certificate of `path` (PEM), when set.
    pub fn from_file(path: Option<&Path>) -> Result<Self, RootsError> {
        let Some(path) = path else { return Ok(Self::webpki()) };
        let shown = path.display().to_string();
        let pem = std::fs::read(path).map_err(|_| RootsError::Read { path: shown.clone() })?;
        Self::parse(&pem).ok_or(RootsError::Invalid { path: shown })
    }

    /// The webpki roots plus every certificate of `pem` (tests; a service reads the file).
    pub fn with_extra_pem(pem: &[u8]) -> Result<Self, RootsError> {
        Self::parse(pem).ok_or(RootsError::Invalid {
            path: "<inline>".to_owned(),
        })
    }

    fn parse(pem: &[u8]) -> Option<Self> {
        let extra: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem).collect::<Result<_, _>>().ok()?;
        let mut store = webpki_store();
        let (added, _) = store.add_parsable_certificates(extra.iter().cloned());
        (!extra.is_empty() && added == extra.len()).then(|| Self {
            store: Arc::new(store),
            extra,
        })
    }

    /// The root store, for a rustls client config.
    pub fn store(&self) -> Arc<RootCertStore> {
        Arc::clone(&self.store)
    }

    /// The extra certificates (DER), for a TLS stack that takes its own roots (kn-notify's SMTP
    /// client adds them to the webpki roots it already has).
    pub fn extra(&self) -> &[CertificateDer<'static>] {
        &self.extra
    }

    /// A rustls client config: these roots, no client certificate, the aws-lc-rs provider.
    pub fn client_config(&self) -> Result<rustls::ClientConfig, rustls::Error> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(self.store())
            .with_no_client_auth())
    }
}

fn webpki_store() -> RootCertStore {
    RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    }
}
