//! The client of core's `GET /internal/settings/layers` (kn-protocol
//! `openapi/internal/settings.yaml`).

use std::time::Duration;

use futures::FutureExt as _;
use futures::future::BoxFuture;
use kn_config::Secret;
use kn_db::TenantId;
use url::Url;

use crate::model::{Layers, TenantLayer};
use crate::source::{LayerSource, SettingsError};

/// The path of the internal layers endpoint.
pub const LAYERS_PATH: &str = "/internal/settings/layers";

/// Loads layers from core over HTTP, authenticated with `KN_INTERNAL_TOKEN` (spec p1/04 Q6).
/// A process asks only for the key prefixes it reads.
#[derive(Clone, Debug)]
pub struct HttpLayers {
    client: reqwest::Client,
    url: Url,
    token: Secret<String>,
    prefixes: Vec<String>,
}

impl HttpLayers {
    /// A client of the core at `core_url` (bootstrap `KN_CORE_URL`), for keys under `prefixes`.
    /// Every request is bounded by `timeout` (agent guide rule 8).
    pub fn new(
        core_url: &Url,
        token: Secret<String>,
        prefixes: Vec<String>,
        timeout: Duration,
    ) -> Result<Self, SettingsError> {
        let url = core_url.join(LAYERS_PATH).map_err(SettingsError::source)?;
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(SettingsError::source)?;
        Ok(Self {
            client,
            url,
            token,
            prefixes,
        })
    }

    async fn fetch(&self, tenant: Option<TenantId>) -> Result<Layers, SettingsError> {
        let mut url = self.url.clone();
        {
            let mut query = url.query_pairs_mut();
            for prefix in &self.prefixes {
                query.append_pair("prefix", prefix);
            }
            if let Some(tenant) = tenant {
                query.append_pair("tenantId", &tenant.to_string());
            }
        }
        let response = self
            .client
            .get(url)
            .header("authorization", format!("Bearer {}", self.token.expose()))
            .send()
            .await
            .map_err(SettingsError::source)?;
        let status = response.status();
        if !status.is_success() {
            return Err(SettingsError::Source(format!("{LAYERS_PATH} answered {status}")));
        }
        let body = response.bytes().await.map_err(SettingsError::source)?;
        serde_json::from_slice(&body).map_err(SettingsError::source)
    }
}

impl LayerSource for HttpLayers {
    fn platform(&self) -> BoxFuture<'_, Result<Layers, SettingsError>> {
        self.fetch(None).boxed()
    }

    fn tenant(&self, tenant: TenantId) -> BoxFuture<'_, Result<TenantLayer, SettingsError>> {
        async move {
            let layers = self.fetch(Some(tenant)).await?;
            layers
                .tenant
                .filter(|t| t.tenant_id == tenant.as_uuid())
                .ok_or_else(|| SettingsError::Source(format!("{LAYERS_PATH} answered no layer for the tenant")))
        }
        .boxed()
    }
}
