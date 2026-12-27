//! The audit port client (kn-dev spec p10/19 R16): a module install records one audit row of an
//! audit type it owns through core's port `kn-core.audit`, operation `record`.
//!
//! The input has no actor, tenant or client member: core takes them from the verified call (the
//! install's principal), so a module cannot name another actor ([`AuditRecord`] has no such field and
//! the wire object is built from it alone). The module declares the port in its manifest `requires`
//! (`kn-core.audit`, version 1); without it core refuses `403 CAPABILITY_NOT_DECLARED`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::client::{ClientError, PlatformClient, PortOutcome};

/// The port's name.
pub const PORT: &str = "kn-core.audit";
/// The operation that records a row.
pub const RECORD: &str = "record";
/// The operation that defines the module's own audit type.
pub const DEFINE: &str = "define";

/// An audit type this module owns: `custom.<segment>`, its `detailsSchema` (a draft 2020-12 subset) and a severity.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditTypeDefinition {
    /// The type's name, `custom.<segment>(.<segment>)*`.
    pub event_type: String,
    /// What `details` must look like; `{"type":"object"}` when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details_schema: Option<Value>,
    /// `info` (default) or `warning`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// What the type records.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// What an audit row is about (`target`): a type, an id and an optional label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditTarget {
    /// The target's type (`^[a-z][a-z0-9-]*$`).
    #[serde(rename = "type")]
    pub target_type: String,
    /// Its id.
    pub id: String,
    /// A label (personal data: the entry may mark it for redaction).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// One audit row to record: an owned `eventType` (defined with `define`), an optional target and the `details` the type's
/// schema describes.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    /// An `event-types` entry of the tenant, `audit: true`, owned by this module.
    pub event_type: String,
    /// What the row is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<AuditTarget>,
    /// The details, at most 8 KiB.
    pub details: Value,
}

/// The stored row, as core answers.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditReceipt {
    /// The row's id.
    pub id: Uuid,
    /// When it was recorded (RFC 3339).
    pub occurred_at: String,
    /// The stored type name.
    pub event_type: String,
}

impl PlatformClient<'_> {
    /// Records `record` (spec p10/19 R16): `POST /api/port-calls` with port `kn-core.audit`,
    /// operation `record`. The actor is the call's: the install's principal.
    ///
    /// # Errors
    /// [`ClientError`]: `400` for details that do not validate, `403 CAPABILITY_NOT_DECLARED` for a
    /// module that does not require the port, `503` for a closed audit lane.
    pub async fn record_audit(&self, record: &AuditRecord) -> Result<AuditReceipt, ClientError> {
        let result = self.port_call(PORT, RECORD, record).await?;
        match result.outcome {
            PortOutcome::Output(output) => serde_json::from_value(Value::Object(output))
                .map_err(|_| ClientError::Answer("the audit receipt is not an id and a time".into())),
            PortOutcome::Error { name, .. } => Err(ClientError::Answer(format!("the audit port answered {name}"))),
        }
    }

    /// Defines (or re-states) an audit type of this module: `define` on `kn-core.audit`. A name another
    /// module or the tenant holds is `409`; the schema of a type with rows is kept.
    ///
    /// # Errors
    /// [`ClientError`] as [`PlatformClient::record_audit`].
    pub async fn define_audit_type(&self, definition: &AuditTypeDefinition) -> Result<String, ClientError> {
        let result = self.port_call(PORT, DEFINE, definition).await?;
        match result.outcome {
            PortOutcome::Output(output) => output
                .get("eventType")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| ClientError::Answer("the definition answer names no type".into())),
            PortOutcome::Error { name, .. } => Err(ClientError::Answer(format!("the audit port answered {name}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::sync::Arc;
    use std::time::Duration;

    use kn_config::Secret;
    use serde_json::{Value, json};

    use super::*;
    use crate::testing::{DEFAULT_TENANT_SLUG, PortAnswer, TestPlatform};

    /// R16: `record` is one `kn-core.audit` port call whose input holds the type, the target and the
    /// details and nothing that names an actor, a tenant or a client; the call is made with the
    /// call's own token, so core takes the actor from it. A refusal is the client's error.
    #[tokio::test]
    async fn record_port_uses_the_call_actor() {
        let platform = TestPlatform::start("https://module.test").await;
        let mut config = platform.module_config();
        config.api_timeout = Duration::from_secs(5);
        let Value::Object(claims) = json!({"tenant_slug": DEFAULT_TENANT_SLUG}) else {
            unreachable!()
        };
        let token = platform.issue_token("test");
        let context = Arc::new(crate::call::CallContext {
            install_id: None,
            tenant_id: None,
            tenant_slug: Some(DEFAULT_TENANT_SLUG.to_owned()),
            idempotency_key: Some("key-1".to_owned()),
            traceparent: None,
            access_token: Some(Secret::new(token.clone())),
            principal_token: None,
            assertion: Secret::new(String::new()),
            received: std::time::Instant::now(),
            api: Arc::new(crate::client::Api::new(&config).unwrap()),
            verified: kn_jose::verify::VerifiedCall {
                kid: "k".into(),
                claims,
            },
        });
        let call = crate::call::Call::new(context, crate::call::CallMeta::default(), ());
        let client = call.platform().unwrap();

        let id = Uuid::now_v7();
        let mut output = serde_json::Map::new();
        output.insert("id".into(), json!(id));
        output.insert("occurredAt".into(), json!("2026-12-16T10:00:00Z"));
        output.insert("eventType".into(), json!("custom.kn-billing.invoice-paid"));
        platform.set_port_answer(PORT, RECORD, PortAnswer::Output(output));
        let receipt = client
            .record_audit(&AuditRecord {
                event_type: "kn-billing.invoice-paid".into(),
                target: Some(AuditTarget {
                    target_type: "invoice".into(),
                    id: "inv-1".into(),
                    name: None,
                }),
                details: json!({"amount": 12}),
            })
            .await
            .unwrap();
        assert_eq!(receipt.id, id);

        let calls = platform.port_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            (calls[0]["port"].as_str(), calls[0]["op"].as_str()),
            (Some(PORT), Some(RECORD))
        );
        let input = calls[0]["input"].as_object().unwrap();
        let mut members: Vec<&str> = input.keys().map(String::as_str).collect();
        members.sort_unstable();
        assert_eq!(
            members,
            ["details", "eventType", "target"],
            "no actor, tenant or client member"
        );
        // The call carried the call's own token, the only thing that names the actor.
        assert!(platform.issued_tokens().iter().any(|t| t.token == token));

        // A business error of the port is the client's error, not a receipt.
        platform.set_port_answer(
            PORT,
            RECORD,
            PortAnswer::Error {
                name: "Audit.Invalid".into(),
                cause: None,
            },
        );
        let refused = client
            .record_audit(&AuditRecord {
                event_type: "kn-billing.invoice-paid".into(),
                target: None,
                details: json!({}),
            })
            .await;
        assert!(refused.is_err());
    }
}
