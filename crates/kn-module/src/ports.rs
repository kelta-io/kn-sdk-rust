//! Port operations (`POST /ports/{port}/{op}`, kn-dev spec p4/10 C15; spec p4/07 C7, C12,
//! Annex B). A provider answers as a sync action does: `output` or a business `error`.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use http::StatusCode;
use serde::Deserialize;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use uuid::Uuid;

use crate::actions::{ActionError, ErrorNames};
use crate::answer;
use crate::call::{Call, CallContext, CallMeta};
use crate::endpoint::{Endpoint, Incoming};

/// One call of a provided port's operation (kn-dev spec p4/10 C15).
#[derive(Clone, Debug)]
pub struct PortCall<I> {
    /// The call's id; also the `Idempotency-Key`.
    pub call_id: Uuid,
    /// The version the caller requires: at most the provided port's.
    pub version: i64,
    /// Who asked core for the call, from core's records (information only).
    pub caller: PortCaller,
    /// The caller's input. Sensitive: never log it.
    pub input: I,
}

/// Who asked core for a port call (kn-protocol `port-call.v1` `caller`, C15).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PortCaller {
    /// The calling module's id.
    pub module: String,
    /// `system`, `platform` or `tenant`.
    pub tier: String,
    /// The calling install's id; `None` for a system module.
    #[serde(default)]
    pub tenant_module: Option<Uuid>,
}

/// Why a port operation did not produce its output (kn-dev spec p4/10 C15).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortError {
    /// A business error of the provider's contract: `200 {"error": {name, cause}}`. `name`
    /// follows kn-protocol's `port-call.v1` `errorName` (`Notify.UnknownTemplate`) and is not the
    /// platform's (`States.`, `Flow.`, `Port.`, `Module.`); a bad name is the author's bug (`500`).
    Business {
        /// The error's dotted name.
        name: String,
        /// What went wrong, for the caller (at most 1000 characters). Sensitive.
        cause: Option<String>,
    },
    /// The provider cannot serve the call now: `503`.
    Unavailable,
}

impl PortError {
    /// A business error named `name`, with `cause`.
    pub fn business(name: impl Into<String>, cause: impl Into<String>) -> Self {
        Self::Business {
            name: name.into(),
            cause: Some(cause.into()),
        }
    }
}

impl crate::module::Builder {
    /// Registers the handler of the operation `op` of the provided port `port` (kn-dev spec
    /// p4/10 C15). `I` is read from the call's `input`; a body it does not describe, or a
    /// `version` above the provided port's, is `400`.
    #[must_use]
    pub fn port_op<I, O, F, Fut>(mut self, port: impl Into<String>, op: impl Into<String>, handler: F) -> Self
    where
        I: DeserializeOwned + Send + 'static,
        O: Serialize + Send + 'static,
        F: Fn(Call<PortCall<I>>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<O, PortError>> + Send + 'static,
    {
        let key = (port.into(), op.into());
        let port = key.0.clone();
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            let provided = incoming.state.declared.ports.get(&port).map(|(version, _)| *version);
            Box::pin(async move { port_call(incoming.ctx, &incoming.body, provided, &*handler).await })
        });
        match self.registry.ports.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let (port, op) = entry.key();
                self.problems
                    .push(format!("port operation `{port}/{op}` is registered twice"));
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(endpoint);
            }
        }
        self
    }
}

/// The members of a port call the SDK reads (kn-protocol `port-call.v1`), leniently (C3).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PortBody {
    call_id: Uuid,
    version: i64,
    #[serde(default)]
    input: Option<Value>,
    caller: PortCaller,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

/// `provided` is the provided port's version (`None`: the port is not declared, which `build()`
/// refuses, so a call never meets it).
async fn port_call<I, O, F, Fut>(ctx: Arc<CallContext>, body: &[u8], provided: Option<i64>, handler: &F) -> Response
where
    I: DeserializeOwned,
    O: Serialize,
    F: Fn(Call<PortCall<I>>) -> Fut,
    Fut: Future<Output = Result<O, PortError>>,
{
    let Ok(parsed) = serde_json::from_slice::<PortBody>(body) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    if provided.is_none_or(|provided| parsed.version > provided) {
        return answer::empty(StatusCode::BAD_REQUEST);
    }
    let input = parsed.input.unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    let Ok(input) = serde_json::from_value::<I>(input) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let call = PortCall {
        call_id: parsed.call_id,
        version: parsed.version,
        caller: parsed.caller,
        input,
    };
    let meta = CallMeta {
        timeout: parsed.timeout_ms.map(Duration::from_millis),
        ..CallMeta::default()
    };
    match handler(Call::new(ctx, meta, call)).await {
        Ok(output) => crate::actions::output_answer(&output),
        Err(PortError::Unavailable) => crate::actions::error_answer(ActionError::Unavailable, ErrorNames::Port),
        Err(PortError::Business { name, cause }) => {
            crate::actions::business_answer(&name, cause.as_deref(), ErrorNames::Port)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::actions::test_support::{install_context, json};

    fn body(version: i64) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "callId": "82f73fe9-d545-5073-bf96-544fe4748ae7",
            "port": "acc-crm.lookup",
            "version": version,
            "op": "find",
            "input": {"email": "ada@example.com"},
            "caller": {"module": "acc-shop", "tier": "tenant", "tenantModule": "0193f5a2-7000-7000-8000-000000000a01"},
            "timeoutMs": 10000,
            "future": {}
        }))
        .unwrap()
    }

    /// C15: `output`, a business `error` (port names), unavailable, and a bad name.
    #[tokio::test]
    async fn answer_shapes() {
        let ok = port_call(install_context(), &body(1), Some(1), &|call: Call<PortCall<Value>>| {
            let email = call.body().input["email"].clone();
            let module = call.body().caller.module.clone();
            async move { Ok::<_, PortError>(json!({"email": email, "by": module})) }
        })
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            json(ok).await,
            json!({"output": {"email": "ada@example.com", "by": "acc-shop"}})
        );

        let business = port_call(
            install_context(),
            &body(1),
            Some(1),
            &|_call: Call<PortCall<Value>>| async { Err::<Value, _>(PortError::business("Crm.NotFound", "no match")) },
        )
        .await;
        assert_eq!(business.status(), StatusCode::OK);
        assert_eq!(
            json(business).await,
            json!({"error": {"name": "Crm.NotFound", "cause": "no match"}})
        );

        let unavailable = port_call(
            install_context(),
            &body(1),
            Some(1),
            &|_call: Call<PortCall<Value>>| async { Err::<Value, _>(PortError::Unavailable) },
        )
        .await;
        assert_eq!(unavailable.status(), StatusCode::SERVICE_UNAVAILABLE);

        for name in ["Port.Unavailable", "NotFound", "crm.NotFound"] {
            let name = name.to_owned();
            let bad = port_call(install_context(), &body(1), Some(1), &move |_call: Call<
                PortCall<Value>,
            >| {
                let name = name.clone();
                async move { Err::<Value, _>(PortError::Business { name, cause: None }) }
            })
            .await;
            assert_eq!(bad.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    /// C15: a caller requiring a later version than the provided one is `400`, and no handler
    /// runs; an earlier one is served.
    #[tokio::test]
    async fn a_newer_version_than_provided_is_400() {
        let handler = |_call: Call<PortCall<Value>>| async { Ok::<_, PortError>(json!({})) };
        assert_eq!(
            port_call(install_context(), &body(3), Some(2), &handler).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            port_call(install_context(), &body(1), Some(2), &handler).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            port_call(install_context(), &body(2), Some(2), &handler).await.status(),
            StatusCode::OK
        );
    }
}
