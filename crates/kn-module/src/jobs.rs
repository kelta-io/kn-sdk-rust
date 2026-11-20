//! Jobs (`POST /jobs/{key}`, kn-dev spec p4/10 C13; spec p4/04 C17). A job has no async form.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::response::Response;
use http::StatusCode;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::answer;
use crate::call::{Call, CallContext, CallMeta};
use crate::endpoint::{Endpoint, Incoming};

/// Why a job run did not produce its output (kn-dev spec p4/10 C13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobError {
    /// Transient: `503`, and the job type's retry decides.
    Transient,
    /// The run failed: `422` with a JSON:API error document whose first error's `code` is `code`
    /// (`^[A-Z][A-Z0-9_]*$`; another code is the author's bug, `500`). Not retried.
    Failed {
        /// The failure's code, recorded on the run.
        code: String,
    },
}

impl crate::module::Builder {
    /// Registers the handler of the job `key` (kn-dev spec p4/10 C13). `P` is read from the
    /// call's `parameters`; a body it does not describe is `400`.
    #[must_use]
    pub fn job<P, O, F, Fut>(mut self, key: impl Into<String>, handler: F) -> Self
    where
        P: DeserializeOwned + Send + 'static,
        O: Serialize + Send + 'static,
        F: Fn(Call<P>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<O, JobError>> + Send + 'static,
    {
        let key = key.into();
        let handler = Arc::new(handler);
        let endpoint: Endpoint = Arc::new(move |incoming: Incoming| {
            let handler = handler.clone();
            Box::pin(async move { job_call(incoming.ctx, &incoming.body, &*handler).await })
        });
        match self.registry.jobs.entry(key) {
            std::collections::btree_map::Entry::Occupied(entry) => {
                let key = entry.key();
                self.problems.push(format!("job `{key}` is registered twice"));
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(endpoint);
            }
        }
        self
    }
}

/// The members of a job call the SDK reads (kn-protocol `job-call.v1`), leniently (C3).
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct JobBody {
    #[serde(default)]
    run_id: Option<Uuid>,
    #[serde(default)]
    parameters: Option<Value>,
    #[serde(default)]
    settings: Option<Map<String, Value>>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

async fn job_call<P, O, F, Fut>(ctx: Arc<CallContext>, body: &[u8], handler: &F) -> Response
where
    P: DeserializeOwned,
    O: Serialize,
    F: Fn(Call<P>) -> Fut,
    Fut: Future<Output = Result<O, JobError>>,
{
    let Ok(parsed) = serde_json::from_slice::<JobBody>(body) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let parameters = parsed.parameters.unwrap_or_else(|| Value::Object(Map::new()));
    let Ok(parameters) = serde_json::from_value::<P>(parameters) else {
        return answer::empty(StatusCode::BAD_REQUEST);
    };
    let meta = CallMeta {
        settings: parsed.settings.unwrap_or_default(),
        timeout: parsed.timeout_ms.map(Duration::from_millis),
        run_id: parsed.run_id,
        visit_id: None,
        ..CallMeta::default()
    };
    match handler(Call::new(ctx, meta, parameters)).await {
        Ok(output) => crate::actions::output_answer(&output),
        Err(JobError::Transient) => answer::retry_later(),
        Err(JobError::Failed { code }) if is_code(&code) => {
            answer::error_document(StatusCode::UNPROCESSABLE_ENTITY, &code, "The job handler failed.")
        }
        Err(JobError::Failed { .. }) => answer::author_bug("job failure code", &"the code is not ^[A-Z][A-Z0-9_]*$"),
    }
}

/// `^[A-Z][A-Z0-9_]*$`.
fn is_code(code: &str) -> bool {
    let mut chars = code.chars();
    chars.next().is_some_and(|c| c.is_ascii_uppercase())
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use serde_json::json;

    use super::*;
    use crate::actions::test_support::{install_context, json};

    fn body() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "runId": "0193f5a2-7000-7000-8000-0000000000aa",
            "job": "nightly-sync",
            "dueAt": "2026-11-12T03:00:00Z",
            "attempt": 1,
            "parameters": {"limit": 3},
            "settings": {"region": "eu"},
            "timeoutMs": 30000,
            "newMember": 1,
        }))
        .unwrap()
    }

    /// C13: output `200`, transient `503`, failed `422` with its code, a bad code `500`.
    #[tokio::test]
    async fn answer_mapping() {
        let ok = job_call(install_context(), &body(), &|call: Call<Value>| {
            let limit = call.body()["limit"].clone();
            let run = call.run_id().map(|id| id.to_string());
            async move { Ok::<_, JobError>(json!({"limit": limit, "run": run})) }
        })
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(
            json(ok).await,
            json!({"output": {"limit": 3, "run": "0193f5a2-7000-7000-8000-0000000000aa"}})
        );

        let transient = job_call(install_context(), &body(), &|_call: Call<Value>| async {
            Err::<Value, _>(JobError::Transient)
        })
        .await;
        assert_eq!(transient.status(), StatusCode::SERVICE_UNAVAILABLE);

        let failed = job_call(install_context(), &body(), &|_call: Call<Value>| async {
            Err::<Value, _>(JobError::Failed {
                code: "UPSTREAM_GONE".into(),
            })
        })
        .await;
        assert_eq!(failed.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            failed.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "application/vnd.api+json"
        );
        assert_eq!(json(failed).await["errors"][0]["code"], "UPSTREAM_GONE");

        for code in ["upstream", "", "9LIVES", "BAD-CODE"] {
            let code = code.to_owned();
            let bad = job_call(install_context(), &body(), &move |_call: Call<Value>| {
                let code = code.clone();
                async move { Err::<Value, _>(JobError::Failed { code }) }
            })
            .await;
            assert_eq!(bad.status(), StatusCode::INTERNAL_SERVER_ERROR);
        }

        let not_object = job_call(install_context(), &body(), &|_call: Call<Value>| async {
            Ok::<_, JobError>(json!([1]))
        })
        .await;
        assert_eq!(not_object.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            job_call(install_context(), b"{", &|_call: Call<Value>| async {
                Ok::<_, JobError>(json!({}))
            })
            .await
            .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
