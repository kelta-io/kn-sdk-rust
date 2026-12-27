//! The connector kit (kn-dev spec p10/16 R37): the checks `connector.*`, for a version that
//! provides the port `<module-id>.connector` (R4). Each sends the port's operation `call` an
//! envelope `{operation, input, idempotencyKey, requestId, timeoutMs}` as the platform does
//! (kn-protocol `schemas/ports/connector.v1`), with the inputs of the fixtures' `connector`
//! member. A check without the fixture it needs is skipped, never passed.
//!
//! Details name statuses, check ids and fixed phrases only: never an answer's body or a secret.

use std::time::{Duration, Instant};

use http::StatusCode;
use kn_module::testing::CallOptions;
use serde_json::{Map, Value, json};
use uuid::Uuid;

use super::{Runner, Verdict, errored, failed, passed, said, skipped, status_of};
use crate::fixtures::ConnectorFixture;

/// R16's error names: what a module may answer through the port (`connector.v1` `errorName`).
const ERROR_NAMES: [&str; 8] = [
    "Connector.InputInvalid",
    "Connector.IdempotencyConflict",
    "Connector.Rejected",
    "Connector.ServerError",
    "Connector.RateLimited",
    "Connector.Timeout",
    "Connector.Unavailable",
    "Connector.CredentialUnavailable",
];

/// The `timeoutMs` the timeout check sends.
const SHORT_TIMEOUT_MS: u64 = 1000;
/// How much later than `timeoutMs` an answer may come (the platform's own timer is outside it).
const GRACE: Duration = Duration::from_millis(500);

/// What a `call` answered.
enum Said {
    /// `{"output": {status, output?, externalReference?}}`.
    Output(Value),
    /// `{"error": {name, cause?}}`: the name (the cause is never read into a detail).
    Error(String),
    /// Anything else, with why.
    Wrong(String),
}

impl Runner {
    /// The port and its version, and the fixtures, when the version provides a connector port.
    fn connector_port(&self) -> Result<(String, i64, ConnectorFixture), Verdict> {
        let Some(port) = self
            .declared
            .ports
            .iter()
            .find(|p| p.port.ends_with(".connector") && p.ops.iter().any(|op| op == "call"))
        else {
            return Err(skipped("the version provides no connector port"));
        };
        let Some(fixture) = self.fixtures.connector() else {
            return Err(skipped("the fixtures have no connector member"));
        };
        Ok((port.port.clone(), port.version, fixture))
    }

    fn envelope(operation: &str, input: &Map<String, Value>, key: &str, timeout_ms: u64) -> Value {
        json!({
            "operation": operation,
            "input": input,
            "idempotencyKey": key,
            "requestId": Uuid::new_v4(),
            "timeoutMs": timeout_ms,
        })
    }

    /// Sends `input` to the port operation `op` with `timeout_ms` as the call's `timeoutMs`.
    async fn connector_send(
        &self,
        port: &str,
        version: i64,
        op: &str,
        input: Value,
        timeout_ms: u64,
    ) -> (Said, Duration) {
        let options = CallOptions {
            port_version: Some(version),
            timeout_ms: Some(timeout_ms),
            ..self.options()
        };
        let call = self.platform.port_call(port, op, input, &options);
        let started = Instant::now();
        let (answer, _) = self.send(&call).await;
        let elapsed = started.elapsed();
        let said = match &answer {
            Ok(answer) if answer.status == StatusCode::OK => match answer.json() {
                Some(body) => match super::output_or_error(&body) {
                    Some(true) => Said::Output(body["output"].clone()),
                    Some(false) => Said::Error(body["error"]["name"].as_str().unwrap_or_default().to_owned()),
                    None => Said::Wrong("neither exactly an output object nor a valid error".to_owned()),
                },
                None => Said::Wrong("the answer is not JSON".to_owned()),
            },
            other => Said::Wrong(format!("answered {}", said(other))),
        };
        (said, elapsed)
    }

    fn key() -> String {
        format!("conformance-{}", Uuid::new_v4())
    }

    /// `connector.envelope-validated`: an envelope without its idempotency key, one with a
    /// request id that is no UUID, and one with a non-object input are each an error answer, never
    /// an output (the module "validates the envelope", R37).
    pub(super) async fn connector_envelope(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        let good = Self::envelope(&fixture.operation, &fixture.input, &Self::key(), 10_000);
        let mut without_key = good.clone();
        without_key.as_object_mut().map(|o| o.remove("idempotencyKey"));
        let mut bad_request = good.clone();
        bad_request["requestId"] = json!("not-a-uuid");
        let mut bad_input = good;
        bad_input["input"] = json!("text");
        let mut wrong = Vec::new();
        for (what, envelope) in [
            ("no idempotency key", without_key),
            ("a request id that is no UUID", bad_request),
            ("an input that is no object", bad_input),
        ] {
            match self.connector_send(&port, version, "call", envelope, 10_000).await.0 {
                Said::Error(_) => {}
                Said::Output(_) => wrong.push(format!("{what} was answered with an output")),
                Said::Wrong(why) => wrong.push(format!("{what}: {why}")),
            }
        }
        if wrong.is_empty() {
            passed()
        } else {
            failed(wrong.join("; "))
        }
    }

    /// `connector.idempotent-replay`: the same key and input twice answer the same, and the
    /// vendor effect (the fixtures' `effectsOperation`) happened once.
    pub(super) async fn connector_replay(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        let Some(effects) = fixture.effects_operation.clone() else {
            return skipped("the fixtures name no effectsOperation to count the vendor effects");
        };
        let key = Self::key();
        let envelope = Self::envelope(&fixture.operation, &fixture.input, &key, 10_000);
        let (first, _) = self
            .connector_send(&port, version, "call", envelope.clone(), 10_000)
            .await;
        let (again, _) = self.connector_send(&port, version, "call", envelope, 10_000).await;
        let (Said::Output(first), Said::Output(again)) = (&first, &again) else {
            return failed("the call and its repeat were not both answered with an output");
        };
        if first != again {
            return failed("the repeat got another answer");
        }
        let counted = self
            .connector_send(&port, version, &effects, json!({"idempotencyKey": key}), 10_000)
            .await
            .0;
        match counted {
            Said::Output(output) => match output.get("count").and_then(Value::as_u64) {
                Some(1) => passed(),
                Some(n) => failed(format!("the vendor effect happened {n} times")),
                None => failed("the effects operation did not answer a count"),
            },
            _ => errored("the effects operation did not answer an output"),
        }
    }

    /// `connector.key-conflict`: another input under a used key is `Connector.IdempotencyConflict`.
    pub(super) async fn connector_conflict(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        if fixture.conflict_input.is_empty() || fixture.conflict_input == fixture.input {
            return skipped("the fixtures give no second input");
        }
        let key = Self::key();
        let first = Self::envelope(&fixture.operation, &fixture.input, &key, 10_000);
        let second = Self::envelope(&fixture.operation, &fixture.conflict_input, &key, 10_000);
        if !matches!(
            self.connector_send(&port, version, "call", first, 10_000).await.0,
            Said::Output(_)
        ) {
            return errored("the first call was not answered with an output");
        }
        match self.connector_send(&port, version, "call", second, 10_000).await.0 {
            Said::Error(name) if name == "Connector.IdempotencyConflict" => passed(),
            Said::Error(_) => failed("another input under a used key was another error"),
            Said::Output(_) => failed("another input under a used key was performed"),
            Said::Wrong(why) => failed(why),
        }
    }

    /// `connector.error-names`: every error the module answers is in R16's list.
    pub(super) async fn connector_error_names(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        let mut inputs = vec![Map::new()];
        if !fixture.fail_input.is_empty() {
            inputs.push(fixture.fail_input.clone());
        }
        let mut wrong = Vec::new();
        let mut seen = 0;
        for input in inputs {
            let envelope = Self::envelope(&fixture.operation, &input, &Self::key(), 10_000);
            if let Said::Error(name) = self.connector_send(&port, version, "call", envelope, 10_000).await.0 {
                seen += 1;
                if !ERROR_NAMES.contains(&name.as_str()) {
                    wrong.push("an error name outside R16's list".to_owned());
                }
            }
        }
        if !wrong.is_empty() {
            failed(wrong.join("; "))
        } else if seen == 0 {
            skipped("the module answered no error to check")
        } else {
            passed()
        }
    }

    /// `connector.timeout-inside`: with a vendor slower than `timeoutMs` the module answers
    /// `Connector.Timeout` before `timeoutMs` has passed.
    pub(super) async fn connector_timeout(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        if fixture.slow_input.is_empty() {
            return skipped("the fixtures give no slow input");
        }
        let envelope = Self::envelope(&fixture.operation, &fixture.slow_input, &Self::key(), SHORT_TIMEOUT_MS);
        let (answer, elapsed) = self
            .connector_send(&port, version, "call", envelope, SHORT_TIMEOUT_MS)
            .await;
        if elapsed > Duration::from_millis(SHORT_TIMEOUT_MS) + GRACE {
            return failed(format!(
                "the module answered after {} ms, past the call's timeoutMs",
                elapsed.as_millis()
            ));
        }
        match answer {
            Said::Error(name) if name == "Connector.Timeout" => passed(),
            Said::Error(_) => failed("a vendor past the timeout was another error than Connector.Timeout"),
            Said::Output(_) => failed("a vendor past the timeout was answered with an output"),
            Said::Wrong(why) => failed(why),
        }
    }

    /// `connector.no-canary`: no answer or error `cause` holds a secret the fixtures planted in
    /// the module's credentials. (A module's log lines are out of the kit's reach: see the
    /// README's note.)
    pub(super) async fn connector_canary(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        let secrets: Vec<String> = self.fixtures.secrets().into_iter().filter(|s| s.len() >= 4).collect();
        if secrets.is_empty() {
            return skipped("the fixtures plant no credential secret");
        }
        let mut inputs = vec![fixture.input.clone()];
        for extra in [&fixture.fail_input, &fixture.conflict_input, &fixture.callback_input] {
            if !extra.is_empty() {
                inputs.push(extra.clone());
            }
        }
        let mut leaked = false;
        for input in inputs {
            let envelope = Self::envelope(&fixture.operation, &input, &Self::key(), 10_000);
            let options = CallOptions {
                port_version: Some(version),
                ..self.options()
            };
            let call = self.platform.port_call(&port, "call", envelope, &options);
            let (answer, _) = self.send(&call).await;
            if status_of(&answer).is_none() {
                return failed(format!("a call answered {}", said(&answer)));
            }
            if let Ok(answer) = &answer {
                let body = String::from_utf8_lossy(&answer.body);
                leaked |= secrets.iter().any(|secret| body.contains(secret.as_str()));
            }
        }
        if leaked {
            failed("an answer holds a secret planted in the credentials")
        } else {
            passed()
        }
    }

    /// `connector.inbound-fields`: the event the module reports through `connector-inbound`
    /// carries R23's `connector`, `reference`, `status` and `eventId`, and a `PENDING` answer
    /// carries the `externalReference` that the event will name.
    pub(super) async fn connector_inbound(&self) -> Verdict {
        let (port, version, fixture) = match self.connector_port() {
            Ok(found) => found,
            Err(verdict) => return verdict,
        };
        if fixture.callback_input.is_empty() {
            return skipped("the fixtures give no callback input");
        }
        let before = self.platform.records("connector-inbound").len();
        let envelope = Self::envelope(&fixture.operation, &fixture.callback_input, &Self::key(), 10_000);
        let (answer, _) = self.connector_send(&port, version, "call", envelope, 10_000).await;
        let Said::Output(output) = answer else {
            return failed("the callback input was not answered with an output");
        };
        let reference = output.get("externalReference").and_then(Value::as_str);
        if output.get("status").and_then(Value::as_str) == Some("PENDING") && reference.is_none() {
            return failed("a PENDING answer carries no externalReference");
        }
        let reported = self.platform.records("connector-inbound");
        let Some(event) = reported.get(before..).and_then(<[Value]>::first) else {
            return failed("the module reported no inbound event");
        };
        let attributes = &event["attributes"];
        let text = |member: &str| attributes.get(member).and_then(Value::as_str).filter(|s| !s.is_empty());
        let mut missing: Vec<&str> = ["connector", "reference", "status", "eventId"]
            .into_iter()
            .filter(|member| text(member).is_none())
            .collect();
        if text("status").is_some_and(|s| !matches!(s, "SUCCEEDED" | "FAILED" | "PENDING")) {
            missing.push("status (a known value)");
        }
        if let (Some(reference), Some(named)) = (reference, text("reference"))
            && reference != named
        {
            missing.push("reference (the one the call answered)");
        }
        if missing.is_empty() {
            passed()
        } else {
            failed(format!("the reported event lacks: {}", missing.join(", ")))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use crate::report::Outcome;

    const IDS: [&str; 7] = [
        "connector.envelope-validated",
        "connector.idempotent-replay",
        "connector.key-conflict",
        "connector.error-names",
        "connector.timeout-inside",
        "connector.no-canary",
        "connector.inbound-fields",
    ];

    /// R37: the kit against `kn-module-stub`'s `conformance-stub.connector` port passes every
    /// connector check, none of them skipped: the replay performs the effect once (counted by the
    /// stub's `effects` operation), a different input under a used key is
    /// `Connector.IdempotencyConflict`, the slow vendor answers `Connector.Timeout` inside
    /// `timeoutMs`, the planted canary appears in no answer, and the reported inbound event
    /// carries R23's fields.
    #[tokio::test]
    async fn the_stub_passes_every_connector_check() {
        let (report, _, out) = crate::tests::full_stub_run().await;
        for id in IDS {
            let check = report.checks.iter().find(|c| c.id == id).expect(id);
            assert_eq!(check.outcome, Outcome::Passed, "{id}: {}\n{out}", check.detail);
        }
    }

    /// R37: the connector checks are in the kit's list under their ids.
    #[test]
    fn the_checks_are_listed() {
        for id in IDS {
            assert!(crate::checks::is_check(id), "{id}");
            assert!(id.starts_with("connector."), "{id}");
        }
    }
}
