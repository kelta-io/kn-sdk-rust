//! The leaf hash of a stored audit row (kn-dev spec p10/19 R22).
//!
//! `leaf = SHA-256("kn-audit-leaf-v1" ‖ 0x00 ‖ tenantId ‖ id ‖ JCS(stable) ‖ JCS({commitments}))`:
//! the ids are the 16 raw bytes of each UUID (the platform table's tenant is the nil UUID).
//! `stable` holds every member that never changes, with the personal members of `details` set to
//! `null`; each **personal member** present in the row (`actorLogin`, `clientIp`, `userAgent`,
//! `targetName` and each `x-kn-personal` `details` path, named `details:<JSON pointer>`) is
//! **committed**, not contained: `SHA-256("kn-audit-commit-v1" ‖ 0x00 ‖ salt ‖ name ‖ 0x00 ‖
//! JCS(value))`. Redaction (R41) removes a value and leaves its commitment, so the leaf, and the
//! block it is in, still verify.
//!
//! Pure: no database, no network. The writer, the verifier and `kn audit verify` share it, and
//! `kn-protocol/schemas/events/examples/audit-leaf.golden.json` pins its bytes.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::canonical::jcs;

/// The domain prefix of a leaf.
pub const LEAF_PREFIX: &str = "kn-audit-leaf-v1";
/// The domain prefix of a commitment.
pub const COMMIT_PREFIX: &str = "kn-audit-commit-v1";
/// The salt length.
pub const SALT_BYTES: usize = 16;

/// The fixed personal members; a `details` one is `details:<JSON pointer>`.
pub const PERSONAL: [&str; 4] = ["actorLogin", "clientIp", "userAgent", "targetName"];
/// The name prefix of a personal `details` path.
pub const DETAILS_PREFIX: &str = "details:";

/// What a stored row hashes from.
#[derive(Clone, Debug, PartialEq)]
pub struct Facts {
    /// `occurredAt` at microsecond precision, UTC: `2026-12-16T05:18:00.123456Z`.
    pub occurred_at: String,
    /// The event type.
    pub event_type: String,
    /// The category.
    pub category: String,
    /// The severity.
    pub severity: String,
    /// `actor.type`.
    pub actor_type: String,
    /// `actor.kind`.
    pub actor_kind: String,
    /// `actor.userId`.
    pub actor_user_id: Option<Uuid>,
    /// `actor.tenantId` (a platform admin on a platform event).
    pub actor_tenant_id: Option<Uuid>,
    /// `actor.via` as stored: `{type, userId, module, kind}`.
    pub via: Option<Value>,
    /// `actor.orgNode`.
    pub org_node: Option<Uuid>,
    /// `actor.orgAssignment`.
    pub org_assignment: Option<Uuid>,
    /// The `user` the event is about.
    pub user: Option<Uuid>,
    /// `target.type`.
    pub target_type: Option<String>,
    /// `target.id`.
    pub target_id: Option<String>,
    /// The platform row's target tenant; `None` on a tenant row.
    pub target_tenant_id: Option<Uuid>,
    /// The correlation id.
    pub correlation_id: Option<String>,
    /// `details` as stored: a redacted personal path is `null`.
    pub details: Value,
    /// `actor.login` (personal).
    pub actor_login: Option<String>,
    /// `client.ip` (personal).
    pub client_ip: Option<String>,
    /// `client.userAgent` (personal).
    pub user_agent: Option<String>,
    /// `target.name` (personal).
    pub target_name: Option<String>,
}

/// A leaf and the commitments it holds, `name -> hex`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf {
    /// The 32-byte hash.
    pub leaf: [u8; 32],
    /// The commitments by name, sorted.
    pub commitments: BTreeMap<String, String>,
}

/// Why a row's leaf could not be rebuilt.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LeafError {
    /// A personal member holds a value its commitment does not commit to, or has none.
    #[error("the personal member {0} does not match its commitment")]
    Commitment(String),
    /// A commitment names a member this version does not know.
    #[error("the commitment {0} names no personal member")]
    UnknownMember(String),
    /// A commitment is not 64 hex characters.
    #[error("the commitment {0} is not a SHA-256")]
    Malformed(String),
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The bytes of lower-case hex, `None` when it is not.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.is_ascii() {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

/// The commitment of `value` as member `name`.
pub fn commitment(salt: &[u8], name: &str, value: &Value) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(COMMIT_PREFIX.as_bytes());
    hasher.update([0x00]);
    hasher.update(salt);
    hasher.update(name.as_bytes());
    hasher.update([0x00]);
    hasher.update(jcs(value).as_bytes());
    hasher.finalize().into()
}

/// The personal members of `facts` that hold a value: the four fixed ones, and each of `pointers`
/// (a JSON pointer into `details`) that is present and not `null`.
fn present(facts: &Facts, pointers: &[String]) -> BTreeMap<String, Value> {
    let mut members = BTreeMap::new();
    for (name, value) in [
        ("actorLogin", &facts.actor_login),
        ("clientIp", &facts.client_ip),
        ("userAgent", &facts.user_agent),
        ("targetName", &facts.target_name),
    ] {
        if let Some(value) = value {
            members.insert(name.to_owned(), Value::String(value.clone()));
        }
    }
    for pointer in pointers {
        if let Some(value) = facts.details.pointer(pointer).filter(|v| !v.is_null()) {
            members.insert(format!("{DETAILS_PREFIX}{pointer}"), value.clone());
        }
    }
    members
}

/// The object whose RFC 8785 form is hashed: every immutable member, `details` with each
/// personal path set to `null`.
pub fn stable(facts: &Facts, pointers: &[String]) -> Value {
    let mut details = facts.details.clone();
    for pointer in pointers {
        if let Some(slot) = details.pointer_mut(pointer) {
            *slot = Value::Null;
        }
    }
    let target = match (&facts.target_type, &facts.target_id) {
        (Some(t), Some(id)) => json!({"type": t, "id": id}),
        _ => Value::Null,
    };
    let mut actor = Map::new();
    actor.insert("type".into(), json!(facts.actor_type));
    actor.insert("kind".into(), json!(facts.actor_kind));
    actor.insert("userId".into(), json!(facts.actor_user_id));
    actor.insert("tenantId".into(), json!(facts.actor_tenant_id));
    actor.insert("via".into(), facts.via.clone().unwrap_or(Value::Null));
    actor.insert("orgNode".into(), json!(facts.org_node));
    actor.insert("orgAssignment".into(), json!(facts.org_assignment));
    json!({
        "occurredAt": facts.occurred_at,
        "eventType": facts.event_type,
        "category": facts.category,
        "severity": facts.severity,
        "actor": Value::Object(actor),
        "user": facts.user,
        "target": target,
        "targetTenantId": facts.target_tenant_id,
        "correlationId": facts.correlation_id,
        "details": details,
    })
}

fn hash(tenant: Uuid, id: Uuid, stable: &Value, commitments: &BTreeMap<String, String>) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(LEAF_PREFIX.as_bytes());
    hasher.update([0x00]);
    hasher.update(tenant.as_bytes());
    hasher.update(id.as_bytes());
    hasher.update(jcs(stable).as_bytes());
    hasher.update(jcs(&json!(commitments)).as_bytes());
    hasher.finalize().into()
}

/// The leaf of a row **being written**: `pointers` are the `details` paths the entry's schema
/// marks `x-kn-personal`; each that is present is committed. `tenant` is the nil UUID on the
/// platform table.
pub fn write(tenant: Uuid, id: Uuid, facts: &Facts, salt: &[u8], pointers: &[String]) -> Leaf {
    let commitments: BTreeMap<String, String> = present(facts, pointers)
        .into_iter()
        .map(|(name, value)| {
            let commit = hex(&commitment(salt, &name, &value));
            (name, commit)
        })
        .collect();
    // Only the pointers that hold a value are personal members of this row.
    let used: Vec<String> = commitments
        .keys()
        .filter_map(|name| name.strip_prefix(DETAILS_PREFIX).map(str::to_owned))
        .collect();
    Leaf {
        leaf: hash(tenant, id, &stable(facts, &used), &commitments),
        commitments,
    }
}

/// The leaf of a **stored** row (a verifier's recomputation): `stored` are the row's
/// commitments. A personal member that still holds its value must match its commitment; one that
/// was redacted (R41) is taken as committed. A personal value with no commitment, or a commitment
/// for an unknown member, is an error.
pub fn recompute(
    tenant: Uuid,
    id: Uuid,
    facts: &Facts,
    salt: &[u8],
    stored: &BTreeMap<String, String>,
) -> Result<[u8; 32], LeafError> {
    let mut pointers = Vec::new();
    for (name, commit) in stored {
        if commit.len() != 64 || unhex(commit).is_none() {
            return Err(LeafError::Malformed(name.clone()));
        }
        match name.strip_prefix(DETAILS_PREFIX) {
            Some(pointer) => pointers.push(pointer.to_owned()),
            None if PERSONAL.contains(&name.as_str()) => {}
            None => return Err(LeafError::UnknownMember(name.clone())),
        }
    }
    for (name, value) in present(facts, &pointers) {
        let expected = stored.get(&name).ok_or_else(|| LeafError::Commitment(name.clone()))?;
        if hex(&commitment(salt, &name, &value)) != *expected {
            return Err(LeafError::Commitment(name));
        }
    }
    // A personal value in `details` outside every committed path is part of `stable` as written.
    Ok(hash(tenant, id, &stable(facts, &pointers), stored))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const TENANT: Uuid = Uuid::from_u128(0x7d3c3a5e_1f2b_4c6d_8e9f_0a1b2c3d4e5f);
    const ID: Uuid = Uuid::from_u128(0x019a4b2c_3d4e_7f50_8a61_000000000001);
    const SALT: [u8; 16] = [7; 16];

    pub(crate) fn sample() -> Facts {
        Facts {
            occurred_at: "2026-11-02T12:00:00.123456Z".to_owned(),
            event_type: "pat.revoked".to_owned(),
            category: "token".to_owned(),
            severity: "info".to_owned(),
            actor_type: "user".to_owned(),
            actor_kind: "person".to_owned(),
            actor_user_id: Some(Uuid::from_u128(0x1a2b3c4d_5e6f_4a7b_8c9d_0e1f2a3b4c5d)),
            actor_tenant_id: None,
            via: None,
            org_node: Some(TENANT),
            org_assignment: None,
            user: Some(Uuid::from_u128(0x0f9e8d7c_6b5a_4938_8271_605f4e3d2c1b)),
            target_type: Some("pat".to_owned()),
            target_id: Some("9c8b7a69".to_owned()),
            target_tenant_id: None,
            correlation_id: Some("c-1".to_owned()),
            details: json!({"reason": "admin", "note": "ada@example.test"}),
            actor_login: None,
            client_ip: Some("203.0.113.7".to_owned()),
            user_agent: Some("Firefox/140.0".to_owned()),
            target_name: Some("nightly export".to_owned()),
        }
    }

    fn pointers() -> Vec<String> {
        vec!["/note".to_owned()]
    }

    #[test]
    fn a_stored_row_recomputes_to_the_leaf_it_was_written_with() {
        let facts = sample();
        let written = write(TENANT, ID, &facts, &SALT, &pointers());
        assert_eq!(written.commitments.len(), 4);
        assert_eq!(
            recompute(TENANT, ID, &facts, &SALT, &written.commitments),
            Ok(written.leaf)
        );
    }

    #[test]
    fn any_stable_member_changes_the_leaf() {
        let facts = sample();
        let base = write(TENANT, ID, &facts, &SALT, &pointers());
        type Change = Box<dyn Fn(&mut Facts)>;
        let changes: Vec<Change> = vec![
            Box::new(|f| f.occurred_at = "2026-11-02T12:00:00.123457Z".into()),
            Box::new(|f| f.event_type = "pat.created".into()),
            Box::new(|f| f.category = "x".into()),
            Box::new(|f| f.severity = "warning".into()),
            Box::new(|f| f.actor_type = "system".into()),
            Box::new(|f| f.actor_kind = "agent".into()),
            Box::new(|f| f.actor_user_id = None),
            Box::new(|f| f.actor_tenant_id = Some(TENANT)),
            Box::new(|f| f.via = Some(json!({"type": "module"}))),
            Box::new(|f| f.org_node = None),
            Box::new(|f| f.org_assignment = Some(ID)),
            Box::new(|f| f.user = None),
            Box::new(|f| f.target_type = Some("user".into())),
            Box::new(|f| f.target_id = Some("other".into())),
            Box::new(|f| f.target_tenant_id = Some(TENANT)),
            Box::new(|f| f.correlation_id = None),
            Box::new(|f| f.details = json!({"reason": "other", "note": "ada@example.test"})),
        ];
        for (n, change) in changes.iter().enumerate() {
            let mut changed = facts.clone();
            change(&mut changed);
            let after = write(TENANT, ID, &changed, &SALT, &pointers());
            assert_ne!(after.leaf, base.leaf, "change {n} left the leaf alone");
        }
        assert_ne!(
            write(TENANT, Uuid::from_u128(2), &facts, &SALT, &pointers()).leaf,
            base.leaf
        );
        assert_ne!(
            write(Uuid::from_u128(3), ID, &facts, &SALT, &pointers()).leaf,
            base.leaf
        );
    }

    #[test]
    fn a_personal_member_is_committed_not_contained() {
        let facts = sample();
        let written = write(TENANT, ID, &facts, &SALT, &pointers());
        // Redaction removes the values and keeps the commitments: the leaf is the same.
        let mut redacted = facts.clone();
        redacted.client_ip = None;
        redacted.user_agent = None;
        redacted.target_name = None;
        redacted.details = json!({"reason": "admin", "note": null});
        assert_eq!(
            recompute(TENANT, ID, &redacted, &SALT, &written.commitments),
            Ok(written.leaf)
        );
        // A forged value does not match its commitment, and an uncommitted value is refused.
        let mut forged = facts.clone();
        forged.client_ip = Some("198.51.100.1".into());
        assert_eq!(
            recompute(TENANT, ID, &forged, &SALT, &written.commitments),
            Err(LeafError::Commitment("clientIp".into()))
        );
        let mut added = redacted.clone();
        added.actor_login = Some("ada".into());
        assert_eq!(
            recompute(TENANT, ID, &added, &SALT, &written.commitments),
            Err(LeafError::Commitment("actorLogin".into()))
        );
        // A different salt hides equal values from each other.
        let other = write(TENANT, ID, &facts, &[8; 16], &pointers());
        assert_ne!(other.commitments["clientIp"], written.commitments["clientIp"]);
    }

    #[test]
    fn unknown_and_malformed_commitments_are_refused() {
        let facts = sample();
        let mut stored = write(TENANT, ID, &facts, &SALT, &pointers()).commitments;
        stored.insert("secret".into(), "00".repeat(32));
        assert_eq!(
            recompute(TENANT, ID, &facts, &SALT, &stored),
            Err(LeafError::UnknownMember("secret".into()))
        );
        stored.remove("secret");
        stored.insert("clientIp".into(), "zz".into());
        assert_eq!(
            recompute(TENANT, ID, &facts, &SALT, &stored),
            Err(LeafError::Malformed("clientIp".into()))
        );
    }

    /// The golden vectors every implementation of the leaf must reproduce.
    #[test]
    fn golden_vectors() {
        let golden: Value = serde_json::from_str(include_str!("../tests/golden/audit-leaf.golden.json")).unwrap();
        assert_eq!(golden["leafPrefix"], LEAF_PREFIX);
        assert_eq!(golden["commitPrefix"], COMMIT_PREFIX);
        for case in golden["cases"].as_array().unwrap() {
            let tenant: Uuid = case["tenantId"].as_str().unwrap().parse().unwrap();
            let id: Uuid = case["id"].as_str().unwrap().parse().unwrap();
            let salt = unhex(case["salt"].as_str().unwrap()).unwrap();
            let facts = crate::verify::facts_of(&case["row"]).unwrap();
            let pointers: Vec<String> = case["personalPointers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| p.as_str().unwrap().to_owned())
                .collect();
            let written = write(tenant, id, &facts, &salt, &pointers);
            let name = case["name"].as_str().unwrap();
            assert_eq!(hex(&written.leaf), case["leaf"].as_str().unwrap(), "{name}: leaf");
            assert_eq!(
                serde_json::to_value(&written.commitments).unwrap(),
                case["commitments"],
                "{name}: commitments"
            );
            assert_eq!(
                jcs(&stable(&facts, &pointers)),
                case["stable"].as_str().unwrap(),
                "{name}: stable"
            );
        }
    }
}
