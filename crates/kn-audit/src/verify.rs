//! Verifying a chain (kn-dev spec p10/19 R35, R37): pure functions, bytes in and a verdict out,
//! with no database and no network. The online job `core.audit.verify` and the offline
//! `kn audit verify` run the same code over the same shapes, and an auditor can build it from the
//! SDK mirror.
//!
//! A bundle is `manifest.json` plus `blocks-<n>.ndjson[.gz]` and `events-<n>.ndjson[.gz]` parts
//! (R36). The manifest carries every public key of every `signerKid` in the range, so nothing but
//! the bundle is needed.

use std::collections::BTreeMap;
use std::io::Read as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kn_jose::PublicKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::block::Header;
use crate::leaf::{self, Facts, hex, unhex};
use crate::merkle::{self, Hash};

/// The bundle's format.
pub const FORMAT: &str = "kn-audit-export.v1";

/// The statement of what a verified chain does and does not prove (R32), carried in the manifest.
pub const STATEMENT: &str = "A verified export proves: (a) with the database's append-only privileges, an attacker with only \
application access could not change or delete a row, a leaf or a block; (b) an attacker with database write but not the \
signing key who edited, deleted, inserted or reordered rows or blocks is detected, because a leaf, a Merkle root, a chain \
link or a signature stops matching. It does not prove: (c) an attacker with database write and the signing key can rewrite \
the chain from some block onward; only an external anchor of the `audit.block-sealed` event from before that point detects \
it; (d) rows inserted and deleted within one seal interval are not covered by any block.";

/// The failure kinds of R35, in the order the checks run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FailureKind {
    /// A block number is missing (a gap, or a block dropped).
    MissingBlock,
    /// `prev_hash` is not the previous block's hash.
    PrevMismatch,
    /// The block's signing key is not in the manifest, or was not active when it sealed.
    UnknownKey,
    /// The signature does not verify.
    BadSignature,
    /// `leaf_count` is not the number of rows in the block.
    CountMismatch,
    /// A row's recomputed leaf is not its stored leaf.
    LeafMismatch,
    /// The Merkle root over the stored leaves is not the block's root.
    RootMismatch,
    /// The block hash does not recompute.
    HashMismatch,
    /// A part's bytes are not the digest the manifest names.
    PartDigest,
}

impl FailureKind {
    /// The name `firstFailure.kind` and the metric label carry.
    pub fn as_str(self) -> &'static str {
        match self {
            FailureKind::MissingBlock => "missing-block",
            FailureKind::PrevMismatch => "prev-mismatch",
            FailureKind::UnknownKey => "unknown-key",
            FailureKind::BadSignature => "bad-signature",
            FailureKind::CountMismatch => "count-mismatch",
            FailureKind::LeafMismatch => "leaf-mismatch",
            FailureKind::RootMismatch => "root-mismatch",
            FailureKind::HashMismatch => "hash-mismatch",
            FailureKind::PartDigest => "part-digest",
        }
    }
}

/// The first failure of a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Failure {
    /// The chain's class.
    pub class: String,
    /// The block.
    pub block_no: u64,
    /// What failed.
    pub kind: FailureKind,
    /// The row, for a leaf failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub row_id: Option<Uuid>,
}

/// The outcome of a run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    /// Blocks that passed every check.
    pub checked_blocks: u64,
    /// Rows whose leaves were recomputed.
    pub checked_rows: u64,
    /// The first failure; the run stops there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_failure: Option<Failure>,
}

impl Verdict {
    /// Whether every check passed.
    pub fn ok(&self) -> bool {
        self.first_failure.is_none()
    }
}

/// The anchor a chain starts from after retention (R29).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Anchor {
    /// The last deleted block's number.
    pub through_block_no: u64,
    /// Its hash, hex.
    pub through_block_hash: String,
    /// How many rows retention deleted, in all.
    pub deleted_rows: u64,
}

/// A signing key's public half, with its lifetime.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyEntry {
    /// The RFC 7638 thumbprint.
    pub kid: String,
    /// The public JWK.
    pub public_jwk: Value,
    /// `ACTIVE` or `RETIRED`.
    pub state: String,
    /// When it became active, RFC 3339.
    pub created_at: String,
    /// When it was retired, RFC 3339.
    pub retired_at: Option<String>,
}

/// One part of a bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartEntry {
    /// The part's number.
    pub n: u32,
    /// Its name: `blocks-1.ndjson.gz`.
    pub name: String,
    /// Its media type.
    pub media_type: String,
    /// The SHA-256 of its bytes as stored, hex.
    pub sha256: String,
    /// The rows (or blocks) it holds.
    pub rows: u64,
}

/// `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    /// [`FORMAT`].
    pub format: String,
    /// The tenant; the nil UUID for the platform chain.
    pub tenant_id: Uuid,
    /// The chain's class.
    pub class: String,
    /// The first block.
    pub from_block: u64,
    /// The last block.
    pub to_block: u64,
    /// The blocks in the bundle.
    pub block_count: u64,
    /// The rows in the bundle.
    pub row_count: u64,
    /// The chain's anchor, when retention has deleted blocks before the range.
    pub anchor: Option<Anchor>,
    /// The signing keys of every `signerKid` in the range.
    pub keys: Vec<KeyEntry>,
    /// The parts.
    pub parts: Vec<PartEntry>,
    /// R32's statement.
    pub statement: String,
}

/// A block as the bundle carries it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BlockRecord {
    /// The class.
    pub class: String,
    /// The number.
    pub block_no: u64,
    /// The previous block's hash, hex.
    pub prev_hash: String,
    /// The number of leaves.
    pub leaf_count: u64,
    /// The Merkle root, hex.
    pub root: String,
    /// When it was sealed (RFC 3339, microseconds).
    pub sealed_at: String,
    /// The signing key.
    pub signer_kid: String,
    /// The block hash, hex.
    pub block_hash: String,
    /// The ES256 signature over the block hash, base64url of `r‖s`.
    pub signature: String,
}

/// Why a bundle cannot be read at all (the offline tool's exit `78`).
#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    /// The manifest is missing or not a manifest.
    #[error("the manifest is unreadable: {0}")]
    Manifest(String),
    /// A part is missing or malformed.
    #[error("the part {0} is unreadable: {1}")]
    Part(String, String),
    /// The format is not one this verifier knows.
    #[error("the format {0} is not {FORMAT}")]
    Format(String),
}

/// The microseconds since the epoch of an RFC 3339 timestamp.
pub fn micros(text: &str) -> Option<i64> {
    let at: jiff::Timestamp = text.parse().ok()?;
    Some(at.as_microsecond())
}

fn hash_of(text: &str) -> Option<Hash> {
    unhex(text)?.try_into().ok()
}

fn uuid_of(value: &Value) -> Option<Uuid> {
    value.as_str().and_then(|s| s.parse().ok())
}

fn string_of(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// The leaf's facts of a row in `events.ndjson`'s shape: `{id, tenantId, occurredAt, eventType,
/// category, severity, actor{type, kind, userId, tenantId, via, orgNode, orgAssignment, login},
/// user, target{type, id, name}, targetTenantId, client{ip, userAgent}, correlationId, details}`.
pub fn facts_of(row: &Value) -> Option<Facts> {
    let actor = row.get("actor")?;
    let target = row.get("target").filter(|t| !t.is_null());
    let client = row.get("client").filter(|c| !c.is_null());
    Some(Facts {
        occurred_at: string_of(row.get("occurredAt")?)?,
        event_type: string_of(row.get("eventType")?)?,
        category: string_of(row.get("category")?)?,
        severity: string_of(row.get("severity")?)?,
        actor_type: string_of(actor.get("type")?)?,
        actor_kind: string_of(actor.get("kind")?)?,
        actor_user_id: actor.get("userId").and_then(uuid_of),
        actor_tenant_id: actor.get("tenantId").and_then(uuid_of),
        via: actor.get("via").filter(|v| !v.is_null()).cloned(),
        org_node: actor.get("orgNode").and_then(uuid_of),
        org_assignment: actor.get("orgAssignment").and_then(uuid_of),
        user: row.get("user").and_then(uuid_of),
        target_type: target.and_then(|t| t.get("type")).and_then(string_of),
        target_id: target.and_then(|t| t.get("id")).and_then(string_of),
        target_tenant_id: row.get("targetTenantId").and_then(uuid_of),
        correlation_id: row.get("correlationId").and_then(string_of),
        details: row.get("details").cloned().unwrap_or(Value::Null),
        actor_login: actor.get("login").and_then(string_of),
        client_ip: client.and_then(|c| c.get("ip")).and_then(string_of),
        user_agent: client.and_then(|c| c.get("userAgent")).and_then(string_of),
        target_name: target.and_then(|t| t.get("name")).and_then(string_of),
    })
}

/// One stored row, parsed.
struct RowIn {
    id: Uuid,
    block_no: u64,
    block_pos: u64,
    leaf: Hash,
    /// Whether the stored leaf matches the recomputed one.
    leaf_ok: bool,
}

fn parse_row(tenant: Uuid, row: &Value) -> Option<RowIn> {
    let id = row.get("id").and_then(uuid_of)?;
    let facts = facts_of(row)?;
    let salt = unhex(row.get("salt")?.as_str()?)?;
    let stored = hash_of(row.get("leaf")?.as_str()?)?;
    let commitments: BTreeMap<String, String> = row
        .get("commitments")
        .and_then(|c| c.as_object())?
        .iter()
        .map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned())))
        .collect::<Option<_>>()?;
    let row_tenant = row.get("tenantId").and_then(uuid_of).unwrap_or(tenant);
    let leaf_ok = leaf::recompute(row_tenant, id, &facts, &salt, &commitments).is_ok_and(|l| l == stored);
    Some(RowIn {
        id,
        block_no: row.get("blockNo")?.as_u64()?,
        block_pos: row.get("blockPos")?.as_u64()?,
        leaf: stored,
        leaf_ok,
    })
}

fn failure(class: &str, block_no: u64, kind: FailureKind, row_id: Option<Uuid>, checked: (u64, u64)) -> Verdict {
    Verdict {
        checked_blocks: checked.0,
        checked_rows: checked.1,
        first_failure: Some(Failure {
            class: class.to_owned(),
            block_no,
            kind,
            row_id,
        }),
    }
}

/// The state of a walk down a chain, block by block (R35): the online verifier feeds it one block
/// and its rows at a time, so a chain of any length is checked in bounded memory.
pub struct Walker {
    class: String,
    tenant_id: Uuid,
    first_block: u64,
    keys: BTreeMap<String, (KeyEntry, Option<PublicKey>)>,
    previous: Option<(u64, Hash)>,
    started: bool,
    checked: (u64, u64),
    leaf_budget: Option<u64>,
}

impl Walker {
    /// A walk of the chain `manifest` describes: its tenant and class, the first block of the
    /// range, the anchor the range starts after, and the public keys of its signers.
    pub fn new(manifest: &Manifest) -> Self {
        Self {
            class: manifest.class.clone(),
            tenant_id: manifest.tenant_id,
            first_block: manifest.from_block,
            keys: manifest
                .keys
                .iter()
                .map(|k| (k.kid.clone(), (k.clone(), PublicKey::from_jwk(&k.public_jwk))))
                .collect(),
            previous: manifest
                .anchor
                .as_ref()
                .and_then(|a| hash_of(&a.through_block_hash).map(|h| (a.through_block_no, h))),
            started: false,
            checked: (0, 0),
            leaf_budget: None,
        }
    }

    /// Recompute the leaves of at most `rows` rows in all (spec p10/19 R34 `sampleRows`): the
    /// first rows of each block in walk order; every other check still covers every block.
    #[must_use]
    pub fn sample_rows(mut self, rows: u64) -> Self {
        self.leaf_budget = Some(rows);
        self
    }

    /// What has passed so far.
    pub fn checked(&self) -> (u64, u64) {
        self.checked
    }

    fn fail(&self, no: u64, kind: FailureKind, row: Option<Uuid>) -> Failure {
        Failure {
            class: self.class.clone(),
            block_no: no,
            kind,
            row_id: row,
        }
    }

    /// The seven checks of R35 on `block` and the stored `rows` of it, in the spec's order.
    pub fn block(&mut self, block: &BlockRecord, rows: &[Value]) -> Result<(), Failure> {
        let no = block.block_no;
        let mut members = Vec::with_capacity(rows.len());
        let mut unreadable = None;
        for row in rows {
            match parse_row(self.tenant_id, row) {
                Some(parsed) => members.push(parsed),
                None => unreadable = unreadable.or(row.get("id").and_then(uuid_of)),
            }
        }
        // (2) the number follows, with no gap.
        let expected = match (&self.previous, self.started) {
            (Some((n, _)), _) => n + 1,
            (None, false) => self.first_block,
            (None, true) => no,
        };
        if expected != no {
            return Err(self.fail(no, FailureKind::MissingBlock, None));
        }
        // (1) the link to the previous block, or the anchor, or zeros for block 1.
        let Some(prev_hash) = hash_of(&block.prev_hash) else {
            return Err(self.fail(no, FailureKind::PrevMismatch, None));
        };
        match &self.previous {
            Some((_, hash)) if *hash != prev_hash => return Err(self.fail(no, FailureKind::PrevMismatch, None)),
            None if no == 1 && prev_hash != [0u8; 32] => return Err(self.fail(no, FailureKind::PrevMismatch, None)),
            _ => {}
        }
        // (3) the signature, by a key the manifest holds that was active when it sealed.
        let (Some(sealed_at), Some(stored_hash)) = (micros(&block.sealed_at), hash_of(&block.block_hash)) else {
            return Err(self.fail(no, FailureKind::HashMismatch, None));
        };
        let Some((entry, Some(key))) = self.keys.get(&block.signer_kid) else {
            return Err(self.fail(no, FailureKind::UnknownKey, None));
        };
        let active = micros(&entry.created_at).is_some_and(|from| from <= sealed_at)
            && entry
                .retired_at
                .as_deref()
                .is_none_or(|to| micros(to).is_some_and(|to| sealed_at <= to));
        if !active || key.kid() != entry.kid {
            return Err(self.fail(no, FailureKind::UnknownKey, None));
        }
        let signature = URL_SAFE_NO_PAD.decode(&block.signature).unwrap_or_default();
        if !key.verify(&stored_hash, &signature) {
            return Err(self.fail(no, FailureKind::BadSignature, None));
        }
        // (4) the count: positions are 0..count with none missing, repeated or foreign.
        members.sort_by_key(|r| r.block_pos);
        let positions_ok = members
            .iter()
            .enumerate()
            .all(|(i, r)| r.block_pos == i as u64 && r.block_no == no);
        if block.leaf_count != members.len() as u64 || !positions_ok {
            return Err(self.fail(no, FailureKind::CountMismatch, None));
        }
        // (5) each leaf recomputes.
        let take = match &mut self.leaf_budget {
            Some(budget) => {
                let take = (*budget).min(members.len() as u64);
                *budget -= take;
                usize::try_from(take).unwrap_or(usize::MAX)
            }
            None => members.len(),
        };
        if let Some(bad) = members.iter().take(take).find(|m| !m.leaf_ok) {
            return Err(self.fail(no, FailureKind::LeafMismatch, Some(bad.id)));
        }
        if let Some(id) = unreadable {
            return Err(self.fail(no, FailureKind::LeafMismatch, Some(id)));
        }
        // (6) the root over the stored leaves.
        let leaves: Vec<Hash> = members.iter().map(|r| r.leaf).collect();
        let root = merkle::root(&leaves);
        if hash_of(&block.root) != Some(root) {
            return Err(self.fail(no, FailureKind::RootMismatch, None));
        }
        // (7) the block hash.
        let header = Header {
            tenant_id: self.tenant_id,
            class: &block.class,
            block_no: no,
            prev_hash,
            root,
            leaf_count: block.leaf_count,
            sealed_at_micros: sealed_at,
            signer_kid: &block.signer_kid,
        };
        if header.hash() != stored_hash || block.class != self.class {
            return Err(self.fail(no, FailureKind::HashMismatch, None));
        }
        self.checked.0 += 1;
        self.checked.1 += members.len() as u64;
        self.previous = Some((no, stored_hash));
        self.started = true;
        Ok(())
    }

    /// The verdict of a walk that stopped at `failure`, or passed.
    pub fn verdict(&self, failure: Option<Failure>) -> Verdict {
        Verdict {
            checked_blocks: self.checked.0,
            checked_rows: self.checked.1,
            first_failure: failure,
        }
    }
}

/// R35: every check, per block in order. `blocks` are in `block_no` order; `rows` are the rows of
/// the range in any order. Stops at the first failure.
pub fn verify_chain(manifest: &Manifest, blocks: &[BlockRecord], rows: &[Value]) -> Verdict {
    let mut walker = Walker::new(manifest);
    let mut by_block: BTreeMap<u64, Vec<Value>> = BTreeMap::new();
    let mut orphans: Vec<&Value> = Vec::new();
    for row in rows {
        match row.get("blockNo").and_then(Value::as_u64) {
            Some(no) => by_block.entry(no).or_default().push(row.clone()),
            None => orphans.push(row),
        }
    }
    for block in blocks {
        let members = by_block.remove(&block.block_no).unwrap_or_default();
        if let Err(failure) = walker.block(block, &members) {
            return walker.verdict(Some(failure));
        }
    }
    // A row naming a block the bundle does not hold is a row no block accounts for.
    if let Some((no, rest)) = by_block.iter().next() {
        let id = rest.first().and_then(|r| r.get("id")).and_then(uuid_of);
        return walker.verdict(Some(walker.fail(*no, FailureKind::CountMismatch, id)));
    }
    if let Some(row) = orphans.first() {
        let id = row.get("id").and_then(uuid_of);
        return walker.verdict(Some(walker.fail(0, FailureKind::CountMismatch, id)));
    }
    // The range must end where the manifest says.
    match blocks.last() {
        Some(last) if last.block_no != manifest.to_block => {
            return walker.verdict(Some(walker.fail(manifest.to_block, FailureKind::MissingBlock, None)));
        }
        None if manifest.block_count != 0 => {
            return walker.verdict(Some(walker.fail(manifest.from_block, FailureKind::MissingBlock, None)));
        }
        _ => {}
    }
    walker.verdict(None)
}

/// The bytes of a part: gunzipped when its name ends `.gz`.
fn decode(name: &str, bytes: &[u8]) -> Result<Vec<u8>, BundleError> {
    if !name.ends_with(".gz") {
        return Ok(bytes.to_vec());
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(bytes)
        .read_to_end(&mut out)
        .map_err(|e| BundleError::Part(name.to_owned(), e.to_string()))?;
    Ok(out)
}

fn lines<T: serde::de::DeserializeOwned>(name: &str, bytes: &[u8]) -> Result<Vec<T>, BundleError> {
    let text = decode(name, bytes)?;
    text.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).map_err(|e| BundleError::Part(name.to_owned(), e.to_string())))
        .collect()
}

/// R37: verifies a whole bundle from its bytes: `manifest` is `manifest.json`, `parts` the other
/// files by name. The manifest's part digests are checked first (`part-digest`), then the chain.
pub fn verify_export(manifest: &[u8], parts: &BTreeMap<String, Vec<u8>>) -> Result<Verdict, BundleError> {
    let manifest: Manifest = serde_json::from_slice(manifest).map_err(|e| BundleError::Manifest(e.to_string()))?;
    if manifest.format != FORMAT {
        return Err(BundleError::Format(manifest.format));
    }
    let mut blocks: Vec<BlockRecord> = Vec::new();
    let mut rows: Vec<Value> = Vec::new();
    for entry in &manifest.parts {
        let bytes = parts
            .get(&entry.name)
            .ok_or_else(|| BundleError::Part(entry.name.clone(), "missing".to_owned()))?;
        if hex(&Sha256::digest(bytes)) != entry.sha256 {
            return Ok(failure(&manifest.class, 0, FailureKind::PartDigest, None, (0, 0)));
        }
        if entry.name.starts_with("blocks-") {
            blocks.extend(lines::<BlockRecord>(&entry.name, bytes)?);
        } else if entry.name.starts_with("events-") {
            rows.extend(lines::<Value>(&entry.name, bytes)?);
        }
    }
    blocks.sort_by_key(|b| b.block_no);
    Ok(verify_chain(&manifest, &blocks, &rows))
}

#[cfg(test)]
mod tests;
