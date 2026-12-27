#![allow(clippy::unwrap_used)]

use std::io::Write as _;

use flate2::Compression;
use flate2::write::GzEncoder;
use kn_jose::SigningKey;
use serde_json::{Value, json};

use super::*;

const TENANT: Uuid = Uuid::from_u128(0x7d3c3a5e_1f2b_4c6d_8e9f_0a1b2c3d4e5f);

/// A chain of `blocks` blocks of `per` rows each, signed by one key.
struct Chain {
    manifest: Manifest,
    blocks: Vec<BlockRecord>,
    rows: Vec<Value>,
    key: SigningKey,
}

fn row(n: u128, block_no: u64, pos: u64) -> Value {
    let id = Uuid::from_u128(0x019a_0000_0000_7000_8000_0000_0000_0000 + n);
    let mut row = json!({
        "id": id, "tenantId": TENANT,
        "occurredAt": "2026-11-02T12:00:00.123456Z", "eventType": "pat.revoked", "category": "token", "severity": "info",
        "actor": {"type": "user", "kind": "person", "userId": Uuid::from_u128(5), "tenantId": null, "via": null,
                  "orgNode": TENANT, "orgAssignment": null, "login": null},
        "user": null, "target": {"type": "pat", "id": format!("p{n}"), "name": "nightly"}, "targetTenantId": null,
        "client": {"ip": "203.0.113.7", "userAgent": "Firefox"}, "correlationId": null,
        "details": {"reason": "admin", "note": "ada@example.test"},
        "blockNo": block_no, "blockPos": pos,
    });
    let facts = facts_of(&row).unwrap();
    let salt = [n as u8; 16];
    let written = leaf::write(TENANT, id, &facts, &salt, &["/note".to_owned()]);
    row["salt"] = json!(hex(&salt));
    row["leaf"] = json!(hex(&written.leaf));
    row["commitments"] = json!(written.commitments);
    row
}

fn chain(blocks: u64, per: u64) -> Chain {
    let (key, _) = SigningKey::generate().unwrap();
    let mut records = Vec::new();
    let mut rows = Vec::new();
    let mut prev = [0u8; 32];
    let mut n = 0u128;
    for no in 1..=blocks {
        let mut leaves = Vec::new();
        for pos in 0..per {
            n += 1;
            let r = row(n, no, pos);
            leaves.push(hash_of(r["leaf"].as_str().unwrap()).unwrap());
            rows.push(r);
        }
        let root = merkle::root(&leaves);
        let sealed_at = format!("2026-11-02T12:0{no}:00.000000Z");
        let header = Header {
            tenant_id: TENANT,
            class: "default",
            block_no: no,
            prev_hash: prev,
            root,
            leaf_count: per,
            sealed_at_micros: micros(&sealed_at).unwrap(),
            signer_kid: key.kid(),
        };
        let hash = header.hash();
        records.push(BlockRecord {
            class: "default".into(),
            block_no: no,
            prev_hash: hex(&prev),
            leaf_count: per,
            root: hex(&root),
            sealed_at,
            signer_kid: key.kid().to_owned(),
            block_hash: hex(&hash),
            signature: URL_SAFE_NO_PAD.encode(key.sign_bytes(&hash).unwrap()),
        });
        prev = hash;
    }
    let manifest = Manifest {
        format: FORMAT.into(),
        tenant_id: TENANT,
        class: "default".into(),
        from_block: 1,
        to_block: blocks,
        block_count: blocks,
        row_count: blocks * per,
        anchor: None,
        keys: vec![KeyEntry {
            kid: key.kid().to_owned(),
            public_jwk: serde_json::to_value(key.public_key().jwk()).unwrap(),
            state: "ACTIVE".into(),
            created_at: "2026-01-01T00:00:00Z".into(),
            retired_at: None,
        }],
        parts: vec![],
        statement: STATEMENT.into(),
    };
    Chain {
        manifest,
        blocks: records,
        rows,
        key,
    }
}

fn run(c: &Chain) -> Verdict {
    verify_chain(&c.manifest, &c.blocks, &c.rows)
}

fn kind(c: &Chain) -> FailureKind {
    run(c).first_failure.expect("a failure").kind
}

#[test]
fn a_clean_chain_verifies() {
    let c = chain(3, 4);
    let verdict = run(&c);
    assert!(verdict.ok(), "{verdict:?}");
    assert_eq!((verdict.checked_blocks, verdict.checked_rows), (3, 12));
}

#[test]
fn each_failure_kind() {
    // An edited row: its leaf stops matching.
    let mut c = chain(2, 3);
    c.rows[1]["eventType"] = json!("pat.created");
    assert_eq!(kind(&c), FailureKind::LeafMismatch);
    // A deleted row: the count stops matching.
    let mut c = chain(2, 3);
    c.rows.remove(1);
    assert_eq!(kind(&c), FailureKind::CountMismatch);
    // An inserted row.
    let mut c = chain(2, 3);
    c.rows.push(row(99, 1, 3));
    assert_eq!(kind(&c), FailureKind::CountMismatch);
    // A row whose stored leaf is replaced by that of an edit, with the root left alone.
    let mut c = chain(2, 3);
    let edited = {
        let mut r = c.rows[0].clone();
        r["severity"] = json!("warning");
        let facts = facts_of(&r).unwrap();
        let salt = unhex(r["salt"].as_str().unwrap()).unwrap();
        leaf::write(
            TENANT,
            r["id"].as_str().unwrap().parse().unwrap(),
            &facts,
            &salt,
            &["/note".to_owned()],
        )
    };
    c.rows[0]["severity"] = json!("warning");
    c.rows[0]["leaf"] = json!(hex(&edited.leaf));
    assert_eq!(kind(&c), FailureKind::RootMismatch);
    // A dropped block: a gap.
    let mut c = chain(3, 2);
    c.blocks.remove(1);
    c.rows.retain(|r| r["blockNo"] != 2);
    assert_eq!(kind(&c), FailureKind::MissingBlock);
    // Two blocks swapped in the chain: the links break.
    let mut c = chain(3, 2);
    for r in &mut c.rows {
        let no = r["blockNo"].as_u64().unwrap();
        r["blockNo"] = json!(match no {
            2 => 3,
            3 => 2,
            n => n,
        });
    }
    c.blocks[1].block_no = 3;
    c.blocks[2].block_no = 2;
    c.blocks.sort_by_key(|b| b.block_no);
    assert_eq!(kind(&c), FailureKind::PrevMismatch);
    // A forged signature.
    let mut c = chain(2, 2);
    let (other, _) = SigningKey::generate().unwrap();
    let hash = unhex(&c.blocks[0].block_hash).unwrap();
    c.blocks[0].signature = URL_SAFE_NO_PAD.encode(other.sign_bytes(&hash).unwrap());
    assert_eq!(kind(&c), FailureKind::BadSignature);
    // The key removed from the manifest, or not yet active.
    let mut c = chain(2, 2);
    c.manifest.keys.clear();
    assert_eq!(kind(&c), FailureKind::UnknownKey);
    let mut c = chain(2, 2);
    c.manifest.keys[0].created_at = "2027-01-01T00:00:00Z".into();
    assert_eq!(kind(&c), FailureKind::UnknownKey);
    // A block whose leaf count lies.
    let mut c = chain(2, 2);
    c.blocks[0].leaf_count = 3;
    assert_eq!(kind(&c), FailureKind::CountMismatch);
    // A block hash edited after the signature: the signature fails first, so re-sign it.
    let mut c = chain(2, 2);
    c.blocks[0].class = "touch".into();
    assert_eq!(kind(&c), FailureKind::HashMismatch);
    // A prev link edited.
    let mut c = chain(2, 2);
    c.blocks[1].prev_hash = hex(&[1u8; 32]);
    assert_eq!(kind(&c), FailureKind::PrevMismatch);
    // The first block must start at zeros.
    let mut c = chain(1, 1);
    c.blocks[0].prev_hash = hex(&[1u8; 32]);
    assert_eq!(kind(&c), FailureKind::PrevMismatch);
    assert_eq!(c.key.kid(), c.manifest.keys[0].kid);
}

#[test]
fn a_redacted_row_still_verifies() {
    let mut c = chain(1, 2);
    c.rows[0]["client"] = json!({"ip": null, "userAgent": null});
    c.rows[0]["target"]["name"] = Value::Null;
    c.rows[0]["details"]["note"] = Value::Null;
    assert!(run(&c).ok());
    // A forged value in place of a committed one does not.
    c.rows[1]["client"]["ip"] = json!("198.51.100.1");
    assert_eq!(kind(&c), FailureKind::LeafMismatch);
}

#[test]
fn a_chain_after_retention_starts_at_the_anchor() {
    let c = chain(3, 2);
    let mut after = chain(3, 2);
    after.blocks.remove(0);
    after.rows.retain(|r| r["blockNo"] != 1);
    after.manifest.from_block = 2;
    after.manifest.block_count = 2;
    after.manifest.anchor = Some(Anchor {
        through_block_no: 1,
        through_block_hash: c.blocks[0].block_hash.clone(),
        deleted_rows: 2,
    });
    // The two chains use different keys: sign the anchored one again from the same key.
    let mut c = c;
    c.blocks.remove(0);
    c.rows.retain(|r| r["blockNo"] != 1);
    c.manifest.from_block = 2;
    c.manifest.block_count = 2;
    c.manifest.anchor = Some(Anchor {
        through_block_no: 1,
        through_block_hash: hex(&Header {
            tenant_id: TENANT,
            class: "default",
            block_no: 1,
            prev_hash: [0; 32],
            root: [0; 32],
            leaf_count: 0,
            sealed_at_micros: 0,
            signer_kid: "",
        }
        .hash()),
        deleted_rows: 2,
    });
    // The anchor's hash is not block 2's prev: refused.
    assert_eq!(kind(&c), FailureKind::PrevMismatch);
    // The right anchor passes.
    c.manifest.anchor.as_mut().unwrap().through_block_hash = c.blocks[0].prev_hash.clone();
    assert!(run(&c).ok());
}

fn part(name: &str, bytes: Vec<u8>, rows: u64, n: u32) -> (PartEntry, Vec<u8>) {
    (
        PartEntry {
            n,
            name: name.to_owned(),
            media_type: "application/gzip".into(),
            sha256: hex(&Sha256::digest(&bytes)),
            rows,
        },
        bytes,
    )
}

fn gz(lines: &[String]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    for line in lines {
        encoder.write_all(line.as_bytes()).unwrap();
        encoder.write_all(b"\n").unwrap();
    }
    encoder.finish().unwrap()
}

/// R37: bytes in, a verdict out: no database, no network.
#[test]
fn verifies_an_export_with_no_database() {
    let mut c = chain(2, 3);
    let blocks: Vec<String> = c.blocks.iter().map(|b| serde_json::to_string(b).unwrap()).collect();
    let rows: Vec<String> = c.rows.iter().map(|r| r.to_string()).collect();
    let (b_entry, b_bytes) = part("blocks-1.ndjson.gz", gz(&blocks), 2, 1);
    let (e_entry, e_bytes) = part("events-2.ndjson.gz", gz(&rows), 6, 2);
    c.manifest.parts = vec![b_entry, e_entry];
    let manifest = serde_json::to_vec(&c.manifest).unwrap();
    let mut files = BTreeMap::new();
    files.insert("blocks-1.ndjson.gz".to_owned(), b_bytes);
    files.insert("events-2.ndjson.gz".to_owned(), e_bytes);
    assert!(verify_export(&manifest, &files).unwrap().ok());
    // An edited part no longer matches its digest.
    files.get_mut("events-2.ndjson.gz").unwrap().push(0);
    let verdict = verify_export(&manifest, &files).unwrap();
    assert_eq!(verdict.first_failure.unwrap().kind, FailureKind::PartDigest);
    // An unreadable bundle is an error, not a verdict.
    assert!(verify_export(b"not json", &files).is_err());
    files.remove("events-2.ndjson.gz");
    assert!(verify_export(&manifest, &files).is_err());
}

/// Kn-dev spec p10/19 R34: `sampleRows` bounds the leaves recomputed over the whole run; the
/// block checks still cover every block.
#[test]
fn sample_rows_bounds_the_leaf_checks() {
    let mut c = chain(2, 3);
    // An edit to a row of block 2 (rows 3..6): outside a sample of the first three rows.
    c.rows[4]["eventType"] = json!("pat.created");
    let walk = |sample: Option<u64>| {
        let mut walker = Walker::new(&c.manifest);
        if let Some(n) = sample {
            walker = walker.sample_rows(n);
        }
        for block in &c.blocks {
            let members: Vec<Value> = c
                .rows
                .iter()
                .filter(|r| r.get("blockNo").and_then(Value::as_u64) == Some(block.block_no))
                .cloned()
                .collect();
            if let Err(failure) = walker.block(block, &members) {
                return Some(failure.kind);
            }
        }
        None
    };
    assert_eq!(walk(None), Some(FailureKind::LeafMismatch));
    assert_eq!(walk(Some(3)), None, "the edited row is outside the sample");
    assert_eq!(walk(Some(6)), Some(FailureKind::LeafMismatch));
}
