//! One embedded API-prefix ownership contract for every route validator.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::Deserialize;

const CONTRACT: &str = include_str!("../public-api/api-prefixes.yaml");

/// The `/api/` first segments reserved by kn-protocol, mapped to their owner's package name.
/// Owners may be services that the current binary does not implement yet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiPrefixes(pub BTreeMap<String, String>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Contract {
    version: u32,
    prefixes: Vec<Prefix>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prefix {
    segment: String,
    owner: String,
    description: String,
}

fn name(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn parse(text: &str) -> Result<ApiPrefixes, String> {
    let contract: Contract = serde_saphyr::from_str(text).map_err(|e| e.to_string())?;
    if contract.version != 1 {
        return Err("API-prefix contract version must be 1".to_owned());
    }
    let mut owners = BTreeMap::new();
    let mut previous: Option<String> = None;
    for prefix in contract.prefixes {
        if !name(&prefix.segment) || !name(&prefix.owner) || prefix.owner.len() > 64 || prefix.description.is_empty() {
            return Err("Invalid API-prefix segment, owner or description".to_owned());
        }
        if previous.as_ref().is_some_and(|p| p >= &prefix.segment) {
            return Err("API-prefix segments must be unique and sorted".to_owned());
        }
        previous = Some(prefix.segment.clone());
        owners.insert(prefix.segment, prefix.owner);
    }
    Ok(ApiPrefixes(owners))
}

impl ApiPrefixes {
    /// kn-protocol's `public-api/api-prefixes.yaml`, read in place (the link `public-api`), parsed once.
    /// A malformed embedded contract is a build defect, checked by the contract test.
    pub fn contract() -> &'static Self {
        static PREFIXES: LazyLock<ApiPrefixes> = LazyLock::new(|| {
            // This is an immutable, validated build input, never runtime or tenant data.
            #[allow(clippy::expect_used)]
            parse(CONTRACT).expect("embedded API-prefix contract must be valid")
        });
        &PREFIXES
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn contract_prefixes_parse() {
        let prefixes = ApiPrefixes::contract();
        assert_eq!(prefixes.0.get("files").map(String::as_str), Some("kn-files"));
        assert_eq!(prefixes.0.get("modules").map(String::as_str), Some("kn-edge"));
        assert_eq!(prefixes.0.get("notify").map(String::as_str), Some("kn-notify"));
        assert!(std::ptr::eq(prefixes, ApiPrefixes::contract()));
    }

    #[test]
    fn malformed_contract_is_refused() {
        for text in [
            "version: 2\nprefixes: []",
            "version: 1\nprefixes: [{segment: Files, owner: kn-files, description: files}]",
            "version: 1\nprefixes: [{segment: files, owner: '', description: files}]",
            "version: 1\nprefixes: [{segment: files, owner: kn-files, description: ''}]",
            "version: 1\nprefixes: [{segment: files, owner: kn-files, description: files}, {segment: files, owner: kn-edge, description: other}]",
            "version: 1\nprefixes: []\nunexpected: true",
        ] {
            assert!(parse(text).is_err(), "{text}");
        }
    }
}
