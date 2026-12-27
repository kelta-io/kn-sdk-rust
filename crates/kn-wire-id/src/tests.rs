use super::*;

fn prefix(text: &str) -> Prefix {
    Prefix::parse(text).expect("prefix")
}

/// R2: the shared vectors (`kn-protocol/ids.vectors.json` holds the same).
#[test]
fn vectors() {
    let usr = prefix("usr");
    assert_eq!(encode(usr, Uuid::nil()), "usr_0000000000000000000000");
    let sample = Uuid::parse_str("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").unwrap();
    assert_eq!(encode(usr, sample), "usr_02y92jMBzpuyVNAm2mKVwk");
    assert_eq!(encode(usr, Uuid::max()), "usr_7n42DGM5Tflk9n8mt7Fhc7");
    assert_eq!(decode("usr_02y92jMBzpuyVNAm2mKVwk"), Ok((usr, sample)));
}

#[test]
fn round_trips_ten_thousand_random_uuids() {
    let usr = prefix("inv");
    for _ in 0..10_000 {
        let id = Uuid::now_v7();
        assert_eq!(decode_as(usr, &encode(usr, id)), Ok(id));
    }
    let mut state: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834;
    for _ in 0..10_000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let id = Uuid::from_u128(state);
        assert_eq!(decode_as(usr, &encode(usr, id)), Ok(id));
    }
}

/// R3: a body above the maximum is no second spelling.
#[test]
fn a_body_above_max_is_malformed() {
    assert_eq!(decode("usr_7n42DGM5Tflk9n8mt7Fhc8"), Err(WireIdError::Malformed));
    assert_eq!(decode("usr_zzzzzzzzzzzzzzzzzzzzzz"), Err(WireIdError::Malformed));
}

#[test]
fn prefix_shape() {
    for ok in ["usr", "abc", "zzz"] {
        assert!(Prefix::parse(ok).is_some(), "{ok}");
    }
    for bad in ["", "us", "usrr", "Usr", "us1", "us_", "ußr"] {
        assert!(Prefix::parse(bad).is_none(), "{bad}");
    }
    for bad in [
        "",
        "usr",
        "usr_",
        "usr_0",
        "USR_0000000000000000000000",
        "usr-0000000000000000000000",
        "usr_000000000000000000000-",
        "usr_00000000000000000000000",
        " usr_0000000000000000000000",
    ] {
        assert_eq!(decode(bad), Err(WireIdError::Malformed), "{bad}");
    }
}

#[test]
fn wrong_prefix_and_bare_uuid_have_their_own_reasons() {
    let id = "usr_02y92jMBzpuyVNAm2mKVwk";
    let err = decode_as(prefix("inv"), id).unwrap_err();
    assert_eq!(err.reason(), "wrongIdPrefix");
    assert_eq!(
        decode("0192f1a2-b3c4-7d5e-8f70-8192a3b4c5d6").unwrap_err().reason(),
        "bareUuid"
    );
    assert_eq!(decode("nonsense").unwrap_err().reason(), "malformed");
}

/// R4: string order of one prefix's ids is the UUIDs' byte order.
#[test]
fn string_order_is_uuid_order() {
    let usr = prefix("usr");
    let mut ids: Vec<Uuid> = (0..10_000).map(|_| Uuid::now_v7()).collect();
    ids.extend([Uuid::nil(), Uuid::max()]);
    let mut by_uuid = ids.clone();
    by_uuid.sort();
    let mut by_text: Vec<String> = ids.iter().map(|id| encode(usr, *id)).collect();
    by_text.sort();
    let expected: Vec<String> = by_uuid.iter().map(|id| encode(usr, *id)).collect();
    assert_eq!(by_text, expected);
}

#[test]
fn shape_check_is_independent_of_the_body_value() {
    assert!(is_wire_shaped("usr_zzzzzzzzzzzzzzzzzzzzzz"));
    assert!(!is_wire_shaped("Acme Inc"));
}

/// R2: the cross-language vectors file is the one source both codecs read.
#[test]
fn the_shared_vectors_file_agrees() {
    let text = include_str!("../ids.vectors.json");
    let doc: serde_json::Value = serde_json::from_str(text).unwrap();
    for case in doc["encode"].as_array().unwrap() {
        let uuid = Uuid::parse_str(case["uuid"].as_str().unwrap()).unwrap();
        let prefix = prefix(case["prefix"].as_str().unwrap());
        let wire = case["wire"].as_str().unwrap();
        assert_eq!(encode(prefix, uuid), wire);
        assert_eq!(decode(wire), Ok((prefix, uuid)));
    }
    for bad in doc["malformed"].as_array().unwrap() {
        assert_eq!(decode(bad.as_str().unwrap()), Err(WireIdError::Malformed));
    }
    for bad in doc["bareUuid"].as_array().unwrap() {
        assert_eq!(decode(bad.as_str().unwrap()), Err(WireIdError::BareUuid));
    }
}
