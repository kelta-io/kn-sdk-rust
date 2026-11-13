//! The conformance stub: one component that gives every verdict and uses every host function
//! (kn-dev spec p4/11 → The conformance stub). Its hooks and its validator act on the written
//! record's `name`: `after.name` on create and update, `before.name` on delete.
//!
//! | `name` | Before save |
//! |---|---|
//! | `allow`, or anything not listed | allows |
//! | `change` | sets `note` to `"set by the stub"` |
//! | `reject` | rejects at `name`, code `STUB_REJECTED`, `"The stub rejects this record"` |
//! | `conflict` | a conflict, code `STUB_CONFLICT`, `"The stub has a conflict"` |
//! | `loop` | loops forever |
//! | `bomb` | allocates until refused, then traps |
//! | `deep` | recurses without end |
//! | `trap` | panics with `"stub panic"` |
//! | `bad-verdict` | rejects at `no_such_field`, a field the collection lacks |
//! | `read` | `find`s on the collection the record's `code` names (no filter, limit 10); rejects with `"found <n>"`, or with the read error's name (`not-declared`, …) |
//! | `clock` | sets `note` to the wall clock's time, RFC 3339 UTC with microseconds |
//! | `log` | writes one `log` line at each level (`"stub debug"`, `"stub info"`, `"stub warn"`, `"stub error"`), then allows |
//! | `keep` | allows |
//!
//! Before delete: `keep` is refused (code `STUB_KEPT`, `"The stub keeps this record"`),
//! `conflict` is a conflict and `trap` panics; every other record is allowed.
//!
//! The validator flags `code: "bad"` at `code` (code `STUB_BAD_CODE`, `"The code is bad"`).

use std::hint::black_box;
use std::time::{SystemTime, UNIX_EPOCH};

use kn_extension::{DeleteVerdict, Extension, Problem, SaveVerdict, Write, log, records};

struct Stub;

fn name(write: &Write) -> &str {
    write.record().and_then(|record| record["name"].as_str()).unwrap_or("")
}

fn conflict() -> Problem {
    Problem::new("The stub has a conflict").code("STUB_CONFLICT")
}

#[inline(never)]
fn deep(n: u64) -> u64 {
    if black_box(n) == u64::MAX {
        0
    } else {
        deep(n + 1) + black_box(1)
    }
}

/// The wall clock as RFC 3339 UTC with microseconds: the form of `write.now`.
fn wall_clock() -> String {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let (seconds, micros) = (since.as_secs(), since.subsec_micros());
    // Days to a civil date (Howard Hinnant's `civil_from_days`), for dates from 1970.
    let z = seconds / 86_400 + 719_468;
    let era = z / 146_097;
    let day_of_era = z % 146_097;
    let year_of_era = (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    let second_of_day = seconds % 86_400;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

impl Extension for Stub {
    fn before_save(write: &Write) -> SaveVerdict {
        match name(write) {
            "change" => SaveVerdict::set("note", "set by the stub"),
            "reject" => SaveVerdict::reject(
                Problem::new("The stub rejects this record")
                    .at("name")
                    .code("STUB_REJECTED"),
            ),
            "conflict" => SaveVerdict::Conflict(conflict()),
            "loop" => loop {
                black_box(0u64);
            },
            "bomb" => {
                let mut held = Vec::new();
                loop {
                    held.push(black_box(vec![1u8; 1 << 20]));
                }
            }
            "deep" => SaveVerdict::reject(Problem::new(deep(0).to_string())),
            "trap" => panic!("stub panic"),
            "bad-verdict" => SaveVerdict::reject(Problem::new("At a field the collection lacks").at("no_such_field")),
            "read" => {
                let collection = write.after_field("code").and_then(|code| code.as_str()).unwrap_or("");
                SaveVerdict::reject(Problem::new(match records::find(collection, "", 10) {
                    Ok(found) => format!("found {}", found.len()),
                    Err(error) => error.name().to_owned(),
                }))
            }
            "clock" => SaveVerdict::set("note", wall_clock()),
            "log" => {
                log::debug("stub debug");
                log::info("stub info");
                log::warn("stub warn");
                log::error("stub error");
                SaveVerdict::Allow
            }
            _ => SaveVerdict::Allow,
        }
    }

    fn before_delete(write: &Write) -> DeleteVerdict {
        match name(write) {
            "keep" => DeleteVerdict::reject(Problem::new("The stub keeps this record").code("STUB_KEPT")),
            "conflict" => DeleteVerdict::Conflict(conflict()),
            "trap" => panic!("stub panic"),
            _ => DeleteVerdict::Allow,
        }
    }

    fn validate(write: &Write) -> Vec<Problem> {
        if write.after_field("code").and_then(|code| code.as_str()) == Some("bad") {
            vec![Problem::new("The code is bad").at("code").code("STUB_BAD_CODE")]
        } else {
            Vec::new()
        }
    }
}

#[allow(unsafe_code, reason = "the world's exported functions are `unsafe extern \"C\"`")]
mod export {
    kn_extension::export!(super::Stub);
}
