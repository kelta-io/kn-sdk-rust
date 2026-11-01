//! Compile-time half of C26 (spec p1/05): an `OutboxReceipt` exists only after the enqueuing
//! transaction committed. Each `ui/fail/*.rs` must fail with the error recorded next to it.
//!
//! Regenerate the `.stderr` files after a toolchain bump with `TRYBUILD=overwrite`.

#[test]
fn receipt_needs_commit() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/fail/*.rs");
}
