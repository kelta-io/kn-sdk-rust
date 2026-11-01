//! Compile-time half of the registry rule (spec p1/05 C26; spec p1/03 C17): a configuration
//! registry changes only through a `ConfigDelivery`, and the writer's own delivery needs a
//! committed `OutboxReceipt`. Each `ui/fail/*.rs` must fail with the error recorded next to it.
//!
//! Regenerate the `.stderr` files after a toolchain bump with `TRYBUILD=overwrite`.

#[test]
fn config_registry_changes_only_through_deliveries() {
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/ui/fail/*.rs");
}
