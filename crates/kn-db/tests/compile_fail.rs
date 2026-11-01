//! Compile-time half of tenant isolation (spec p1/02, R6, R7, C1, C7) and of the DDL session's
//! scope (spec p1/07 Q4). Each `ui/fail/*.rs` must fail to compile with the error recorded next
//! to it; `ui/pass/*.rs` shows the intended usage compiles, so the failures are about the types,
//! not a broken fixture.
//!
//! Regenerate the `.stderr` files after a toolchain bump with `TRYBUILD=overwrite`.

#[test]
fn tenant_isolation_is_enforced_by_the_type_system() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/pass/*.rs");
    t.compile_fail("tests/ui/fail/*.rs");
}
