// A `PendingReceipt` becomes an `OutboxReceipt` only through `Outbox::commit` of its own
// transaction (spec p1/05 C26).
use kn_outbox::{OutboxReceipt, PendingReceipt};

fn receipt_without_commit(pending: PendingReceipt) -> OutboxReceipt {
    pending.into()
}

fn main() {}
