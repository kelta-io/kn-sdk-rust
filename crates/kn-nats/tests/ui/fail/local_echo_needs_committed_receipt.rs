// The writing process's own delivery takes an `OutboxReceipt`, which exists only after the
// enqueuing transaction committed (spec p1/05 C26; spec p1/03 C17).
use kn_db::TenantTx;
use kn_outbox::{Outbox, OutboxMessage};

async fn echo_before_commit(outbox: &Outbox, tx: &mut TenantTx<'_>, msg: OutboxMessage) {
    let pending = outbox.enqueue(tx, msg).await.unwrap();
    let _ = kn_nats::config::local_echo(&pending);
}

fn main() {}
