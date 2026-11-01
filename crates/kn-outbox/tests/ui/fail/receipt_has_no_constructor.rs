// No public constructor: a receipt cannot be made up.
use kn_outbox::OutboxReceipt;

fn made_up() -> OutboxReceipt {
    OutboxReceipt::default()
}

fn main() {}
