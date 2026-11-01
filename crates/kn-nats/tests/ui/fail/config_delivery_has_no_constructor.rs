// Only the dispatcher and `local_echo` make a `ConfigDelivery`, so a registry changes only on
// the broadcast or a committed write (kn-dev rule 3).
use kn_nats::config::{ConfigDelivery, ConfigRegistry};

async fn refresh_locally(registry: &ConfigRegistry<u32>) {
    let delivery = ConfigDelivery::default();
    let _ = registry.apply(&delivery, |n, _| async move { Ok::<_, ()>(*n + 1) }).await;
}

fn main() {}
