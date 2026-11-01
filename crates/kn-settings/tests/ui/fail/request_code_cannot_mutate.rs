// Request code holds a `Settings` or a `View`. It cannot change what they hold: the caches have
// no public mutating method, a `ConfigDelivery` cannot be made outside kn-nats, and a view's
// registry is read-only.
use std::sync::Arc;

use kn_settings::{Registry, Settings, View};

fn request(settings: &Settings, view: &View, registry: Arc<Registry>) {
    let fake = kn_nats::config::ConfigDelivery::reloaded();
    settings.registry = registry;
    view.registry().definitions.clear();
    let _ = (settings, view, fake);
}

fn main() {}
