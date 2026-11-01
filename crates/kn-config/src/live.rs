use std::fmt;
use std::sync::Arc;

/// A runtime setting a library reads at each use (spec p1/04 C17): every knob that is not a
/// bootstrap value can change while the process runs, so a library never keeps a copy.
///
/// A service builds one from its settings handle in `main()`
/// (`Live::from_fn(move || settings.platform_u64("…"))`); a test or a library default uses a
/// fixed value (`Live::fixed(value)`, or `value.into()`).
pub struct Live<T>(Arc<dyn Fn() -> T + Send + Sync>);

impl<T> Live<T> {
    /// A value read from `read` at every use. `read` must not block or do I/O: it runs on the
    /// path that needs the value.
    pub fn from_fn(read: impl Fn() -> T + Send + Sync + 'static) -> Self {
        Self(Arc::new(read))
    }

    /// The current value.
    pub fn get(&self) -> T {
        (self.0)()
    }

    /// A live value derived from this one.
    pub fn map<U>(&self, f: impl Fn(T) -> U + Send + Sync + 'static) -> Live<U>
    where
        T: 'static,
    {
        let inner = self.0.clone();
        Live(Arc::new(move || f(inner())))
    }
}

impl<T: Clone + Send + Sync + 'static> Live<T> {
    /// A value that never changes.
    pub fn fixed(value: T) -> Self {
        Self(Arc::new(move || value.clone()))
    }
}

impl<T: Clone + Send + Sync + 'static> From<T> for Live<T> {
    fn from(value: T) -> Self {
        Self::fixed(value)
    }
}

impl<T> Clone for Live<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<T: fmt::Debug> fmt::Debug for Live<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Live").field(&self.get()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    #[test]
    fn reads_at_every_use() {
        let source = Arc::new(AtomicU64::new(1));
        let read = source.clone();
        let live = Live::from_fn(move || read.load(Ordering::Relaxed));
        let doubled = live.map(|v| v * 2);
        assert_eq!((live.get(), doubled.get()), (1, 2));
        source.store(5, Ordering::Relaxed);
        assert_eq!((live.get(), doubled.get()), (5, 10));
        let fixed: Live<u64> = 7.into();
        assert_eq!(fixed.get(), 7);
        assert_eq!(format!("{fixed:?}"), "Live(7)");
    }
}
