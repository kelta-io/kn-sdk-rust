/// An error from `kn-nats`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NatsError {
    /// A bootstrap value the client refuses.
    #[error("{0}")]
    Config(String),

    /// Connecting, draining or a timeout on either.
    #[error("NATS connection: {0}")]
    Connect(String),

    /// A stream is missing, differs from its declaration in a way `provision-streams` cannot
    /// fix, or a stream request failed.
    #[error("{0}")]
    Stream(String),

    /// Creating or reading a consumer failed.
    #[error("NATS consumer: {0}")]
    Consumer(String),
}

/// `Result` with [`NatsError`].
pub type Result<T, E = NatsError> = std::result::Result<T, E>;
