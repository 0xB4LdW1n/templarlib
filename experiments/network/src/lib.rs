#![cfg(any(feature = "tor", feature = "block-filters"))]
//! Network-only runtime for opt-in Bitcoin transports. No wallet or AppState
//! is moved into a task. The caller applies each result under the engine lock.
use std::io;
use tokio::runtime::{Builder, Runtime};

#[cfg(feature = "tor")]
mod tor;
#[cfg(feature = "tor")]
pub use tor::TorStatus;
#[cfg(feature = "block-filters")]
mod filters;
#[cfg(feature = "block-filters")]
pub use filters::{FilterProgress, FilterRequest};

/// Construct outside the wallet lock and reuse across syncs.
pub struct NetworkService {
    runtime: Runtime,
    #[cfg(feature = "tor")]
    tor: Option<tor::Session>,
}

impl NetworkService {
    pub fn new() -> io::Result<Self> {
        // Arti and Electrum enable different rustls providers. Respect a
        // host's explicit choice, otherwise use the wallet's ring provider.
        #[cfg(feature = "tor")]
        let _ = rustls::crypto::ring::default_provider().install_default();
        Ok(Self {
            runtime: Builder::new_multi_thread()
                .worker_threads(2)
                .thread_name("templar-network")
                .enable_all()
                .build()?,
            #[cfg(feature = "tor")]
            tor: None,
        })
    }
}
