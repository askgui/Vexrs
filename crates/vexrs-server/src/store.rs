//! Shared contracts and failure/deployment policies for server state stores.

use std::fmt;

/// Error returned by a state store backend (`IdempotencyStore`, `RateLimiter`, `RoleCache`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    message: String,
}

impl StoreError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for StoreError {}

/// Policy applied by the gate when a shared store backend fails at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreFailurePolicy {
    /// Fail closed (default): deny the request with `Unavailable` and emit a `SecurityEvent`.
    #[default]
    FailClosed,
    /// Fail open: emit a `SecurityEvent` and allow the request to proceed without the store.
    FailOpen,
}

/// Deployment topology verified at boot (`Vexrs::builder().build()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DeploymentMode {
    /// Single server process: in-memory stores (`InMemory*`) are permitted.
    #[default]
    SingleInstance,
    /// Multi-instance / replicated deployment: in-memory stores are rejected at boot.
    MultiInstance,
}
