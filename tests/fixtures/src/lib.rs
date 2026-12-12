//! Shared neutral test fixtures for Vexrs workspace crates.
//!
//! Never depends on `examples/` and is marked `publish = false`.

use std::path::Path;

/// Absolute path to the valid `fixture.v1` `.proto` fixture directory.
pub const PROTO_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/proto");

/// Absolute path to the intentionally invalid `.proto` fixture directory for negative tests.
pub const INVALID_PROTO_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/invalid_proto");

/// Returns the valid `.proto` fixture directory path.
pub fn proto_dir() -> &'static Path {
    Path::new(PROTO_DIR)
}

/// Returns the invalid `.proto` fixture directory path for negative tests.
pub fn invalid_proto_dir() -> &'static Path {
    Path::new(INVALID_PROTO_DIR)
}
