//! Library exports for `patmat`, exposing the shared desktop-profile framework
//! (`patmat::desktop`) to both the `patmat-rs` binary and per-product integration tests
//! (`tests/desktop_<product>.rs`).
//!
//! Architectural boundary (ruling #83): `patmat::desktop` contains ONLY profile metadata,
//! launch-chain provenance policy evaluation, conversation-key extraction, and registration
//! planning. It has NO access to daemon state, credential files, SQLite storage, or host
//! adapters.

pub mod desktop;
pub mod service_windows;
pub mod sys_windows;
pub mod transport_windows;
pub mod windows_auth;
