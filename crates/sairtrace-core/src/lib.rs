//! Platform-independent domain and safety policy for SairTrace.
//!
//! Device contracts live here; concrete transport and desktop integrations
//! remain in separate adapter crates.

#![forbid(unsafe_code)]

pub mod application;
pub mod detection;
pub mod device;
pub mod permission;
