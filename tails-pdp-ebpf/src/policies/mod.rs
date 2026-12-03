//! Static and stream policy evaluation followed by deny-overrides.
//!
//! The stages pass per-CPU entitlement flags and the policy generation.
//! Bounded loops keep map evaluation within the kernel verifier's limits.

pub mod combine;
pub mod decision;
pub mod file_open_static_policies;
pub mod file_open_stream_policies;
