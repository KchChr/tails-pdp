//! Library target of the eBPF crate for Cargo metadata and workspace builds.
//!
//! The kernel implementation lives in the separate binary at `src/main.rs` and
//! its modules for request extraction, maps, policy evaluation, and deny-overrides.
//! Aya builds this `no_std` program for BPF, and the runtime embeds the object.
//! The library target provides no runtime API.

#![no_std]

// This file exists to enable the library target.
