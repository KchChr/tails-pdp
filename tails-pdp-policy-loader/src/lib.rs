//! Validates policy files and activates kernel map banks by generation.
//!
//! [`PolicyDirectorySync`] loads `.policy` files recursively from the policy
//! directory under the working directory, translates supported file-open rules,
//! and activates a prepared bank. Invalid later updates preserve the last valid
//! generation. Initial failures and PEP notification failures are returned.
//! [`verify_pinned_map_layouts`] checks existing pins before eBPF loading.
//! The map interface requires Linux and suitable permissions.

mod policy_loader;
mod policy_source;

pub use policy_loader::verify_pinned_map_layouts;
pub use policy_source::{PolicyDirectorySync, default_policy_directory};
