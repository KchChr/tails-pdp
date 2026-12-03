//! Event-driven re-evaluation of open file descriptors.
//!
//! [`run_userspace_pep`] responds to policy and attribute activations and relevant
//! time boundaries. It scans `/proc`, evaluates open FDs, and attempts to close
//! those that violate policy. Revocation is implemented only on x86_64 Linux.
//! It requires root or suitable ptrace permissions. FD reuse, process changes,
//! and existing memory mappings can race with the scan and revocation.
//! A successful scan or race test cannot establish freedom from all races.

mod fd_revoker;
mod pep;

pub use pep::run_userspace_pep;
