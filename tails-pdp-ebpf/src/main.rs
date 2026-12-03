//! Kernel binary with the file-open LSM hook and a verifier-bounded tail-call chain.
//!
//! Shared ABI types come from `tails-pdp-common`. Request extraction uses
//! generated kernel types from `vmlinux`. Aya builds the object, which is
//! embedded in the userspace runtime and runs in kernel context.

#![no_std]
#![no_main]
#![allow(unsafe_op_in_unsafe_fn)]

mod helpers;
mod hooks;
mod logging;
mod maps;
mod policies;
mod vmlinux;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
