//! Measurement markers for receipt, activation, and FD re-evaluation.

//! Opt-in measurement markers. Linux CLOCK_MONOTONIC matches Python monotonic_ns.
use std::sync::OnceLock;

/// On Linux, writes a monotonic timestamp to stderr when `TAILS_PDP_TIMING=1`.
///
/// `event` identifies the phase and `generation` identifies the state. The setting
/// is cached on the first call. The call has no effect when disabled or outside
/// Linux, and ignores clock read errors. Markers add measurement overhead and
/// are comparable to Python's `monotonic_ns` on the same system.
pub fn mark(event: &str, generation: u32) {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    if !*ENABLED.get_or_init(|| std::env::var("TAILS_PDP_TIMING").as_deref() == Ok("1")) {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let mut ts = std::mem::MaybeUninit::<libc::timespec>::uninit();
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, ts.as_mut_ptr()) } == 0 {
            let ts = unsafe { ts.assume_init() };
            let ns = ts.tv_sec as u128 * 1_000_000_000 + ts.tv_nsec as u128;
            eprintln!("PDP_TIMING event={event} ns={ns} generation={generation}");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (event, generation);
}
