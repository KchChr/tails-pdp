//! Loading and tail-call configuration for the file-open LSM program.
//!
//! [`LSM_PROGRAMS`] lists all programs to load. Only the entry hook is attached.
//! [`FILE_OPEN_TAIL_PROGRAMS`] chains the other programs through tail calls.
//! The runtime executable initializes maps and configuration before attaching the hook.
//! Execution requires Linux with BPF LSM and BTF support and suitable permissions.

/// Tail-call slot for static evaluation.
pub const TAIL_IDX_FILE_OPEN_STATIC: u32 = 0;
/// Tail-call slot for time and attribute evaluation.
pub const TAIL_IDX_FILE_OPEN_STREAM: u32 = 1;
/// Tail-call slot for the deny-overrides combiner.
pub const TAIL_IDX_FILE_OPEN_COMBINE: u32 = 2;
/// LSM program to load, its target hook, and whether to attach it.
pub struct LsmProgramSpec {
    /// Symbol name in the embedded eBPF object.
    pub name: &'static str,
    /// Kernel LSM hook used for loading and verifier checks.
    pub hook: &'static str,
    /// When `true`, attaches the program directly. Tail-call stages remain unattached.
    pub attach: bool,
}

/// All file-open programs to load, including the three tail-call stages.
pub const LSM_PROGRAMS: [LsmProgramSpec; 4] = [
    LsmProgramSpec {
        name: "file_open",
        hook: "file_open",
        attach: true,
    },
    LsmProgramSpec {
        name: "evaluate_file_open_static_policies",
        hook: "file_open",
        attach: false,
    },
    LsmProgramSpec {
        name: "evaluate_file_open_stream_policies",
        hook: "file_open",
        attach: false,
    },
    LsmProgramSpec {
        name: "combine_file_open",
        hook: "file_open",
        attach: false,
    },
];

/// Jump-table slots mapped to eBPF program names. Must match the kernel-side constants.
pub const FILE_OPEN_TAIL_PROGRAMS: [(u32, &str); 3] = [
    (
        TAIL_IDX_FILE_OPEN_STATIC,
        "evaluate_file_open_static_policies",
    ),
    (
        TAIL_IDX_FILE_OPEN_STREAM,
        "evaluate_file_open_stream_policies",
    ),
    (TAIL_IDX_FILE_OPEN_COMBINE, "combine_file_open"),
];
