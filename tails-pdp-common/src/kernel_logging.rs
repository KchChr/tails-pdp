//! Shared logging modes for the userspace switch and kernel output.

/// Values of the unpinned `DEBUG_LOGGING` map.
///
/// The existing value 1 still enables verbose debug logging. The reduced
/// deny-only mode suppresses messages before calling `bpf_printk`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum KernelLogMode {
    /// Disables kernel debug output. This is the default.
    Off = 0,
    /// Includes all diagnostic messages, including permits and intermediate results.
    Verbose = 1,
    /// Includes only final denials and failed tail calls.
    Deny = 2,
}

impl KernelLogMode {
    /// Parses `TAILS_PDP_EBPF_DEBUG`, including existing boolean values.
    pub fn from_setting(value: Option<&str>) -> Self {
        match value {
            None
            | Some(
                "" | "0" | "false" | "False" | "FALSE" | "off" | "Off" | "OFF" | "no" | "No" | "NO",
            ) => Self::Off,
            Some("deny" | "deny-only") => Self::Deny,
            Some(_) => Self::Verbose,
        }
    }

    /// Decodes the map value. Unknown values disable output.
    #[inline(always)]
    pub const fn from_raw(value: u32) -> Self {
        match value {
            1 => Self::Verbose,
            2 => Self::Deny,
            _ => Self::Off,
        }
    }

    /// Whether to log permits, UIDs, and intermediate evaluation results.
    #[inline(always)]
    pub const fn logs_verbose(self) -> bool {
        matches!(self, Self::Verbose)
    }

    /// Whether to log final denials and tail-call failures.
    #[inline(always)]
    pub const fn logs_denials(self) -> bool {
        matches!(self, Self::Verbose | Self::Deny)
    }
}

#[cfg(test)]
mod tests {
    use super::KernelLogMode;

    #[test]
    fn old_boolean_settings_keep_their_meaning() {
        assert_eq!(KernelLogMode::from_setting(None), KernelLogMode::Off);
        for value in [
            "", "0", "false", "False", "FALSE", "off", "Off", "OFF", "no", "No", "NO",
        ] {
            assert_eq!(KernelLogMode::from_setting(Some(value)), KernelLogMode::Off);
        }
        for value in ["1", "true", "yes", "verbose", "other"] {
            assert_eq!(
                KernelLogMode::from_setting(Some(value)),
                KernelLogMode::Verbose
            );
        }
    }

    #[test]
    fn deny_mode_suppresses_verbose_events_but_keeps_denials() {
        for value in ["deny", "deny-only"] {
            let mode = KernelLogMode::from_setting(Some(value));
            assert_eq!(mode, KernelLogMode::Deny);
            assert_eq!(KernelLogMode::from_raw(mode as u32), mode);
            assert!(!mode.logs_verbose());
            assert!(mode.logs_denials());
        }
        assert!(KernelLogMode::Verbose.logs_verbose());
        assert!(KernelLogMode::Verbose.logs_denials());
    }

    #[test]
    fn disabled_and_unknown_map_values_emit_nothing() {
        for value in [0, 3, u32::MAX] {
            let mode = KernelLogMode::from_raw(value);
            assert!(!mode.logs_verbose());
            assert!(!mode.logs_denials());
        }
        assert_eq!(KernelLogMode::from_raw(1), KernelLogMode::Verbose);
    }
}
