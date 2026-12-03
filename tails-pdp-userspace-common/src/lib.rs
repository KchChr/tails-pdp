//! Shared Linux infrastructure for the loaders, admin tool, and userspace PEP.
//!
//! Map helpers use [`BPF_PIN_DIRECTORY`]. [`fs_watch`] watches relevant file
//! publications and deletions. [`timing`] provides optional measurement markers.
//! [`EnforcementTrigger`] carries activation and time events. The bounded
//! channel coalesces pending activations and can drop individual notifications.

use std::path::{Path, PathBuf};

use anyhow::Context;
use aya::{
    Pod,
    maps::{Array, HashMap, Map, MapData},
};
use tokio::sync::mpsc;

/// Asynchronous Linux inotify watcher for file-based configuration publication.
pub mod fs_watch;
/// Opt-in monotonic timestamps for instrumented evaluation.
pub mod timing;

/// A successfully activated state that requires the userspace PEP to re-evaluate open files.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EnforcementTrigger {
    /// A new policy generation is active after a complete write.
    PolicyGenerationActivated {
        /// Policy generation active after the bank switch.
        generation: u32,
    },
    /// A new attribute generation is active after a complete write.
    AttributeGenerationActivated {
        /// Attribute generation active after the bank switch.
        generation: u32,
    },
    /// A relevant time boundary computed by the PEP has been reached.
    TimeConditionChanged {
        /// Scheduled time boundary in Unix seconds.
        unix_seconds: u64,
    },
}

/// One pending activation trigger suffices because the scan reads the active state.
pub const ENFORCEMENT_TRIGGER_CHANNEL_CAPACITY: usize = 1;

/// Queues a re-evaluation request without allowing unbounded update backlogs.
///
/// A full channel already represents a pending re-evaluation. Dropping the newer notification is
/// safe because the PEP reads the active map generations at the beginning of its next scan.
///
/// # Return value and errors
///
/// `Ok(true)` queues the trigger. `Ok(false)` coalesces it with an activation
/// already pending. A closed channel returns an error.
/// The call returns without waiting for the FD scan to run or succeed.
pub fn notify_enforcement(
    sender: &mpsc::Sender<EnforcementTrigger>,
    trigger: EnforcementTrigger,
) -> anyhow::Result<bool> {
    match sender.try_send(trigger) {
        Ok(()) => Ok(true),
        Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            anyhow::bail!("userspace PEP trigger channel is closed")
        }
    }
}

/// Shared absolute pin directory for all persistent prototype maps.
pub const BPF_PIN_DIRECTORY: &str = "/sys/fs/bpf/tails-pdp";

/// Builds the path of a known map name under the pin directory.
///
/// The caller supplies trusted map names. This helper performs no path sanitization.
pub fn pinned_map_path(map_name: &str) -> PathBuf {
    Path::new(BPF_PIN_DIRECTORY).join(map_name)
}

/// Opens an existing pin as an Aya array with value type `T`.
///
/// # Errors
///
/// Returns errors for inaccessible or missing pins and incompatible array or value types.
/// The `Pod` type `T` must match the shared ABI fields.
pub fn open_pinned_array<T: Pod>(map_name: &str) -> anyhow::Result<Array<MapData, T>> {
    let pin_path = pinned_map_path(map_name);
    let map_data = MapData::from_pin(&pin_path)
        .with_context(|| format!("failed to open pinned map '{}'", pin_path.display()))?;
    Array::try_from(Map::Array(map_data))
        .with_context(|| format!("failed to open {map_name} as array map"))
}

/// Opens an existing pin as an Aya hash map with key `K` and value `V`.
///
/// # Errors
///
/// Returns errors for pin access and incompatible map, key, or value types.
/// `K` and `V` must exactly match the map layouts.
pub fn open_pinned_hash_map<K: Pod, V: Pod>(
    map_name: &str,
) -> anyhow::Result<HashMap<MapData, K, V>> {
    let pin_path = pinned_map_path(map_name);
    let map_data = MapData::from_pin(&pin_path)
        .with_context(|| format!("failed to open pinned map '{}'", pin_path.display()))?;
    HashMap::try_from(Map::HashMap(map_data))
        .with_context(|| format!("failed to open {map_name} as hash map"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_trigger_channel_coalesces_without_growing() {
        let (sender, mut receiver) = mpsc::channel(ENFORCEMENT_TRIGGER_CHANNEL_CAPACITY);
        assert!(
            notify_enforcement(
                &sender,
                EnforcementTrigger::PolicyGenerationActivated { generation: 1 }
            )
            .expect("first trigger")
        );
        assert!(
            !notify_enforcement(
                &sender,
                EnforcementTrigger::AttributeGenerationActivated { generation: 2 }
            )
            .expect("full channel is coalesced")
        );
        assert_eq!(
            receiver.try_recv().expect("queued trigger"),
            EnforcementTrigger::PolicyGenerationActivated { generation: 1 }
        );
        assert!(receiver.try_recv().is_err());
    }

    #[test]
    fn closed_trigger_channel_is_an_error() {
        let (sender, receiver) = mpsc::channel(ENFORCEMENT_TRIGGER_CHANNEL_CAPACITY);
        drop(receiver);
        assert!(
            notify_enforcement(
                &sender,
                EnforcementTrigger::PolicyGenerationActivated { generation: 1 }
            )
            .is_err()
        );
    }
}
