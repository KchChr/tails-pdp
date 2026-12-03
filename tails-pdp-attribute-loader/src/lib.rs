//! Maintains the time and structured attributes used by file-open stream policies.
//!
//! The time map holds Unix seconds. [`AttributeMaps`] owns the hash map and
//! active generation. New file contents are validated before switching banks.
//! The namespace and object identity distinguish system, UID, and resource attributes.
//! Map operations require existing Linux BPF pins and suitable permissions.
//! An initial load failure prevents the runtime from starting. Invalid later
//! updates are logged and leave the active generation unchanged.

mod stream_attributes;
mod time;

pub use stream_attributes::{
    AttributeMaps, default_stream_attributes_directory, open_attribute_maps, run_attribute_updater,
    write_current_attributes,
};
pub use time::{open_current_time_map, run_current_time_updater, write_current_time};
