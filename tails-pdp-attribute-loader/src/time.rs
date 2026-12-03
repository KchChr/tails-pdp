//! Writes wall-clock time in Unix seconds to the shared `CURRENT_TIME` map.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Context;
use aya::maps::{Array, MapData};
use tails_pdp_userspace_common::open_pinned_array;
use tokio::time::{self, Duration};

fn current_unix_timestamp() -> anyhow::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before UNIX_EPOCH")?
        .as_secs())
}

/// Opens the existing `CURRENT_TIME` array map holding `u64` Unix seconds in slot 0.
///
/// # Errors
///
/// Returns errors for missing or unreadable pins and incompatible map types.
pub fn open_current_time_map() -> anyhow::Result<Array<MapData, u64>> {
    open_pinned_array("CURRENT_TIME")
}

/// Writes the current wall-clock time as Unix seconds to slot 0 of the supplied map.
///
/// # Errors
///
/// Returns an error if the clock is before the Unix epoch or the map write fails.
pub fn write_current_time(current_time: &mut Array<MapData, u64>) -> anyhow::Result<()> {
    current_time
        .set(0, current_unix_timestamp()?, 0)
        .context("failed to write CURRENT_TIME[0]")?;
    Ok(())
}

/// Updates the exclusively borrowed time map once at startup and every second thereafter.
///
/// The map uses wall-clock time. The shared policy logic derives its UTC
/// components from those Unix seconds.
///
/// # Errors
///
/// A clock read or map write error ends the task.
pub async fn run_current_time_updater(
    current_time: &mut Array<MapData, u64>,
) -> anyhow::Result<()> {
    let mut ticker = time::interval(Duration::from_secs(1));

    write_current_time(current_time)?;

    loop {
        ticker.tick().await;
        write_current_time(current_time)?;
    }
}
