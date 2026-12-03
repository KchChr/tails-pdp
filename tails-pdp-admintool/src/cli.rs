//! Read-only CLI commands with configurable map and source paths.
//!
//! Source directories supply names for display. The tool leaves runtime
//! configuration and policies untouched.

use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Default pin for static policies.
pub const DEFAULT_FILE_OPEN_STATIC_PIN_PATH: &str =
    "/sys/fs/bpf/tails-pdp/FILE_OPEN_STATIC_POLICIES";
/// Default pin for stream policies.
pub const DEFAULT_FILE_OPEN_STREAM_PIN_PATH: &str =
    "/sys/fs/bpf/tails-pdp/FILE_OPEN_STREAM_POLICIES";
/// Default pin holding the active policy generation.
pub const DEFAULT_POLICY_GENERATION_PIN_PATH: &str = "/sys/fs/bpf/tails-pdp/POLICY_GENERATION";
/// Default pin holding the active attribute generation.
pub const DEFAULT_ATTRIBUTE_GENERATION_PIN_PATH: &str =
    "/sys/fs/bpf/tails-pdp/ATTRIBUTE_GENERATION";
/// Default pin for structured attributes.
pub const DEFAULT_ATTRIBUTES_PIN_PATH: &str = "/sys/fs/bpf/tails-pdp/ATTRIBUTES";
/// Default directory for resolving policy names.
pub const DEFAULT_POLICY_DIRECTORY: &str = "policies";
/// Default directory for resolving attribute names.
pub const DEFAULT_ATTRIBUTES_DIRECTORY: &str = "attributes";

#[derive(Parser, Debug)]
#[command(
    name = "tails-pdp-admintool",
    arg_required_else_help = true,
    about = "Liest die aktuell geladenen tails-pdp Policies und Attribute aus gepinnten eBPF-Maps."
)]
/// Selects maps and source files for a read-only display command.
pub struct Cli {
    #[arg(long, default_value = DEFAULT_FILE_OPEN_STATIC_PIN_PATH)]
    /// Path to the static policy array to open for reading.
    pub file_open_static_pin_path: PathBuf,

    #[arg(long, default_value = DEFAULT_FILE_OPEN_STREAM_PIN_PATH)]
    /// Path to the stream policy array to open for reading.
    pub file_open_stream_pin_path: PathBuf,

    #[arg(long, default_value = DEFAULT_POLICY_GENERATION_PIN_PATH)]
    /// Path to the policy generation map used to select the active bank.
    pub policy_generation_pin_path: PathBuf,

    #[arg(long, default_value = DEFAULT_ATTRIBUTE_GENERATION_PIN_PATH)]
    /// Path to the attribute generation map used to select the active bank.
    pub attribute_generation_pin_path: PathBuf,

    #[arg(long, default_value = DEFAULT_ATTRIBUTES_PIN_PATH)]
    /// Path to the structured attribute hash map.
    pub attributes_pin_path: PathBuf,

    #[arg(long, default_value = DEFAULT_POLICY_DIRECTORY)]
    /// Policy source files used only to resolve display names.
    pub policy_dir: PathBuf,

    #[arg(long, default_value = DEFAULT_ATTRIBUTES_DIRECTORY)]
    /// Attribute source files used only to resolve display names.
    pub attributes_dir: PathBuf,

    #[command(subcommand)]
    /// Selected read-only view.
    pub command: Command,
}

#[derive(Subcommand, Debug)]
/// Supported read-only CLI commands.
pub enum Command {
    /// Shows the inventory of loaded maps.
    Show,
    /// Shows the active state.
    ShowActive,
    /// Shows the selected policies.
    ShowPolicies,
    /// Shows the selected attributes.
    ShowAttributes,
}
