//! Shared data representation and pure policy logic for eBPF and userspace.
//!
//! This crate is `no_std`. The `user` feature adds Aya map types and Linux/Unix
//! file identity resolution. The crate defines the binary map interface.
//! Field order, `repr(C)` padding, and enum values must agree on both sides.
//! Static rules match UID, command, and device/inode. Stream rules add time
//! conditions and structured attribute conditions. Deny overrides permit.
//!
//! # Example
//!
//! ```
//! use tails_pdp_common::{policy_bank_offset, DecisionState, Entitlement};
//! assert_eq!(policy_bank_offset(1), 16);
//! let mut decision = DecisionState::empty_for_generation(1);
//! decision.record(Entitlement::Permit);
//! decision.record(Entitlement::Deny);
//! assert_eq!(decision.lsm_return_value(), -1);
//! ```
//!
//! # Limitations
//!
//! Replacing a file can change the identity associated with its path. String
//! attributes are compared using noncryptographic hashes. Missing or unmatched
//! conditions yield no policy match, which is distinct from a deny decision.

#![no_std]

#[cfg(any(feature = "user", test))]
extern crate std;

pub mod kernel_logging;

/// Size of the fixed Linux command field in bytes, including the trailing NUL.
pub const COMMAND_LEN: usize = 16;
/// Linux task comm reserves one byte of its fixed-size field for the trailing NUL.
pub const COMMAND_MAX_BYTES: usize = COMMAND_LEN - 1;
/// Maximum size of the stored resource path in bytes.
pub const RESOURCE_LEN: usize = 64;
/// UID wildcard that matches any requesting user.
pub const ANY_SUBJECT: u32 = u32::MAX;

/// Maximum number of active rules per policy type and generation.
pub const MAX_POLICIES: u32 = 16;
/// Number of policy banks that alternate between active and writable.
pub const POLICY_BANK_COUNT: u32 = 2;
/// Number of map slots per policy bank.
pub const POLICY_BANK_SIZE: u32 = MAX_POLICIES;
/// Total array capacity across both policy banks.
pub const POLICY_MAP_MAX_ENTRIES: u32 = POLICY_BANK_COUNT * POLICY_BANK_SIZE;
/// Capacity of the map holding the active policy generation.
pub const POLICY_GENERATION_MAX_ENTRIES: u32 = 1;
/// Number of generation-based attribute banks.
pub const ATTRIBUTE_BANK_COUNT: u32 = 2;
/// Total capacity of the attribute hash map across both banks.
pub const ATTRIBUTE_MAP_MAX_ENTRIES: u32 = 1024;
/// Capacity of the map holding the active attribute generation.
pub const ATTRIBUTE_GENERATION_MAX_ENTRIES: u32 = 1;
/// Maximum number of structured conditions per stream policy.
pub const MAX_ATTRIBUTE_CONDITIONS: usize = 4;
/// Minimum valid value of `system.defcon`.
pub const DEFCON_MIN_LEVEL: u32 = 1;
/// Maximum valid value of `system.defcon`.
pub const DEFCON_MAX_LEVEL: u32 = 5;
/// Initial DEFCON value when the system attribute file is missing.
pub const DEFAULT_DEFCON_LEVEL: u32 = DEFCON_MAX_LEVEL;

/// Linux LSM return value used when this policy engine permits an operation.
pub const LSM_ALLOW: i32 = 0;
/// Linux LSM return value used when this policy engine denies an operation (`-EPERM`).
pub const LSM_DENY: i32 = -1;

/// Array capacity for static file-open rules, including the inactive bank.
pub const FILE_OPEN_STATIC_POLICY_MAX_ENTRIES: u32 = POLICY_MAP_MAX_ENTRIES;
/// Array capacity for stream file-open rules, including the inactive bank.
pub const FILE_OPEN_STREAM_POLICY_MAX_ENTRIES: u32 = POLICY_MAP_MAX_ENTRIES;

/// Starting slot of the policy bank selected by `generation`.
///
/// Even generations start at 0 and odd generations at [`POLICY_BANK_SIZE`].
pub const fn policy_bank_offset(generation: u32) -> u32 {
    (generation % POLICY_BANK_COUNT) * POLICY_BANK_SIZE
}

/// Bank identifier for the active attribute generation (generation modulo bank count).
pub const fn attribute_bank(generation: u32) -> u32 {
    generation % ATTRIBUTE_BANK_COUNT
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Result of a matching policy. [`DecisionState`] combines multiple results.
pub enum Entitlement {
    /// Allows the request unless another matching policy denies it.
    Permit = 0,
    /// Denies the request.
    Deny = 1,
}

impl Entitlement {
    /// Encodes the entitlement as a state flag: permit is 0 and deny is 1.
    ///
    /// Use [`DecisionState::lsm_return_value`] to obtain the Linux return value.
    pub const fn decision(self) -> i32 {
        match self {
            Self::Permit => 0,
            Self::Deny => 1,
        }
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Binary action code. The implemented action is `FileOpen = 1`.
pub enum PolicyAction {
    /// Opens a file. The ABI fixes this action code at 1.
    FileOpen = 1,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Time component of a stream condition. UTC values come from [`PolicyTime`].
pub enum StreamAttribute {
    /// Unix seconds, optionally reduced modulo a divisor.
    Time = 1,
    /// UTC hour.
    Hour = 2,
    /// UTC minute.
    Minute = 3,
    /// UTC second.
    Second = 4,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Comparison operator for numeric conditions. Strings support equality only.
pub enum StreamOperator {
    /// The left side is less than the right side.
    LessThan = 1,
    /// The left side is less than or equal to the right side.
    LessThanOrEqual = 2,
    /// Both sides are equal.
    Equal = 3,
    /// The left side is greater than or equal to the right side.
    GreaterThanOrEqual = 4,
    /// The left side is greater than the right side.
    GreaterThan = 5,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Attribute scope, which determines the object identity in the map key.
pub enum AttributeNamespace {
    /// Global attributes independent of the requested object.
    System = 1,
    /// Attributes of the requesting UID.
    Subject = 2,
    /// Attributes of the file identity.
    Resource = 3,
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Type tag for map values and policy conditions. Type mismatches fail to match.
pub enum AttributeValueKind {
    /// Unsigned numeric value.
    Number = 1,
    /// String hash.
    String = 2,
    /// Boolean value encoded as 0 or 1.
    Bool = 3,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Two deterministic 64-bit hash components for names and string values.
///
/// The hash is noncryptographic and can produce collisions.
pub struct AttributeHash {
    /// First 64-bit hash component.
    pub low: u64,
    /// Second 64-bit hash component.
    pub high: u64,
}

impl AttributeHash {
    /// Creates a zero hash for unused or disabled fields.
    pub const fn zero() -> Self {
        Self { low: 0, high: 0 }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Binary hash map key containing the bank, namespace, object identity, and attribute name hash.
///
/// Use [`attribute_object_ids`] to construct the matching object identity.
pub struct AttributeKey {
    /// Bank identifier selected by the generation.
    pub bank: u32,
    /// Numeric identifier of the attribute namespace.
    pub namespace: u32,
    /// First object identifier: 0, UID, or kernel device number, depending on the namespace.
    pub object_id_primary: u64,
    /// Second object identifier: resource inode or 0.
    pub object_id_secondary: u64,
    /// Hash of the attribute name without the namespace prefix.
    pub name_hash: AttributeHash,
}

impl AttributeKey {
    /// Builds a map key. `bank` selects the generation. The namespace and both
    /// object identifiers must agree with [`attribute_object_ids`].
    pub const fn new(
        bank: u32,
        namespace: AttributeNamespace,
        object_id_primary: u64,
        object_id_secondary: u64,
        name_hash: AttributeHash,
    ) -> Self {
        Self {
            bank,
            namespace: namespace as u32,
            object_id_primary,
            object_id_secondary,
            name_hash,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Binary value selected by `kind`: a number, a boolean encoded in the numeric field, or a string hash.
pub struct AttributeValue {
    /// Type tag of the encoded value.
    pub kind: AttributeValueKind,
    /// Explicit ABI padding initialized to zero by the constructors.
    pub _pad: [u8; 7],
    /// Numeric value or boolean encoded as 0 or 1. Unused for string values.
    pub number: u64,
    /// Hash of a string value. Unused for numbers and booleans.
    pub hash: AttributeHash,
}

impl AttributeValue {
    /// Encodes an unsigned number and leaves the unused hash field zeroed.
    pub const fn number(value: u64) -> Self {
        Self {
            kind: AttributeValueKind::Number,
            _pad: [0; 7],
            number: value,
            hash: AttributeHash::zero(),
        }
    }

    /// Encodes `false` as 0 and `true` as 1 using the boolean type tag.
    pub const fn bool(value: bool) -> Self {
        Self {
            kind: AttributeValueKind::Bool,
            _pad: [0; 7],
            number: value as u64,
            hash: AttributeHash::zero(),
        }
    }

    /// Encodes a string hash computed by [`attribute_hash`].
    ///
    /// The kernel map stores only the string hash.
    pub const fn string(hash: AttributeHash) -> Self {
        Self {
            kind: AttributeValueKind::String,
            _pad: [0; 7],
            number: 0,
            hash,
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Binary structured policy condition. Only slots below the condition count are active.
pub struct AttributeCondition {
    /// Numeric identifier of the attribute namespace.
    pub namespace: AttributeNamespace,
    /// Comparison operator to apply.
    pub operator: StreamOperator,
    /// Expected attribute value type.
    pub value_kind: AttributeValueKind,
    /// Explicit ABI padding initialized to zero by the constructors.
    pub _pad: [u8; 5],
    /// Hash of the attribute name without the namespace prefix.
    pub name_hash: AttributeHash,
    /// Numeric right-hand operand, including encoded booleans.
    pub value_number: u64,
    /// String hash of the right-hand operand.
    pub value_hash: AttributeHash,
}

impl AttributeCondition {
    /// Initializes an unused condition slot to zero.
    ///
    /// The policy's condition count determines whether a slot is evaluated.
    pub const fn disabled() -> Self {
        Self {
            namespace: AttributeNamespace::System,
            operator: StreamOperator::Equal,
            value_kind: AttributeValueKind::Number,
            _pad: [0; 5],
            name_hash: AttributeHash::zero(),
            value_number: 0,
            value_hash: AttributeHash::zero(),
        }
    }
}

/// Hashes the UTF-8 bytes of an attribute name or string value identically on both sides.
pub fn attribute_hash(value: &str) -> AttributeHash {
    attribute_hash_bytes(value.as_bytes())
}

/// Computes two deterministic FNV-based 64-bit components using wrapping arithmetic.
///
/// The function hashes `bytes` as supplied, without normalization, and provides
/// no cryptographic collision resistance.
pub fn attribute_hash_bytes(bytes: &[u8]) -> AttributeHash {
    const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut low = 0xcbf2_9ce4_8422_2325u64;
    let mut high = 0x6c62_272e_07bb_0142u64;
    let mut index = 0;

    while index < bytes.len() {
        let byte = bytes[index] as u64;
        low ^= byte;
        low = low.wrapping_mul(FNV_PRIME);
        high ^= byte.rotate_left((index % 8) as u32);
        high = high.wrapping_mul(FNV_PRIME);
        index += 1;
    }

    AttributeHash { low, high }
}

/// Time representation used by stream-policy evaluation in both eBPF and userspace.
///
/// The only external input is a Unix timestamp. UTC components are derived here so both
/// enforcement paths use identical conversion logic.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct PolicyTime {
    /// Seconds since the Unix epoch, used as the shared time base.
    pub unix_seconds: u64,
    /// UTC hour from 0 to 23.
    pub hour: u8,
    /// UTC minute from 0 to 59.
    pub minute: u8,
    /// UTC second from 0 to 59.
    pub second: u8,
}

impl PolicyTime {
    /// Derives the UTC hour, minute, and second from Unix seconds without using the local time zone.
    pub const fn from_unix_seconds(unix_seconds: u64) -> Self {
        Self {
            unix_seconds,
            hour: ((unix_seconds / 3_600) % 24) as u8,
            minute: ((unix_seconds / 60) % 60) as u8,
            second: (unix_seconds % 60) as u8,
        }
    }
}

fn fixed_name<const N: usize>(name: &str) -> [u8; N] {
    let mut value = [0; N];
    let bytes = name.as_bytes();
    let mut index = 0;

    while index < bytes.len() && index < N {
        value[index] = bytes[index];
        index += 1;
    }

    value
}

/// Copies UTF-8 bytes into the fixed command field and zeroes the rest.
///
/// Overlong input is truncated at the byte limit without validation. The parser
/// enforces [`COMMAND_MAX_BYTES`] separately.
pub fn command_name(name: &str) -> [u8; COMMAND_LEN] {
    fixed_name(name)
}

/// Copies path bytes into the fixed resource field and truncates overlong paths.
///
/// Policy validation must check the length before calling this function.
pub fn resource_name(name: &str) -> [u8; RESOURCE_LEN] {
    fixed_name(name)
}

#[cfg(feature = "user")]
fn fixed_string_len(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len())
}

#[cfg(feature = "user")]
/// Converts a userspace `dev_t` to the major/minor encoding used for kernel comparisons.
pub fn encode_kernel_dev_t(device: u64) -> u64 {
    let major = libc::major(device) as u64;
    let minor = libc::minor(device) as u64;
    (major << 20) | minor
}

#[repr(C)]
#[derive(Copy, Clone)]
/// Binary static file-open policy for UID, command, and file identity.
///
/// `new` creates a policy with an unresolved path. Before activation, resolve
/// a nonempty resource path with the userspace method `resolve_resource_identity`.
/// An unresolved path still has the wildcard identity `(0, 0)`.
pub struct FileOpenStaticPolicy {
    /// Entitlement returned when the policy matches.
    pub entitlement: Entitlement,
    /// Binary action code. Currently only `FileOpen` is supported.
    pub action: PolicyAction,
    /// Zero disables the slot. A nonzero value enables it.
    pub enabled: u8,
    /// Explicit ABI padding initialized to zero by the constructors.
    pub _pad: u8,
    /// UID filter. [`ANY_SUBJECT`] matches any user.
    pub subject: u32,
    /// Kernel command bytes. A leading NUL denotes a policy wildcard.
    pub command: [u8; COMMAND_LEN],
    /// Path bytes for userspace resolution. Evaluation uses the device and inode.
    pub resource: [u8; RESOURCE_LEN],
    /// Kernel-encoded device number of the resource.
    pub resource_device: u64,
    /// Inode number of the resource.
    pub resource_inode: u64,
}

impl FileOpenStaticPolicy {
    /// Creates a disabled map slot that never matches.
    pub const fn disabled() -> Self {
        Self {
            entitlement: Entitlement::Permit,
            action: PolicyAction::FileOpen,
            enabled: 0,
            _pad: 0,
            subject: ANY_SUBJECT,
            command: [0; COMMAND_LEN],
            resource: [0; RESOURCE_LEN],
            resource_device: 0,
            resource_inode: 0,
        }
    }

    /// Creates an enabled static rule. `subject` can be [`ANY_SUBJECT`].
    /// Empty commands and resources are wildcards. The constructor skips length validation.
    /// Resolve the file identity of a nonempty path before writing the rule.
    pub fn new(entitlement: Entitlement, subject: u32, command: &str, resource: &str) -> Self {
        Self {
            entitlement,
            action: PolicyAction::FileOpen,
            enabled: 1,
            _pad: 0,
            subject,
            command: command_name(command),
            resource: resource_name(resource),
            resource_device: 0,
            resource_inode: 0,
        }
    }

    /// Checks whether both device and inode are zero, allowing any resource to match.
    pub const fn matches_any_resource(&self) -> bool {
        self.resource_device == 0 && self.resource_inode == 0
    }

    #[cfg(feature = "user")]
    /// Resolves the stored path to a kernel device number and inode using file metadata.
    ///
    /// An empty path keeps the wildcard `(0, 0)`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for invalid UTF-8, a missing file, or unreadable metadata.
    /// Later file replacements do not update the stored identity automatically.
    pub fn resolve_resource_identity(mut self) -> std::io::Result<Self> {
        use std::{fs, io, os::unix::fs::MetadataExt, str};

        let len = fixed_string_len(&self.resource);
        if len == 0 {
            self.resource_device = 0;
            self.resource_inode = 0;
            return Ok(self);
        }

        let path = str::from_utf8(&self.resource[..len]).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                std::format!("resource path is not valid UTF-8: {error}"),
            )
        })?;
        let metadata = fs::metadata(path)?;
        self.resource_device = encode_kernel_dev_t(metadata.dev());
        self.resource_inode = metadata.ino();
        Ok(self)
    }
}

#[repr(C)]
#[derive(Copy, Clone)]
/// Binary file-open policy with static filters, an optional time condition, and attribute conditions.
///
/// Evaluation checks up to four attribute conditions and one time condition.
/// Resolve the resource identity before activation as for [`FileOpenStaticPolicy`].
pub struct FileOpenStreamPolicy {
    /// Entitlement returned when the policy matches.
    pub entitlement: Entitlement,
    /// Binary action code. Currently only `FileOpen` is supported.
    pub action: PolicyAction,
    /// Time component selected for the optional time condition.
    pub attribute: StreamAttribute,
    /// Comparison operator to apply.
    pub operator: StreamOperator,
    /// Zero disables the slot. A nonzero value enables it.
    pub enabled: u8,
    /// Zero skips the time condition. A nonzero value evaluates it.
    pub stream_condition_enabled: u8,
    /// Number of active slots in `attribute_conditions`, up to [`MAX_ATTRIBUTE_CONDITIONS`].
    pub attribute_condition_count: u8,
    /// Explicit ABI padding initialized to zero by the constructors.
    pub _pad: u8,
    /// UID filter. [`ANY_SUBJECT`] matches any user.
    pub subject: u32,
    /// Kernel command bytes. A leading NUL denotes a policy wildcard.
    pub command: [u8; COMMAND_LEN],
    /// Path bytes for userspace resolution. Evaluation uses the device and inode.
    pub resource: [u8; RESOURCE_LEN],
    /// Kernel-encoded device number of the resource.
    pub resource_device: u64,
    /// Inode number of the resource.
    pub resource_inode: u64,
    /// Divisor for the Unix time condition. Unused for UTC components.
    pub modulo: u64,
    /// Right-hand operand of the comparison.
    pub value: u64,
    /// Fixed condition slots. The count determines which slots are evaluated.
    pub attribute_conditions: [AttributeCondition; MAX_ATTRIBUTE_CONDITIONS],
}

impl FileOpenStreamPolicy {
    /// Creates a disabled stream map slot with unused conditions.
    pub const fn disabled() -> Self {
        Self {
            entitlement: Entitlement::Permit,
            action: PolicyAction::FileOpen,
            attribute: StreamAttribute::Time,
            operator: StreamOperator::LessThan,
            enabled: 0,
            stream_condition_enabled: 0,
            attribute_condition_count: 0,
            _pad: 0,
            subject: ANY_SUBJECT,
            command: [0; COMMAND_LEN],
            resource: [0; RESOURCE_LEN],
            resource_device: 0,
            resource_inode: 0,
            modulo: 0,
            value: 0,
            attribute_conditions: [AttributeCondition::disabled(); MAX_ATTRIBUTE_CONDITIONS],
        }
    }

    /// Creates an enabled rule with no time condition and zero active attribute conditions.
    ///
    /// The loader adds attribute conditions and resolves the resource path before activation.
    /// UID, command, and resource wildcards follow [`FileOpenStaticPolicy::new`].
    pub fn stream(entitlement: Entitlement, subject: u32, command: &str, resource: &str) -> Self {
        Self {
            entitlement,
            action: PolicyAction::FileOpen,
            attribute: StreamAttribute::Time,
            operator: StreamOperator::LessThan,
            enabled: 1,
            stream_condition_enabled: 0,
            attribute_condition_count: 0,
            _pad: 0,
            subject,
            command: command_name(command),
            resource: resource_name(resource),
            resource_device: 0,
            resource_inode: 0,
            modulo: 0,
            value: 0,
            attribute_conditions: [AttributeCondition::disabled(); MAX_ATTRIBUTE_CONDITIONS],
        }
    }

    /// Creates an enabled time rule with `unix_seconds % modulo` as the left-hand operand.
    ///
    /// `operator` compares the remainder with `value`. A zero `modulo` prevents
    /// a time match. `subject`, `command`, and `resource` are additional static filters.
    /// The loader validates lengths and resolves the resource identity.
    pub fn time(
        entitlement: Entitlement,
        subject: u32,
        command: &str,
        resource: &str,
        operator: StreamOperator,
        modulo: u64,
        value: u64,
    ) -> Self {
        Self {
            entitlement,
            action: PolicyAction::FileOpen,
            attribute: StreamAttribute::Time,
            operator,
            enabled: 1,
            stream_condition_enabled: 1,
            attribute_condition_count: 0,
            _pad: 0,
            subject,
            command: command_name(command),
            resource: resource_name(resource),
            resource_device: 0,
            resource_inode: 0,
            modulo,
            value,
            attribute_conditions: [AttributeCondition::disabled(); MAX_ATTRIBUTE_CONDITIONS],
        }
    }

    /// Checks for the wildcard device/inode pair `(0, 0)`.
    pub const fn matches_any_resource(&self) -> bool {
        self.resource_device == 0 && self.resource_inode == 0
    }

    #[cfg(feature = "user")]
    /// Resolves the resource path to a device and inode, as for the static policy.
    ///
    /// # Errors
    ///
    /// Returns errors for invalid UTF-8 paths, inaccessible files, or unreadable metadata.
    /// An empty path is treated as a wildcard.
    pub fn resolve_resource_identity(mut self) -> std::io::Result<Self> {
        use std::{fs, io, os::unix::fs::MetadataExt, str};

        let len = fixed_string_len(&self.resource);
        if len == 0 {
            self.resource_device = 0;
            self.resource_inode = 0;
            return Ok(self);
        }

        let path = str::from_utf8(&self.resource[..len]).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                std::format!("resource path is not valid UTF-8: {error}"),
            )
        })?;
        let metadata = fs::metadata(path)?;
        self.resource_device = encode_kernel_dev_t(metadata.dev());
        self.resource_inode = metadata.ino();
        Ok(self)
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Collected entitlements for a request and its policy generation.
///
/// Deny-overrides allows a request only if no matching deny was recorded.
pub struct DecisionState {
    /// Flag for at least one matching deny.
    pub deny: u32,
    /// Flag for at least one matching permit.
    pub permit: u32,
    /// Policy generation used for this evaluation.
    pub generation: u32,
}

impl DecisionState {
    /// Creates an empty decision state for generation 0.
    pub const fn empty() -> Self {
        Self {
            deny: 0,
            permit: 0,
            generation: 0,
        }
    }

    /// Starts an evaluation with no matching entitlements for the given generation.
    pub const fn empty_for_generation(generation: u32) -> Self {
        Self {
            deny: 0,
            permit: 0,
            generation,
        }
    }

    /// Records a matching entitlement while preserving existing permit and deny flags.
    pub fn record(&mut self, entitlement: Entitlement) {
        match entitlement {
            Entitlement::Deny => self.deny = 1,
            Entitlement::Permit => self.permit = 1,
        }
    }

    /// Merges entitlement flags from `other` and preserves this state's generation.
    ///
    /// The caller must verify that the generations agree when required.
    pub fn merge(&mut self, other: Self) {
        if other.deny != 0 {
            self.deny = 1;
        }
        if other.permit != 0 {
            self.permit = 1;
        }
    }

    /// Applies the project's deny-overrides combining rule to an LSM return value.
    pub const fn lsm_return_value(self) -> i32 {
        if self.deny != 0 { LSM_DENY } else { LSM_ALLOW }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
/// Request data used by the same evaluation logic in eBPF and userspace.
pub struct FileOpenRequest {
    /// UID filter. [`ANY_SUBJECT`] matches any user.
    pub subject: u32,
    /// Kernel command bytes. A leading NUL denotes a policy wildcard.
    pub command: [u8; COMMAND_LEN],
    /// Kernel-encoded device number of the resource.
    pub resource_device: u64,
    /// Inode number of the resource.
    pub resource_inode: u64,
}

/// Compares the unsigned values `left` and `right` using `operator`.
pub fn matches_stream_operator(operator: StreamOperator, left: u64, right: u64) -> bool {
    match operator {
        StreamOperator::LessThan => left < right,
        StreamOperator::LessThanOrEqual => left <= right,
        StreamOperator::Equal => left == right,
        StreamOperator::GreaterThanOrEqual => left >= right,
        StreamOperator::GreaterThan => left > right,
    }
}

fn matches_subject(policy_subject: u32, current_subject: u32) -> bool {
    policy_subject == ANY_SUBJECT || policy_subject == current_subject
}

fn matches_bytes<const N: usize>(policy_value: &[u8; N], current_value: &[u8; N]) -> bool {
    policy_value[0] == 0 || policy_value == current_value
}

fn matches_file_resource(
    policy_device: u64,
    policy_inode: u64,
    resource_device: u64,
    resource_inode: u64,
) -> bool {
    (policy_device == 0 && policy_inode == 0)
        || (policy_device == resource_device && policy_inode == resource_inode)
}

struct StreamEvaluation {
    attribute: StreamAttribute,
    operator: StreamOperator,
    modulo: u64,
    value: u64,
    current_time: PolicyTime,
}

fn evaluate_stream_condition(evaluation: &StreamEvaluation) -> Option<bool> {
    match evaluation.attribute {
        StreamAttribute::Time => {
            if evaluation.modulo == 0 {
                return None;
            }
            Some(matches_stream_operator(
                evaluation.operator,
                evaluation.current_time.unix_seconds % evaluation.modulo,
                evaluation.value,
            ))
        }
        StreamAttribute::Hour => Some(matches_stream_operator(
            evaluation.operator,
            evaluation.current_time.hour as u64,
            evaluation.value,
        )),
        StreamAttribute::Minute => Some(matches_stream_operator(
            evaluation.operator,
            evaluation.current_time.minute as u64,
            evaluation.value,
        )),
        StreamAttribute::Second => Some(matches_stream_operator(
            evaluation.operator,
            evaluation.current_time.second as u64,
            evaluation.value,
        )),
    }
}

fn stream_entitlement(
    entitlement: Entitlement,
    evaluation: &StreamEvaluation,
) -> Option<Entitlement> {
    if evaluate_stream_condition(evaluation)? {
        Some(entitlement)
    } else {
        None
    }
}

/// Checks the type and comparison of a structured condition against an existing value.
///
/// A type mismatch returns `false`. Numbers and booleans are compared numerically.
/// String hashes match only on equality. The caller handles missing map values.
pub fn matches_attribute_condition(condition: &AttributeCondition, value: &AttributeValue) -> bool {
    if condition.value_kind != value.kind {
        return false;
    }

    match condition.value_kind {
        AttributeValueKind::Number => {
            matches_stream_operator(condition.operator, value.number, condition.value_number)
        }
        AttributeValueKind::Bool => {
            matches_stream_operator(condition.operator, value.number, condition.value_number)
        }
        AttributeValueKind::String => {
            condition.operator == StreamOperator::Equal && value.hash == condition.value_hash
        }
    }
}

/// Selects the object identity: system `(0, 0)`, subject `(UID, 0)`, or resource `(device, inode)`.
pub const fn attribute_object_ids(
    namespace: AttributeNamespace,
    subject: u32,
    resource_device: u64,
    resource_inode: u64,
) -> (u64, u64) {
    match namespace {
        AttributeNamespace::System => (0, 0),
        AttributeNamespace::Subject => (subject as u64, 0),
        AttributeNamespace::Resource => (resource_device, resource_inode),
    }
}

/// Returns the entitlement if the enabled rule matches the UID, command, and file identity.
///
/// `None` indicates a disabled or nonmatching rule.
/// [`DecisionState`] combines results from multiple rules.
pub fn evaluate_file_open_static_policy(
    request: &FileOpenRequest,
    policy: &FileOpenStaticPolicy,
) -> Option<Entitlement> {
    if policy.enabled == 0 || policy.action != PolicyAction::FileOpen {
        return None;
    }
    if !matches_subject(policy.subject, request.subject) {
        return None;
    }
    if !matches_bytes(&policy.command, &request.command) {
        return None;
    }
    if !matches_file_resource(
        policy.resource_device,
        policy.resource_inode,
        request.resource_device,
        request.resource_inode,
    ) {
        return None;
    }
    Some(policy.entitlement)
}

/// Checks whether a stream policy is enabled and matches the static request filters.
///
/// Time and dynamic attribute conditions are checked separately.
pub fn file_open_stream_policy_applies_to_request(
    request: &FileOpenRequest,
    policy: &FileOpenStreamPolicy,
) -> bool {
    if policy.enabled == 0 || policy.action != PolicyAction::FileOpen {
        return false;
    }
    if !matches_subject(policy.subject, request.subject) {
        return false;
    }
    if !matches_bytes(&policy.command, &request.command) {
        return false;
    }
    if !matches_file_resource(
        policy.resource_device,
        policy.resource_inode,
        request.resource_device,
        request.resource_inode,
    ) {
        return false;
    }
    true
}

/// Evaluates the optional time condition and returns the entitlement on a match.
///
/// If the time condition is disabled, returns the entitlement immediately.
/// Static request filters and attribute conditions are checked elsewhere.
/// The historical name refers to logic still in use.
pub fn file_open_stream_legacy_entitlement(
    current_time: PolicyTime,
    policy: &FileOpenStreamPolicy,
) -> Option<Entitlement> {
    if policy.stream_condition_enabled == 0 {
        return Some(policy.entitlement);
    }

    let evaluation = StreamEvaluation {
        attribute: policy.attribute,
        operator: policy.operator,
        modulo: policy.modulo,
        value: policy.value,
        current_time,
    };
    stream_entitlement(policy.entitlement, &evaluation)
}

/// Evaluates the request filters and time of a stream policy without dynamic conditions.
///
/// A policy with dynamic conditions also returns `None` because this pure
/// helper cannot query maps. The eBPF program and PEP combine request
/// filtering, attribute lookup, and time evaluation separately.
pub fn evaluate_file_open_stream_policy(
    request: &FileOpenRequest,
    current_time: PolicyTime,
    policy: &FileOpenStreamPolicy,
) -> Option<Entitlement> {
    if !file_open_stream_policy_applies_to_request(request, policy) {
        return None;
    }
    if policy.attribute_condition_count != 0 {
        return None;
    }
    file_open_stream_legacy_entitlement(current_time, policy)
}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AttributeHash {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AttributeKey {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AttributeValue {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for AttributeCondition {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FileOpenStaticPolicy {}

#[cfg(feature = "user")]
unsafe impl aya::Pod for FileOpenStreamPolicy {}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_open_request() -> FileOpenRequest {
        FileOpenRequest {
            subject: 1000,
            command: command_name("cat"),
            resource_device: 0,
            resource_inode: 0,
        }
    }

    fn attribute_condition(
        value_kind: AttributeValueKind,
        operator: StreamOperator,
        value_number: u64,
        value_hash: AttributeHash,
    ) -> AttributeCondition {
        AttributeCondition {
            namespace: AttributeNamespace::Subject,
            operator,
            value_kind,
            _pad: [0; 5],
            name_hash: attribute_hash("position"),
            value_number,
            value_hash,
        }
    }

    #[test]
    fn policy_time_derives_utc_components_from_unix_seconds() {
        assert_eq!(
            PolicyTime::from_unix_seconds(12 * 3_600 + 34 * 60 + 56),
            PolicyTime {
                unix_seconds: 45_296,
                hour: 12,
                minute: 34,
                second: 56,
            }
        );
        assert_eq!(PolicyTime::from_unix_seconds(86_400).hour, 0);
    }

    #[test]
    fn decision_state_uses_deny_overrides() {
        assert_eq!(DecisionState::empty().lsm_return_value(), LSM_ALLOW);

        let mut permit_only = DecisionState::empty();
        permit_only.record(Entitlement::Permit);
        assert_eq!(permit_only.lsm_return_value(), LSM_ALLOW);

        permit_only.record(Entitlement::Deny);
        assert_eq!(permit_only.lsm_return_value(), LSM_DENY);
    }

    #[test]
    fn file_open_static_policy_matches_all_request_fields() {
        let mut policy = FileOpenStaticPolicy::new(Entitlement::Deny, 1000, "cat", "");
        policy.resource_device = 42;
        policy.resource_inode = 99;
        let matching = FileOpenRequest {
            resource_device: 42,
            resource_inode: 99,
            ..file_open_request()
        };

        assert_eq!(
            evaluate_file_open_static_policy(&matching, &policy),
            Some(Entitlement::Deny)
        );

        for non_matching in [
            FileOpenRequest {
                subject: 1001,
                ..matching
            },
            FileOpenRequest {
                command: command_name("tail"),
                ..matching
            },
            FileOpenRequest {
                resource_inode: 100,
                ..matching
            },
        ] {
            assert_eq!(
                evaluate_file_open_static_policy(&non_matching, &policy),
                None
            );
        }
    }

    #[test]
    fn any_subject_static_policy_matches_every_uid() {
        let policy = FileOpenStaticPolicy::new(Entitlement::Permit, ANY_SUBJECT, "", "");

        for subject in [0, 1000, u32::MAX - 1] {
            let request = FileOpenRequest {
                subject,
                ..file_open_request()
            };
            assert_eq!(
                evaluate_file_open_static_policy(&request, &policy),
                Some(Entitlement::Permit)
            );
        }
    }

    #[test]
    fn utc_component_policies_respect_operator_boundaries() {
        let mut policy = FileOpenStreamPolicy::stream(Entitlement::Deny, 1000, "", "");
        policy.stream_condition_enabled = 1;
        policy.attribute = StreamAttribute::Hour;
        policy.value = 8;

        for (operator, hour, expected) in [
            (StreamOperator::LessThan, 7, true),
            (StreamOperator::LessThan, 8, false),
            (StreamOperator::LessThanOrEqual, 8, true),
            (StreamOperator::Equal, 8, true),
            (StreamOperator::GreaterThanOrEqual, 8, true),
            (StreamOperator::GreaterThan, 8, false),
            (StreamOperator::GreaterThan, 9, true),
        ] {
            policy.operator = operator;
            let result = evaluate_file_open_stream_policy(
                &file_open_request(),
                PolicyTime::from_unix_seconds(hour * 3_600),
                &policy,
            );
            assert_eq!(result == Some(Entitlement::Deny), expected);
        }
    }

    #[test]
    fn attribute_conditions_match_numbers_and_booleans() {
        let number_condition = attribute_condition(
            AttributeValueKind::Number,
            StreamOperator::LessThanOrEqual,
            3,
            AttributeHash::zero(),
        );
        let bool_condition = attribute_condition(
            AttributeValueKind::Bool,
            StreamOperator::Equal,
            1,
            AttributeHash::zero(),
        );

        assert!(matches_attribute_condition(
            &number_condition,
            &AttributeValue::number(2)
        ));
        assert!(!matches_attribute_condition(
            &number_condition,
            &AttributeValue::number(4)
        ));
        assert!(matches_attribute_condition(
            &bool_condition,
            &AttributeValue::bool(true)
        ));
        assert!(!matches_attribute_condition(
            &bool_condition,
            &AttributeValue::bool(false)
        ));
    }

    #[test]
    fn attribute_conditions_match_string_hashes_only_by_equality() {
        let condition = attribute_condition(
            AttributeValueKind::String,
            StreamOperator::Equal,
            0,
            attribute_hash("engineer"),
        );
        let unsupported_operator = attribute_condition(
            AttributeValueKind::String,
            StreamOperator::GreaterThan,
            0,
            attribute_hash("engineer"),
        );

        assert!(matches_attribute_condition(
            &condition,
            &AttributeValue::string(attribute_hash("engineer"))
        ));
        assert!(!matches_attribute_condition(
            &condition,
            &AttributeValue::string(attribute_hash("manager"))
        ));
        assert!(!matches_attribute_condition(
            &unsupported_operator,
            &AttributeValue::string(attribute_hash("engineer"))
        ));
    }

    #[test]
    fn attribute_conditions_reject_type_mismatches() {
        let condition = attribute_condition(
            AttributeValueKind::Number,
            StreamOperator::Equal,
            3,
            AttributeHash::zero(),
        );

        assert!(!matches_attribute_condition(
            &condition,
            &AttributeValue::string(attribute_hash("3"))
        ));
    }

    #[test]
    fn attribute_object_ids_are_namespace_scoped() {
        assert_eq!(
            attribute_object_ids(AttributeNamespace::System, 1000, 42, 99),
            (0, 0)
        );
        assert_eq!(
            attribute_object_ids(AttributeNamespace::Subject, 1000, 42, 99),
            (1000, 0)
        );
        assert_eq!(
            attribute_object_ids(AttributeNamespace::Resource, 1000, 42, 99),
            (42, 99)
        );
    }

    #[test]
    fn stream_policy_with_dynamic_attributes_requires_map_lookup() {
        let mut policy = FileOpenStreamPolicy::stream(Entitlement::Deny, 1000, "", "");
        policy.attribute_condition_count = 1;
        policy.attribute_conditions[0] = attribute_condition(
            AttributeValueKind::String,
            StreamOperator::Equal,
            0,
            attribute_hash("engineer"),
        );

        let result = evaluate_file_open_stream_policy(
            &file_open_request(),
            PolicyTime::from_unix_seconds(0),
            &policy,
        );

        assert_eq!(result, None);
    }

    #[test]
    fn stream_policy_returns_entitlement_when_condition_matches() {
        let policy = FileOpenStreamPolicy::time(
            Entitlement::Deny,
            1000,
            "",
            "",
            StreamOperator::LessThan,
            10,
            5,
        );

        let result = evaluate_file_open_stream_policy(
            &file_open_request(),
            PolicyTime::from_unix_seconds(3),
            &policy,
        );

        assert_eq!(result, Some(Entitlement::Deny));
    }

    #[test]
    fn stream_policy_uses_utc_hour_from_shared_policy_time() {
        let mut policy = FileOpenStreamPolicy::stream(Entitlement::Deny, 1000, "", "");
        policy.stream_condition_enabled = 1;
        policy.attribute = StreamAttribute::Hour;
        policy.operator = StreamOperator::Equal;
        policy.value = 12;

        assert_eq!(
            evaluate_file_open_stream_policy(
                &file_open_request(),
                PolicyTime::from_unix_seconds(12 * 3_600),
                &policy,
            ),
            Some(Entitlement::Deny)
        );
    }

    #[test]
    fn stream_policy_is_not_applicable_when_condition_does_not_match() {
        let policy = FileOpenStreamPolicy::time(
            Entitlement::Deny,
            1000,
            "",
            "",
            StreamOperator::LessThan,
            10,
            5,
        );

        let result = evaluate_file_open_stream_policy(
            &file_open_request(),
            PolicyTime::from_unix_seconds(8),
            &policy,
        );

        assert_eq!(result, None);
    }

    #[test]
    fn stream_policy_with_zero_modulo_is_not_applicable() {
        let policy = FileOpenStreamPolicy::time(
            Entitlement::Permit,
            1000,
            "",
            "",
            StreamOperator::LessThan,
            0,
            5,
        );

        let result = evaluate_file_open_stream_policy(
            &file_open_request(),
            PolicyTime::from_unix_seconds(3),
            &policy,
        );

        assert_eq!(result, None);
    }

    #[test]
    fn file_open_stream_policy_respects_command_filter() {
        let policy = FileOpenStreamPolicy::time(
            Entitlement::Deny,
            1000,
            "cat",
            "",
            StreamOperator::LessThanOrEqual,
            10,
            2,
        );

        let denied = evaluate_file_open_stream_policy(
            &file_open_request(),
            PolicyTime::from_unix_seconds(1),
            &policy,
        );

        let allowed_request = FileOpenRequest {
            command: command_name("tail"),
            ..file_open_request()
        };
        let not_applicable = evaluate_file_open_stream_policy(
            &allowed_request,
            PolicyTime::from_unix_seconds(1),
            &policy,
        );

        assert_eq!(denied, Some(Entitlement::Deny));
        assert_eq!(not_applicable, None);
    }
}
