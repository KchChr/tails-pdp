//! Kernel maps and coordinated tail-call and decision indices.
//!
//! Policy and attribute data, generations, and time are pinned. The jump table,
//! debug switch, and per-CPU decision state belong to the loaded object.
//! Map value layouts and capacities must match those used by the loaders and admin tool.

use aya_ebpf::{
    macros::map,
    maps::{Array, HashMap, PerCpuArray, ProgramArray},
};
use tails_pdp_common::{
    ATTRIBUTE_GENERATION_MAX_ENTRIES, ATTRIBUTE_MAP_MAX_ENTRIES, AttributeKey, AttributeValue,
    FILE_OPEN_STATIC_POLICY_MAX_ENTRIES, FILE_OPEN_STREAM_POLICY_MAX_ENTRIES, FileOpenStaticPolicy,
    FileOpenStreamPolicy, POLICY_GENERATION_MAX_ENTRIES,
};

pub(crate) const TAIL_IDX_FILE_OPEN_STATIC: u32 = 0;
pub(crate) const TAIL_IDX_FILE_OPEN_STREAM: u32 = 1;
pub(crate) const TAIL_IDX_FILE_OPEN_COMBINE: u32 = 2;
pub(crate) const DECISION_DENY_IDX: u32 = 0;
pub(crate) const DECISION_PERMIT_IDX: u32 = 1;
pub(crate) const DECISION_GENERATION_IDX: u32 = 2;

#[map]
pub(crate) static FILE_OPEN_JUMP_TABLE: ProgramArray = ProgramArray::with_max_entries(3, 0);

#[map]
pub(crate) static DECISIONS: PerCpuArray<u32> = PerCpuArray::with_max_entries(3, 0);

#[map]
pub(crate) static DEBUG_LOGGING: Array<u32> = Array::with_max_entries(1, 0);

#[map]
pub(crate) static POLICY_GENERATION: Array<u32> = Array::pinned(POLICY_GENERATION_MAX_ENTRIES, 0);

#[map]
pub(crate) static FILE_OPEN_STATIC_POLICIES: Array<FileOpenStaticPolicy> =
    Array::pinned(FILE_OPEN_STATIC_POLICY_MAX_ENTRIES, 0);

#[map]
pub(crate) static FILE_OPEN_STREAM_POLICIES: Array<FileOpenStreamPolicy> =
    Array::pinned(FILE_OPEN_STREAM_POLICY_MAX_ENTRIES, 0);

#[map]
pub(crate) static CURRENT_TIME: Array<u64> = Array::pinned(1, 0);

#[map]
pub(crate) static ATTRIBUTE_GENERATION: Array<u32> =
    Array::pinned(ATTRIBUTE_GENERATION_MAX_ENTRIES, 0);

#[map]
pub(crate) static ATTRIBUTES: HashMap<AttributeKey, AttributeValue> =
    HashMap::pinned(ATTRIBUTE_MAP_MAX_ENTRIES, 0);
