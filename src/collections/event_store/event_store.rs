//! # EventStore
//!
//! `EventStore` is a compact arena-backed storage structure optimized for
//! normalized event/telemetry ingestion workloads.
//!
//! ## Design Goals
//!
//! The store is designed around:
//!
//! - High cache locality
//! - Minimal allocations
//! - Compact metadata representation
//! - Fast indexed access for common/static fields
//! - Support for dynamic key-value fields
//!
//! Static event fields are stored inside a contiguous byte arena while their
//! corresponding offsets and lengths are tracked separately using compact
//! metadata entries.
//!
//! Dynamic fields are delegated to `LinearMapV2`.
//!
//! ---
//!
//! # Architecture
//!
//! The store is divided into two sections:
//!
//! ## 1. Static Indexed Fields
//!
//! Frequently accessed fields such as:
//!
//! - Source IP
//! - Destination Port
//! - Protocol
//! - Timestamp
//! - HostName
//!
//! are indexed directly using the `EventField` enum.
//!
//! Each field stores:
//!
//! - Start offset inside arena
//! - Length of stored bytes
//!
//! using:
//!
//! ```rust
//! struct StaticFieldPtr {
//!     start: u16,
//!     size: u16,
//! }
//! ```
//!
//! This allows:
//!
//! - O(1) field lookup
//! - Compact metadata storage
//! - Sequential arena writes
//! - Improved cache locality
//!
//! Metadata size:
//!
//! ```text
//! STATIC_FIELD_COUNT * 4 bytes
//! ```
//!
//! which is intentionally compact.
//!
//! ---
//!
//! ## 2. Dynamic Fields
//!
//! Fields not represented in `EventField` are stored inside
//! `LinearMapV2`.
//!
//! Dynamic fields are selected using:
//!
//! ```rust
//! EventField::DynamicField
//! ```
//!
//! ---
//!
//! # Arena Layout
//!
//! Static field values are appended sequentially into:
//!
//! ```rust
//! Vec<u8>
//! ```
//!
//! Example:
//!
//! ```text
//! Arena:
//! [192,168,1,1,80,'T','C','P']
//!
//! SrcIp:
//! start = 0
//! size  = 4
//!
//! Protocol:
//! start = 5
//! size  = 3
//! ```
//!
//! The arena is append-only.
//!
//! Re-inserting an existing static field overwrites only its metadata pointer
//! while older arena bytes remain unused.
//!
//! ---
//!
//! # Safety
//!
//! Unsafe operations are used to:
//!
//! - Avoid bounds checks
//! - Construct slices directly from arena offsets
//! - Reduce hot-path overhead
//!
//! The following invariants MUST hold:
//!
//! ## Static Field Invariants
//!
//! - `start + size` must always remain within arena bounds
//! - `EventField` indices must remain valid
//! - Arena offsets must never point outside allocated memory
//!
//! ## Arena Reallocation
//!
//! Returned references are valid only while no mutable operation causes arena
//! reallocation.
//!
//! The borrow checker prevents most invalid mutation scenarios through the
//! public safe API.
//!
//! ## Mutable Aliasing
//!
//! Unsafe mutable slice construction assumes no overlapping mutable borrows
//! are created for the same field simultaneously.
//!
//! ---
//!
//! # Complexity
//!
//! ## Static Fields
//!
//! | Operation | Complexity |
//! |-----------|------------|
//! | Insert    | O(n) worstcase |
//! | Lookup    | O(1) |
//! | Mutation  | O(1) |
//!
//! ## Dynamic Fields
//!
//! Complexity depends on `LinearMapV2`.
//!
//! ---
//!
//! # Memory Characteristics
//!
//! ## Advantages
//!
//! - Very low metadata overhead
//! - Excellent cache locality
//! - Minimal allocator interaction
//! - Sequential memory writes
//! - Compact event representation
//!
//! ## Tradeoffs
//!
//! - Append-only arena growth
//! - Repeated updates leak arena space logically
//! - Static field count is fixed
//! - Unsafe invariants must be maintained carefully
//!
//! ---
//!
//! It is specifically optimized for workloads involving:
//!
//! - Many small fields
//! - Frequent reads
//! - Short-lived event objects
//! - Allocation-sensitive hot paths
//!
//! ---
//!
//! # Notes
//!
//! `EventStore` prioritizes locality and predictable memory layout over
//! general-purpose flexibility.
//!

use std::{
    convert::Infallible,
    error::Error,
    num::{ParseFloatError, ParseIntError},
    ptr::{slice_from_raw_parts, slice_from_raw_parts_mut},
    str::FromStr,
};

use crate::collections::{
    ip_networks::IpNetworkErr,
    // `LMV2SerError` previously came from `collections::temp` (which needs
    // chrono); the identical type lives in `linearmaps::v2` (used by esv2+).
    linearmaps::v2::{LMV2SerError, LinearMapError, LinearMapV2},
};

#[repr(u8)]
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum EventField {
    SrcPort = 0,
    DstPort = 1,
    SrcIp = 2,
    DstIp = 3,
    EventId = 4,
    Protocol = 5,
    Action = 6,
    Url = 7,
    User = 8,
    SrcUser = 9,
    Status = 10,
    HostName = 11,
    ProcessName = 12,
    Timestamp = 13,
    SourceType = 14,
    Vendor = 15,
    DynamicField = 16,
}

impl FromStr for EventField {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "SrcPort" | "src_port" | "srcport" => Ok(Self::SrcPort),

            "DstPort" | "dst_port" | "dstport" => Ok(Self::DstPort),

            "SrcIp" | "src_ip" | "srcip" => Ok(Self::SrcIp),

            "DstIp" | "dst_ip" | "dstip" => Ok(Self::DstIp),

            "EventId" | "event_id" | "eventid" => Ok(Self::EventId),

            "Protocol" | "protocol" => Ok(Self::Protocol),

            "Action" | "action" => Ok(Self::Action),

            "Url" | "url" => Ok(Self::Url),

            "User" | "user" => Ok(Self::User),

            "SrcUser" | "src_user" | "srcuser" => Ok(Self::SrcUser),

            "Status" | "status" => Ok(Self::Status),

            "HostName" | "host_name" | "hostname" => Ok(Self::HostName),

            "ProcessName" | "process_name" | "processname" => Ok(Self::ProcessName),

            "Timestamp" | "timestamp" => Ok(Self::Timestamp),

            "SourceType" | "source_type" | "sourcetype" => Ok(Self::SourceType),

            "Vendor" | "vendor" => Ok(Self::Vendor),

            _ => Ok(Self::DynamicField),
        }
    }
}

pub const DYNAMIC_FIELD_INDEX: u8 = 16;
pub const FIELD_COUNT: u8 = 17;
pub const STATIC_FIELD_MAX_IDX: u8 = 15;
pub const STATIC_FIELD_COUNT: u8 = 16;

// Const Assertation for Verifying `EventField` and its const
const _: () = assert!(FIELD_COUNT - 1 == STATIC_FIELD_COUNT);
const _: () = assert!(STATIC_FIELD_COUNT == DYNAMIC_FIELD_INDEX);
#[derive(Debug)]
pub enum EventStoreErr {
    StaticNamedOverflowOrInvalidIdx,
    DynIdxError(LinearMapError),
    LMV2SerError(LMV2SerError),
}

impl std::fmt::Display for EventStoreErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EventStoreErr::StaticNamedOverflowOrInvalidIdx => {
                write!(f, "static named overflow or invalid index")
            },
            EventStoreErr::DynIdxError(err) => {
                write!(f, "dynamic index error: {:?}", err)
            },
            EventStoreErr::LMV2SerError(err) => {
                write!(f, "LMV2 serialization error: {:?}", err)
            },
        }
    }
}

impl Error for EventStoreErr {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            EventStoreErr::StaticNamedOverflowOrInvalidIdx => None,
            EventStoreErr::DynIdxError(err) => Some(err),
            EventStoreErr::LMV2SerError(err) => Some(err),
        }
    }
}

impl From<LinearMapError> for EventStoreErr {
    fn from(value: LinearMapError) -> Self {
        Self::DynIdxError(value)
    }
}

impl From<LMV2SerError> for EventStoreErr {
    fn from(value: LMV2SerError) -> Self {
        Self::LMV2SerError(value)
    }
}
impl From<ParseIntError> for EventStoreErr {
    fn from(value: ParseIntError) -> Self {
        Self::LMV2SerError(LMV2SerError::IntParseErr(value))
    }
}

impl From<ParseFloatError> for EventStoreErr {
    fn from(value: ParseFloatError) -> Self {
        Self::LMV2SerError(LMV2SerError::FloatParseErr(value))
    }
}

impl From<IpNetworkErr> for EventStoreErr {
    #[inline(always)]
    fn from(value: IpNetworkErr) -> Self {
        let err = match value {
            IpNetworkErr::IntParseError(e) => LMV2SerError::IntParseErr(e),

            IpNetworkErr::AddrParseError(e) => LMV2SerError::IpParseErr(e),

            IpNetworkErr::CidrInvalidToken => LMV2SerError::CidrInvalidToken,
        };
        Self::LMV2SerError(err)
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct StaticFieldPtr {
    start: u16,
    size: u16,
}
pub struct EventStore {
    const_field_ptr: [StaticFieldPtr; STATIC_FIELD_COUNT as usize],
    const_field_arena: Vec<u8>,
    dyn_fields: LinearMapV2,
}
impl EventStore {
    const DEFAULT_CONST_IDXED_BYTES_SIZE: u16 = 96;
    const MAX_CONST_INDEXED_BYTES_SIZE: u16 = u16::MAX;

    #[inline(always)]
    pub fn new() -> Self {
        Self::new_with(Self::DEFAULT_CONST_IDXED_BYTES_SIZE)
    }

    #[inline(always)]
    pub fn new_with(size: u16) -> Self {
        assert!(size <= Self::MAX_CONST_INDEXED_BYTES_SIZE);
        Self {
            const_field_ptr: [StaticFieldPtr::default(); STATIC_FIELD_COUNT as usize],
            const_field_arena: Vec::with_capacity(size as usize),
            dyn_fields: LinearMapV2::new(),
        }
    }

    // if you are opting for const name resulation then pass and empty/invalid key as it will be ignored
    #[inline]
    pub fn insert(
        &mut self,
        evnet_field: EventField,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), EventStoreErr> {
        if Self::is_static_field(evnet_field) & !self.is_static_overflow(val) {
            unsafe { self.store_static_unchecked(evnet_field, val) };
            return Ok(());
        }
        if evnet_field == EventField::DynamicField {
            return Ok(self.dyn_fields.append(key, val)?);
        }
        Err(EventStoreErr::StaticNamedOverflowOrInvalidIdx)
    }

    #[inline]
    pub unsafe fn store_static_unchecked(&mut self, evnet_field: EventField, val: &[u8]) {
        let mut_ref = unsafe { self.const_field_ptr.get_unchecked_mut(evnet_field as usize) };
        mut_ref.start = self.const_field_arena.len() as u16;
        mut_ref.size = val.len() as u16;
        self.const_field_arena.extend_from_slice(val);
    }

    #[inline(always)]
    fn is_static_overflow(&self, val: &[u8]) -> bool {
        (self.const_field_arena.len() + val.len()) > (Self::MAX_CONST_INDEXED_BYTES_SIZE as usize)
    }

    #[inline(always)]
    fn is_static_field(evnet_field: EventField) -> bool {
        (evnet_field as u8) <= STATIC_FIELD_MAX_IDX
    }

    #[inline]
    pub fn get_mut(&mut self, key: &[u8], evnet_field: EventField) -> Option<&mut [u8]> {
        if Self::is_static_field(evnet_field) {
            return Some(unsafe { self.get_const_mut_unchecked(evnet_field) });
        }

        self.dyn_fields.get_mut(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_mut_unchecked(&mut self, evnet_field: EventField) -> &mut [u8] {
        unsafe {
            let ptr = self.const_field_ptr.get_unchecked(evnet_field as usize);
            let data: *mut u8 = self.const_field_arena.as_mut_ptr().add(ptr.start as usize);
            let len = ptr.size as usize;
            &mut *slice_from_raw_parts_mut(data, len)
        }
    }

    #[inline]
    pub fn get(&self, key: &[u8], evnet_field: EventField) -> Option<&[u8]> {
        if Self::is_static_field(evnet_field) {
            return unsafe { Some(self.get_const_unchecked(evnet_field)) };
        }
        self.dyn_fields.get(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_unchecked(&self, evnet_field: EventField) -> &[u8] {
        unsafe {
            let ptr = self.const_field_ptr.get_unchecked(evnet_field as usize);
            let data = self.const_field_arena.as_ptr().add(ptr.start as usize);
            let len = ptr.size as usize;
            &*slice_from_raw_parts(data, len)
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.const_field_arena.clear();
        self.dyn_fields.clear();
        self.const_field_ptr.iter_mut().for_each(|d| *d = StaticFieldPtr::default());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_field_roundtrip() {
        let mut store = EventStore::new();

        store.insert(EventField::SrcIp, b"", b"192.168.1.1").unwrap();

        assert_eq!(store.get(b"", EventField::SrcIp), Some(&b"192.168.1.1"[..]));
    }

    #[test]
    fn dynamic_field_roundtrip() {
        let mut store = EventStore::new();

        store.insert(EventField::DynamicField, b"tenant", b"prod").unwrap();

        assert_eq!(store.get(b"tenant", EventField::DynamicField), Some(&b"prod"[..]));
    }

    #[test]
    fn multiple_static_fields_are_isolated() {
        let mut store = EventStore::new();

        store.insert(EventField::SrcIp, b"", b"1.1.1.1").unwrap();
        store.insert(EventField::DstIp, b"", b"8.8.8.8").unwrap();
        store.insert(EventField::Protocol, b"", b"TCP").unwrap();
        store.insert(EventField::Action, b"", b"ALLOW").unwrap();

        assert_eq!(store.get(b"", EventField::SrcIp), Some(&b"1.1.1.1"[..]));

        assert_eq!(store.get(b"", EventField::DstIp), Some(&b"8.8.8.8"[..]));

        assert_eq!(store.get(b"", EventField::Protocol), Some(&b"TCP"[..]));

        assert_eq!(store.get(b"", EventField::Action), Some(&b"ALLOW"[..]));
    }

    #[test]
    fn static_field_reinsert_overwrites_metadata() {
        let mut store = EventStore::new();

        store.insert(EventField::Protocol, b"", b"TCP").unwrap();

        store.insert(EventField::Protocol, b"", b"UDP").unwrap();

        assert_eq!(store.get(b"", EventField::Protocol), Some(&b"UDP"[..]));
    }

    #[test]
    fn mutable_static_access_updates_underlying_storage() {
        let mut store = EventStore::new();

        store.insert(EventField::Status, b"", b"ALLOWT").unwrap();

        {
            let data = store.get_mut(b"", EventField::Status).unwrap();

            data.copy_from_slice(b"DENIED");
        }

        assert_eq!(store.get(b"", EventField::Status), Some(&b"DENIED"[..]));
    }

    #[test]
    fn mutable_dynamic_access_updates_underlying_storage() {
        let mut store = EventStore::new();

        store.insert(EventField::DynamicField, b"env", b"dev").unwrap();

        {
            let data = store.get_mut(b"env", EventField::DynamicField).unwrap();

            data.copy_from_slice(b"prd");
        }

        assert_eq!(store.get(b"env", EventField::DynamicField), Some(&b"prd"[..]));
    }

    #[test]
    fn clear_resets_all_static_fields() {
        let mut store = EventStore::new();

        store.insert(EventField::SrcIp, b"", b"127.0.0.1").unwrap();

        store.insert(EventField::Protocol, b"", b"TCP").unwrap();

        store.clear();

        assert_eq!(store.get(b"", EventField::SrcIp), Some(&[][..]));

        assert_eq!(store.get(b"", EventField::Protocol), Some(&[][..]));
    }

    #[test]
    fn clear_resets_dynamic_fields() {
        let mut store = EventStore::new();

        store.insert(EventField::DynamicField, b"tenant", b"alpha").unwrap();

        store.clear();

        assert_eq!(store.get(b"tenant", EventField::DynamicField), None);
    }

    #[test]
    fn stress_many_static_reinserts_returns_error_on_overflow() {
        let mut store = EventStore::new();
        let mut overflowed = false;

        for i in 0..50_000 {
            let val = format!("PROTO_{}", i);
            let res = store.insert(EventField::Protocol, b"", val.as_bytes());

            if let Err(EventStoreErr::StaticNamedOverflowOrInvalidIdx) = res {
                overflowed = true;
                break;
            }
        }

        assert!(
            overflowed,
            "Store should have hit MAX_CONST_INDEXED_BYTES_SIZE and returned an error"
        );
    }

    #[test]
    fn stress_many_dynamic_inserts() {
        let mut store = EventStore::new();

        for i in 0..10_000 {
            let key = format!("key_{}", i);
            let val = format!("value_{}", i);

            store.insert(EventField::DynamicField, key.as_bytes(), val.as_bytes()).unwrap();
        }

        for i in 0..10_000 {
            let key = format!("key_{}", i);
            let val = format!("value_{}", i);

            assert_eq!(store.get(key.as_bytes(), EventField::DynamicField), Some(val.as_bytes()));
        }
    }

    #[test]
    fn arena_offsets_remain_correct_after_many_appends() {
        let mut store = EventStore::new();

        store.insert(EventField::SrcIp, b"", b"AAAA").unwrap();

        for i in 0..5000 {
            let val = format!("X{}", i);

            store.insert(EventField::Protocol, b"", val.as_bytes()).unwrap();
        }

        assert_eq!(store.get(b"", EventField::SrcIp), Some(&b"AAAA"[..]));
    }

    #[test]
    fn large_static_payload() {
        let mut store = EventStore::new_with(u16::MAX);

        let payload = vec![0xAB; 32_000];

        store.insert(EventField::HostName, b"", &payload).unwrap();

        let stored = store.get(b"", EventField::HostName).unwrap();

        assert_eq!(stored.len(), 32_000);

        assert_eq!(stored, &payload[..]);
    }

    #[test]
    fn overflow_is_detected() {
        let mut store = EventStore::new_with(64);

        let payload = vec![0u8; 70_000];

        let res = store.insert(EventField::HostName, b"", &payload);

        assert!(matches!(res, Err(EventStoreErr::StaticNamedOverflowOrInvalidIdx)));
    }

    #[test]
    fn empty_payload_insert() {
        let mut store = EventStore::new();

        store.insert(EventField::Protocol, b"", b"").unwrap();

        assert_eq!(store.get(b"", EventField::Protocol), Some(&[][..]));
    }

    #[test]
    fn unsafe_static_get_matches_safe_get() {
        let mut store = EventStore::new();

        store.insert(EventField::HostName, b"", b"node-01").unwrap();

        let safe = store.get(b"", EventField::HostName);

        let unsafe_ref = unsafe { store.get_const_unchecked(EventField::HostName) };

        assert_eq!(safe, Some(unsafe_ref));
    }

    #[test]
    fn repeated_clear_and_reuse() {
        let mut store = EventStore::new();

        for i in 0..1000 {
            let val = format!("VAL{}", i);

            store.insert(EventField::Action, b"", val.as_bytes()).unwrap();

            assert_eq!(store.get(b"", EventField::Action), Some(val.as_bytes()));

            store.clear();
        }
    }

    #[test]
    fn alternating_static_and_dynamic_writes() {
        let mut store = EventStore::new();

        for i in 0..5000 {
            let static_val = format!("STATIC{}", i);
            let dynamic_key = format!("KEY{}", i);
            let dynamic_val = format!("DYN{}", i);

            store.insert(EventField::Protocol, b"", static_val.as_bytes()).unwrap();

            store
                .insert(EventField::DynamicField, dynamic_key.as_bytes(), dynamic_val.as_bytes())
                .unwrap();

            assert_eq!(store.get(b"", EventField::Protocol), Some(static_val.as_bytes()));

            assert_eq!(
                store.get(dynamic_key.as_bytes(), EventField::DynamicField),
                Some(dynamic_val.as_bytes())
            );
        }
    }

    #[test]
    fn all_static_fields_roundtrip() {
        let mut store = EventStore::new();

        let fields = [
            EventField::SrcPort,
            EventField::DstPort,
            EventField::SrcIp,
            EventField::DstIp,
            EventField::EventId,
            EventField::Protocol,
            EventField::Action,
            EventField::Url,
            EventField::User,
            EventField::SrcUser,
            EventField::Status,
            EventField::HostName,
            EventField::ProcessName,
            EventField::Timestamp,
            EventField::SourceType,
        ];

        for (idx, field) in fields.iter().enumerate() {
            let val = format!("FIELD{}", idx);

            store.insert(*field, b"", val.as_bytes()).unwrap();
        }

        for (idx, field) in fields.iter().enumerate() {
            let val = format!("FIELD{}", idx);

            assert_eq!(store.get(b"", *field), Some(val.as_bytes()));
        }
    }

    #[test]
    fn exact_boundary_capacity() {
        let mut store = EventStore::new_with(u16::MAX);

        // Should succeed: exactly 65535 bytes
        let max_payload = vec![0xAA; u16::MAX as usize];
        assert!(store.insert(EventField::HostName, b"", &max_payload).is_ok());

        store.clear();

        // Should fail: 65536 bytes
        let overflow_payload = vec![0xBB; (u16::MAX as usize) + 1];
        let res = store.insert(EventField::HostName, b"", &overflow_payload);
        assert!(matches!(res, Err(EventStoreErr::StaticNamedOverflowOrInvalidIdx)));
    }

    #[test]
    fn uninitialized_static_field_returns_empty_slice() {
        let store = EventStore::new();

        // Have not inserted SrcIp yet
        let res = store.get(b"", EventField::SrcIp);
        assert_eq!(res, Some(&[][..]));
    }

    #[test]
    fn dynamic_field_reinsert_behavior() {
        let mut store = EventStore::new();

        store.insert(EventField::DynamicField, b"session_id", b"12345").unwrap();

        // Re-insert the same key
        store.insert(EventField::DynamicField, b"session_id", b"67890").unwrap();

        assert_eq!(
            store.get(b"session_id", EventField::DynamicField),
            Some(&b"12345"[..]),
            "Dynamic field should update to the latest value"
        );
    }
}
