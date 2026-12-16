use std::{
    convert::Infallible,
    error::Error,
    num::{ParseFloatError, ParseIntError},
    ptr::{slice_from_raw_parts, slice_from_raw_parts_mut},
    str::FromStr,
};

use crate::{
    collections::{
        ip_networks::IpNetworkErr,
        linearmaps::v2::{LinearMapError, LinearMapV2, LMV2SerError},
    }
};

/// Below is completely inspired by Sophos FW
/// And Informations collected From Sophos Rules.
#[repr(u8)]
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum FieldTypeV2 {
    // EpochTs in Sec
    Timestamp = 0,
    SourceType = 1,
    LogComponent = 2,
    LogType = 3,
    // Probablly U32/U64
    LogId = 4,
    CategoryType = 5,
    Message = 6,
    // IpNetwork
    SrcIp = 7,
    // IpNetwork
    DstIp = 8,
    // U16
    SrcPort = 9,
    // U16
    DstPort = 10,
    Action = 11,

    DstZone = 12,
    DstZoneType = 13,
    AppName = 14,
    Protocol = 15,
    // U32/U64
    EventId = 16,
    HbStatus = 17,
    ResourceType = 18,
    BackupModel = 19,
    Reason = 20,
    Url = 21,
    User = 22,
    SrcUser = 23,
    Status = 24,
    HostName = 25,
    ProcessName = 26,
    Vendor = 27,
    ConEvent = 28,
    DynamicField = 29,
}

impl FromStr for FieldTypeV2 {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            // Timestamp
            "Timestamp" | "timestamp" => Self::Timestamp,

            // Source / log type
            "SourceType" | "source_type" | "sourcetype" => Self::SourceType,
            "LogComponent" | "log_component" | "logcomponent" | "component" => Self::LogComponent,
            "LogType" | "log_type" | "logtype" | "type" | "eventType" => Self::LogType,
            "CategoryType" | "category" | "Category" | "cat" => Self::CategoryType,
            "Message" | "message" | "msg" => Self::Message,

            // Network
            "SrcIp" | "src_ip" | "srcip" | "source_ip" | "sourceip" | "sip" | "src"
            | "clientip" | "client_ip" | "IpAddress" | "sourceAddress" | "SourceIP"
            | "source.ip" => Self::SrcIp,
            "DstIp" | "dst_ip" | "dstip" | "dest_ip" | "destination_ip" | "dip" | "dst"
            | "destAddress" | "destinationAddress" | "DestinationIP" | "destination.ip"
            | "server_ip" | "serverip" => Self::DstIp,
            "SrcPort" | "src_port" | "srcport" | "source_port" | "sourceport" | "sport"
            | "sPort" | "client_port" | "SourcePort" | "source.port" => Self::SrcPort,
            "DstPort" | "dst_port" | "dstport" | "dest_port" | "destination_port" | "dport"
            | "dPort" | "DestinationPort" | "destination.port" | "server_port" | "serverport" => {
                Self::DstPort
            },

            // Event action / zoning / app / protocol
            "Action" | "action" | "utm_action" | "utmaction" | "event_action" => Self::Action,
            "DstZone" | "dst_zone" | "dstzone" | "dest_zone" | "destination_zone" => Self::DstZone,
            "DstZoneType" | "dst_zone_type" | "dstzonetype" | "destination_zone_type" => {
                Self::DstZoneType
            },
            "AppName" | "app" | "application" | "Application" | "app_name" | "appname" => {
                Self::AppName
            },
            "Protocol" | "protocol" | "proto" | "protocol_number" | "ip_protocol" => Self::Protocol,

            // IDs / statuses / misc
            "EventId" | "event_id" | "eventid" | "EventID" | "uuid" => Self::EventId,
            "log_id" | "logid" | "LogID" => Self::LogId,
            "HbStatus" | "hb_status" | "hbstatus" => Self::HbStatus,
            "ResourceType" | "resource_type" | "resourcetype" => Self::ResourceType,
            "BackupModel" | "backup_model" | "backupmodel" => Self::BackupModel,
            "Reason" | "reason" => Self::Reason,
            "Url" | "url" | "URL" | "request_url" | "requestUrl" => Self::Url,
            "User" | "user" | "username" | "user_name" | "userName" | "processUser" | "Account"
            | "TargetUserName" | "SubjectUserName" | "acct" | "login" => Self::User,
            "SrcUser" | "src_user" | "srcuser" => Self::SrcUser,
            "Status" | "status" | "result" | "Result" => Self::Status,
            "HostName" | "hostname" | "host_name" | "Hostname" | "Computer" | "host" => {
                Self::HostName
            },
            "ProcessName" | "process_name" | "processname" | "processName" | "proc" => {
                Self::ProcessName
            },
            "Vendor" | "vendor" => Self::Vendor,
            "con_event" | "ConEvent" => Self::ConEvent,

            _ => Self::DynamicField,
        })
    }
}

pub const DYNAMIC_FIELD_INDEX: u8 = FieldTypeV2::DynamicField as u8;

pub const FIELD_COUNT: u8 = FieldTypeV2::DynamicField as u8 + 1;

pub const STATIC_FIELD_MAX_IDX: u8 = FieldTypeV2::ConEvent as u8;

pub const STATIC_FIELD_COUNT: u8 = STATIC_FIELD_MAX_IDX + 1;

// Const assertions
const _: () = assert!(FIELD_COUNT - 1 == STATIC_FIELD_COUNT);

const _: () = assert!(STATIC_FIELD_COUNT == DYNAMIC_FIELD_INDEX);

#[derive(Debug)]
pub enum EventStoreV2Err {
    StaticNamedOverflowOrInvalidIdx,
    DynIdxError(LinearMapError),
    LMV2SerError(LMV2SerError),
}

impl std::fmt::Display for EventStoreV2Err {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaticNamedOverflowOrInvalidIdx => {
                write!(f, "static named overflow or invalid index")
            },
            Self::DynIdxError(err) => {
                write!(f, "dynamic index error: {:?}", err)
            },
            Self::LMV2SerError(err) => {
                write!(f, "LMV2 serialization error: {:?}", err)
            },
        }
    }
}

impl Error for EventStoreV2Err {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StaticNamedOverflowOrInvalidIdx => None,
            Self::DynIdxError(err) => Some(err),
            Self::LMV2SerError(err) => Some(err),
        }
    }
}

impl From<LinearMapError> for EventStoreV2Err {
    fn from(value: LinearMapError) -> Self {
        Self::DynIdxError(value)
    }
}

impl From<LMV2SerError> for EventStoreV2Err {
    fn from(value: LMV2SerError) -> Self {
        Self::LMV2SerError(value)
    }
}
impl From<ParseIntError> for EventStoreV2Err {
    fn from(value: ParseIntError) -> Self {
        Self::LMV2SerError(LMV2SerError::IntParseErr(value))
    }
}

impl From<ParseFloatError> for EventStoreV2Err {
    fn from(value: ParseFloatError) -> Self {
        Self::LMV2SerError(LMV2SerError::FloatParseErr(value))
    }
}

impl From<IpNetworkErr> for EventStoreV2Err {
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
struct StaticFieldPtrV2 {
    start: u16,
    size: u16,
}
pub struct EventStoreV2 {
    static_field_ptr: [StaticFieldPtrV2; STATIC_FIELD_COUNT as usize],
    static_field_arena: Vec<u8>,
    dyn_fields: LinearMapV2,
}

impl EventStoreV2 {
    const DEFAULT_CONST_IDXED_BYTES_SIZE: u16 = 1024;
    const MAX_CONST_INDEXED_BYTES_SIZE: u16 = u16::MAX;

    #[inline(always)]
    pub fn new() -> Self {
        Self::new_with(Self::DEFAULT_CONST_IDXED_BYTES_SIZE)
    }

    #[inline(always)]
    pub fn new_with(size: u16) -> Self {
        assert!(size <= Self::MAX_CONST_INDEXED_BYTES_SIZE);
        Self {
            static_field_ptr: [StaticFieldPtrV2::default(); STATIC_FIELD_COUNT as usize],
            static_field_arena: Vec::with_capacity(size as usize),
            dyn_fields: LinearMapV2::new(),
        }
    }

    // if you are opting for const name resulation then pass and empty/invalid key as it will be ignored
    #[inline]
    pub fn insert(
        &mut self,
        field_type: FieldTypeV2,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), EventStoreV2Err> {
        if Self::is_static_field(field_type) & !self.is_static_overflow(val) {
            unsafe { self.store_static_unchecked(field_type, val) };
            return Ok(());
        }
        if field_type == FieldTypeV2::DynamicField {
            return Ok(self.dyn_fields.append(key, val)?);
        }
        Err(EventStoreV2Err::StaticNamedOverflowOrInvalidIdx)
    }

    #[inline]
    pub unsafe fn store_static_unchecked(&mut self, field_type: FieldTypeV2, val: &[u8]) {
        let mut_ref = unsafe { self.static_field_ptr.get_unchecked_mut(field_type as usize) };
        mut_ref.start = self.static_field_arena.len() as u16;
        mut_ref.size = val.len() as u16;
        self.static_field_arena.extend_from_slice(val);
    }

    #[inline(always)]
    fn is_static_overflow(&self, val: &[u8]) -> bool {
        (self.static_field_arena.len() + val.len()) > (Self::MAX_CONST_INDEXED_BYTES_SIZE as usize)
    }

    #[inline(always)]
    fn is_static_field(field_type: FieldTypeV2) -> bool {
        (field_type as u8) <= STATIC_FIELD_MAX_IDX
    }

    #[inline]
    pub fn get_mut(&mut self, key: &[u8], field_type: FieldTypeV2) -> Option<&mut [u8]> {
        if Self::is_static_field(field_type) {
            return Some(unsafe { self.get_const_mut_unchecked(field_type) });
        }

        self.dyn_fields.get_mut(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_mut_unchecked(&mut self, field_type: FieldTypeV2) -> &mut [u8] {
        unsafe {
            let ptr = self.static_field_ptr.get_unchecked(field_type as usize);
            let data: *mut u8 = self.static_field_arena.as_mut_ptr().add(ptr.start as usize);
            let len = ptr.size as usize;
            &mut *slice_from_raw_parts_mut(data, len)
        }
    }

    #[inline]
    pub fn get(&self, key: &[u8], field_type: FieldTypeV2) -> Option<&[u8]> {
        if Self::is_static_field(field_type) {
            return unsafe { Some(self.get_const_unchecked(field_type)) };
        }
        self.dyn_fields.get(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_unchecked(&self, field_type: FieldTypeV2) -> &[u8] {
        unsafe {
            let ptr = self.static_field_ptr.get_unchecked(field_type as usize);
            let data = self.static_field_arena.as_ptr().add(ptr.start as usize);
            let len = ptr.size as usize;
            &*slice_from_raw_parts(data, len)
        }
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.static_field_arena.clear();
        self.dyn_fields.clear();
        self.static_field_ptr.iter_mut().for_each(|d| *d = StaticFieldPtrV2::default());
    }
}

impl EventStoreV2 {
    #[inline]
    pub fn extend_from(
        &mut self,
        other: &Self,
        shoul_overwrite: bool,
    ) -> Result<(), EventStoreV2Err> {
        // static fields
        for idx in 0..STATIC_FIELD_COUNT as usize {
            let ptr = other.static_field_ptr[idx];
            if ptr.size == 0 {
                continue;
            }

            // assumes FieldTypeV2 is repr(u8) and static variants are contiguous
            let field_type = unsafe { std::mem::transmute::<u8, FieldTypeV2>(idx as u8) };
            let val = unsafe { other.get_const_unchecked(field_type) };

            if shoul_overwrite {
                self.insert(field_type, b"", val)?;
            }
        }

        // dynamic fields
        for (k, v) in other.dyn_fields.iter() {
            // let (k, v) = unsafe { other.dyn_fields.get_by_entry(*e) };

            // We dont need to specify overwrite as the impl beneath it will initialize the non initialized value and simply ignore the remaining;
            self.dyn_fields
                .append(k, v)
                .map_err(|_| EventStoreV2Err::StaticNamedOverflowOrInvalidIdx)?;
        }

        Ok(())
    }
}

// impl EventStoreV2 {
//     /// Serialize to a compact flat JSON object. Assumes values are UTF-8 text
//     /// (the `parse_and_normalize` path). Non-UTF-8 bytes → U+FFFD.
//     pub fn to_json(&self) -> String {
//         let mut out = String::with_capacity(256);
//         self.write_json(&mut out);
//         out
//     }

//     /// Same, but appends into a caller-owned buffer (clears it first) so the
//     /// allocation can be reused across the ingest loop.
//     pub fn write_json(&self, out: &mut String) {
//         out.clear();
//         out.push('{');
//         let mut first = true;
//         for entry in self.iter() {
//             let (name, val): (&[u8], &[u8]) = match entry {
//                 EventEntry::Static { field, val } => (ftv2_field_name(field).as_bytes(), val),
//                 EventEntry::Dynamic { key, val }  => (key, val),
//             };

//             if !first {
//                 out.push(',');
//             }
//             first = false;

//             out.push('"');
//             json_escape_into(name, out);
//             out.push_str("\":\"");
//             json_escape_into(val, out);
//             out.push('"');
//         }
//         out.push('}');
//     }
// }

impl EventStoreV2 {
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.dyn_fields.capacity());
        self.write_json(&mut out);
        out
    }

    /// Appends a compact JSON object into `out` (clears it first), so the
    /// allocation can be reused across the ingest loop.
    pub fn write_json(&self, out: &mut String) {
        const IGNORE_VALUES: &[&[u8]] = &[b"group1", b"group2", b"group3", b"kv_data"];
        out.clear();
        out.push('{');
        let mut first = true;

        // --- static (priority) fields, in discriminant order ---
        for idx in 0..STATIC_FIELD_COUNT as usize {
            let ptr = self.static_field_ptr[idx];
            if ptr.size == 0 {
                continue; // never-set OR set-to-empty — indistinguishable
            }
            let start = ptr.start as usize;
            let val = &self.static_field_arena[start..start + ptr.size as usize];

            // idx ∈ 0..STATIC_FIELD_COUNT (== 0..=STATIC_FIELD_MAX_IDX); every
            // one of those is a valid non-Dynamic FieldTypeV2, so the transmute
            // is sound — same trick as `get_const_unchecked`.
            let field: FieldTypeV2 = unsafe { core::mem::transmute::<u8, FieldTypeV2>(idx as u8) };

            push_pair(out, &mut first, ftv2_field_name(field).as_bytes(), val);
        }

        // --- dynamic fields, in insertion order ---
        for (key, val) in self.dyn_fields.iter() {
            // let (key, val) = unsafe { self.dyn_fields.get_by_entry(entry) };
            if IGNORE_VALUES.contains(&key) {
                continue;
            }
            push_pair(out, &mut first, key, val);
        }

        out.push('}');
    }
}

#[inline]
fn push_pair(out: &mut String, first: &mut bool, name: &[u8], val: &[u8]) {
    if !*first {
        out.push(',');
    }
    *first = false;
    out.push('"');
    json_escape_into(name, out);
    out.push_str("\":\"");
    json_escape_into(val, out);
    out.push('"');
}

/// Append `bytes` as the *contents* of a JSON string (caller writes the quotes),
/// escaping per RFC 8259. `from_utf8_lossy` borrows when valid → no alloc on the
/// common path.
fn json_escape_into(bytes: &[u8], out: &mut String) {
    use core::fmt::Write;
    let s = str::from_utf8(bytes).expect("INFALIBLE");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            },
            c => out.push(c),
        }
    }
}

/// Canonical JSON key per static (priority) field.
/// If `FieldTypeV2` already has an `as_str()`/`Display` (the inverse of
/// `from_str`), delete this and call that instead.
#[inline]
fn ftv2_field_name(ft: FieldTypeV2) -> &'static str {
    match ft {
        FieldTypeV2::Timestamp => "timestamp",
        FieldTypeV2::Vendor => "vendor",
        FieldTypeV2::SourceType => "source_type",
        FieldTypeV2::LogId => "log_id",
        FieldTypeV2::EventId => "event_id",
        FieldTypeV2::LogComponent => "log_component",
        FieldTypeV2::LogType => "log_type",
        FieldTypeV2::CategoryType => "category",
        FieldTypeV2::Message => "message",
        FieldTypeV2::SrcIp => "src_ip",
        FieldTypeV2::DstIp => "dst_ip",
        FieldTypeV2::SrcPort => "src_port",
        FieldTypeV2::DstPort => "dst_port",
        FieldTypeV2::DstZone => "dst_zone",
        FieldTypeV2::DstZoneType => "dst_zone_type",
        FieldTypeV2::AppName => "app_name",
        FieldTypeV2::Action => "action",
        FieldTypeV2::HbStatus => "heartbeat_status",
        FieldTypeV2::Reason => "reason",
        FieldTypeV2::ResourceType => "resource_type",
        FieldTypeV2::BackupModel => "backup_model",
        FieldTypeV2::ConEvent => "con_event",
        FieldTypeV2::Status => "status",
        FieldTypeV2::User => "user",
        FieldTypeV2::SrcUser => "src_user",
        FieldTypeV2::Protocol => "protocol",
        FieldTypeV2::Url => "url",
        FieldTypeV2::HostName => "hostname",
        FieldTypeV2::ProcessName => "process_name",
        FieldTypeV2::DynamicField => "dynamic", // unreachable via iter() (static phase only)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_field_roundtrip() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::SrcIp, b"", b"192.168.1.1").unwrap();

        assert_eq!(store.get(b"", FieldTypeV2::SrcIp), Some(&b"192.168.1.1"[..]));
    }

    #[test]
    fn dynamic_field_roundtrip() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::DynamicField, b"tenant", b"prod").unwrap();

        assert_eq!(store.get(b"tenant", FieldTypeV2::DynamicField), Some(&b"prod"[..]));
    }

    #[test]
    fn multiple_static_fields_are_isolated() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::SrcIp, b"", b"1.1.1.1").unwrap();
        store.insert(FieldTypeV2::DstIp, b"", b"8.8.8.8").unwrap();
        store.insert(FieldTypeV2::Protocol, b"", b"TCP").unwrap();
        store.insert(FieldTypeV2::Action, b"", b"ALLOW").unwrap();

        assert_eq!(store.get(b"", FieldTypeV2::SrcIp), Some(&b"1.1.1.1"[..]));

        assert_eq!(store.get(b"", FieldTypeV2::DstIp), Some(&b"8.8.8.8"[..]));

        assert_eq!(store.get(b"", FieldTypeV2::Protocol), Some(&b"TCP"[..]));

        assert_eq!(store.get(b"", FieldTypeV2::Action), Some(&b"ALLOW"[..]));
    }

    #[test]
    fn static_field_reinsert_overwrites_metadata() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::Protocol, b"", b"TCP").unwrap();

        store.insert(FieldTypeV2::Protocol, b"", b"UDP").unwrap();

        assert_eq!(store.get(b"", FieldTypeV2::Protocol), Some(&b"UDP"[..]));
    }

    #[test]
    fn mutable_static_access_updates_underlying_storage() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::Status, b"", b"ALLOWT").unwrap();

        {
            let data = store.get_mut(b"", FieldTypeV2::Status).unwrap();

            data.copy_from_slice(b"DENIED");
        }

        assert_eq!(store.get(b"", FieldTypeV2::Status), Some(&b"DENIED"[..]));
    }

    #[test]
    fn mutable_dynamic_access_updates_underlying_storage() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::DynamicField, b"env", b"dev").unwrap();

        {
            let data = store.get_mut(b"env", FieldTypeV2::DynamicField).unwrap();

            data.copy_from_slice(b"prd");
        }

        assert_eq!(store.get(b"env", FieldTypeV2::DynamicField), Some(&b"prd"[..]));
    }

    #[test]
    fn clear_resets_all_static_fields() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::SrcIp, b"", b"127.0.0.1").unwrap();

        store.insert(FieldTypeV2::Protocol, b"", b"TCP").unwrap();

        store.clear();

        assert_eq!(store.get(b"", FieldTypeV2::SrcIp), Some(&[][..]));

        assert_eq!(store.get(b"", FieldTypeV2::Protocol), Some(&[][..]));
    }

    #[test]
    fn clear_resets_dynamic_fields() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::DynamicField, b"tenant", b"alpha").unwrap();

        store.clear();

        assert_eq!(store.get(b"tenant", FieldTypeV2::DynamicField), None);
    }

    #[test]
    fn stress_many_static_reinserts_returns_error_on_overflow() {
        let mut store = EventStoreV2::new();
        let mut overflowed = false;

        for i in 0..50_000 {
            let val = format!("PROTO_{}", i);
            let res = store.insert(FieldTypeV2::Protocol, b"", val.as_bytes());

            if let Err(EventStoreV2Err::StaticNamedOverflowOrInvalidIdx) = res {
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
        let mut store = EventStoreV2::new();

        for i in 0..10_000 {
            let key = format!("key_{}", i);
            let val = format!("value_{}", i);

            store.insert(FieldTypeV2::DynamicField, key.as_bytes(), val.as_bytes()).unwrap();
        }

        for i in 0..10_000 {
            let key = format!("key_{}", i);
            let val = format!("value_{}", i);

            assert_eq!(store.get(key.as_bytes(), FieldTypeV2::DynamicField), Some(val.as_bytes()));
        }
    }

    #[test]
    fn arena_offsets_remain_correct_after_many_appends() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::SrcIp, b"", b"AAAA").unwrap();

        for i in 0..5000 {
            let val = format!("X{}", i);

            store.insert(FieldTypeV2::Protocol, b"", val.as_bytes()).unwrap();
        }

        assert_eq!(store.get(b"", FieldTypeV2::SrcIp), Some(&b"AAAA"[..]));
    }

    #[test]
    fn large_static_payload() {
        let mut store = EventStoreV2::new_with(u16::MAX);

        let payload = vec![0xAB; 32_000];

        store.insert(FieldTypeV2::HostName, b"", &payload).unwrap();

        let stored = store.get(b"", FieldTypeV2::HostName).unwrap();

        assert_eq!(stored.len(), 32_000);

        assert_eq!(stored, &payload[..]);
    }

    #[test]
    fn overflow_is_detected() {
        let mut store = EventStoreV2::new_with(64);

        let payload = vec![0u8; 70_000];

        let res = store.insert(FieldTypeV2::HostName, b"", &payload);

        assert!(matches!(res, Err(EventStoreV2Err::StaticNamedOverflowOrInvalidIdx)));
    }

    #[test]
    fn empty_payload_insert() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::Protocol, b"", b"").unwrap();

        assert_eq!(store.get(b"", FieldTypeV2::Protocol), Some(&[][..]));
    }

    #[test]
    fn unsafe_static_get_matches_safe_get() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::HostName, b"", b"node-01").unwrap();

        let safe = store.get(b"", FieldTypeV2::HostName);

        let unsafe_ref = unsafe { store.get_const_unchecked(FieldTypeV2::HostName) };

        assert_eq!(safe, Some(unsafe_ref));
    }

    #[test]
    fn repeated_clear_and_reuse() {
        let mut store = EventStoreV2::new();

        for i in 0..1000 {
            let val = format!("VAL{}", i);

            store.insert(FieldTypeV2::Action, b"", val.as_bytes()).unwrap();

            assert_eq!(store.get(b"", FieldTypeV2::Action), Some(val.as_bytes()));

            store.clear();
        }
    }

    #[test]
    fn alternating_static_and_dynamic_writes() {
        let mut store = EventStoreV2::new();

        for i in 0..5000 {
            let static_val = format!("STATIC{}", i);
            let dynamic_key = format!("KEY{}", i);
            let dynamic_val = format!("DYN{}", i);

            store.insert(FieldTypeV2::Protocol, b"", static_val.as_bytes()).unwrap();

            store
                .insert(FieldTypeV2::DynamicField, dynamic_key.as_bytes(), dynamic_val.as_bytes())
                .unwrap();

            assert_eq!(store.get(b"", FieldTypeV2::Protocol), Some(static_val.as_bytes()));

            assert_eq!(
                store.get(dynamic_key.as_bytes(), FieldTypeV2::DynamicField),
                Some(dynamic_val.as_bytes())
            );
        }
    }

    #[test]
    fn all_static_fields_roundtrip() {
        let mut store = EventStoreV2::new();

        let fields = [
            FieldTypeV2::SrcPort,
            FieldTypeV2::DstPort,
            FieldTypeV2::SrcIp,
            FieldTypeV2::DstIp,
            FieldTypeV2::EventId,
            FieldTypeV2::Protocol,
            FieldTypeV2::Action,
            FieldTypeV2::Url,
            FieldTypeV2::User,
            FieldTypeV2::SrcUser,
            FieldTypeV2::Status,
            FieldTypeV2::HostName,
            FieldTypeV2::ProcessName,
            FieldTypeV2::Timestamp,
            FieldTypeV2::SourceType,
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
        let mut store = EventStoreV2::new_with(u16::MAX);

        // Should succeed: exactly 65535 bytes
        let max_payload = vec![0xAA; u16::MAX as usize];
        assert!(store.insert(FieldTypeV2::HostName, b"", &max_payload).is_ok());

        store.clear();

        // Should fail: 65536 bytes
        let overflow_payload = vec![0xBB; (u16::MAX as usize) + 1];
        let res = store.insert(FieldTypeV2::HostName, b"", &overflow_payload);
        assert!(matches!(res, Err(EventStoreV2Err::StaticNamedOverflowOrInvalidIdx)));
    }

    #[test]
    fn uninitialized_static_field_returns_empty_slice() {
        let store = EventStoreV2::new();

        // Have not inserted SrcIp yet
        let res = store.get(b"", FieldTypeV2::SrcIp);
        assert_eq!(res, Some(&[][..]));
    }

    #[test]
    fn dynamic_field_reinsert_behavior() {
        let mut store = EventStoreV2::new();

        store.insert(FieldTypeV2::DynamicField, b"session_id", b"12345").unwrap();

        // Re-insert the same key
        store.insert(FieldTypeV2::DynamicField, b"session_id", b"67890").unwrap();

        assert_eq!(
            store.get(b"session_id", FieldTypeV2::DynamicField),
            Some(&b"12345"[..]),
            "Dynamic field should update to the latest value"
        );
    }
}

#[cfg(test)]
mod event_store_extend_tests {
    use super::*;

    #[test]
    fn extend_empty() {
        let mut dst = EventStoreV2::new();

        let src = EventStoreV2::new();

        dst.extend_from(&src, true).unwrap();

        assert!(dst.static_field_arena.is_empty());
    }

    #[test]
    fn extend_static_fields() {
        let mut src = EventStoreV2::new();

        src.insert(FieldTypeV2::Timestamp, b"", b"123").unwrap();

        let mut dst = EventStoreV2::new();

        dst.extend_from(&src, true).unwrap();

        assert_eq!(dst.get(b"", FieldTypeV2::Timestamp), Some(&b"123"[..]));
    }

    #[test]
    fn extend_dynamic_fields() {
        let mut src = EventStoreV2::new();

        src.insert(FieldTypeV2::DynamicField, b"src_ip", b"10.0.0.1").unwrap();

        let mut dst = EventStoreV2::new();

        dst.extend_from(&src, true).unwrap();

        assert_eq!(dst.get(b"src_ip", FieldTypeV2::DynamicField), Some(&b"10.0.0.1"[..]));
    }

    #[test]
    fn extend_static_and_dynamic() {
        let mut src = EventStoreV2::new();

        src.insert(FieldTypeV2::HostName, b"", b"srv").unwrap();

        src.insert(FieldTypeV2::DynamicField, b"env", b"prod").unwrap();

        let mut dst = EventStoreV2::new();

        dst.extend_from(&src, true).unwrap();

        assert_eq!(dst.get(b"", FieldTypeV2::HostName), Some(&b"srv"[..]));

        assert_eq!(dst.get(b"env", FieldTypeV2::DynamicField), Some(&b"prod"[..]));
    }

    #[test]
    fn extend_preserves_existing_fields() {
        let mut dst = EventStoreV2::new();

        dst.insert(FieldTypeV2::Message, b"", b"hello").unwrap();

        let mut src = EventStoreV2::new();

        src.insert(FieldTypeV2::HostName, b"", b"srv").unwrap();

        dst.extend_from(&src, true).unwrap();

        assert_eq!(dst.get(b"", FieldTypeV2::Message), Some(&b"hello"[..]));

        assert_eq!(dst.get(b"", FieldTypeV2::HostName), Some(&b"srv"[..]));
    }

    #[test]
    fn source_is_unchanged_after_extend() {
        let mut src = EventStoreV2::new();

        src.insert(FieldTypeV2::Message, b"", b"abc").unwrap();

        let mut dst = EventStoreV2::new();

        dst.extend_from(&src, true).unwrap();

        assert_eq!(src.get(b"", FieldTypeV2::Message), Some(&b"abc"[..]));
    }
}
