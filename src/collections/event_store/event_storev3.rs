use std::{
    cmp::Ordering::{Equal, Greater, Less},
    error::Error,
    num::{ParseFloatError, ParseIntError},
    ptr::{slice_from_raw_parts, slice_from_raw_parts_mut},
};

use serde::Serialize;

use crate::{
    collections::{
        ip_networks::IpNetworkErr,
        linearmaps::v2::{LinearMapError, LinearMapV2, LMV2SerError},
    },
    dsl_rulev4::get_static_slice,
};

// This is an Generic Enum which reprecent an 32 fields of store which should be explicetely configured
#[repr(u8)]
#[derive(Debug, PartialEq, Clone, Copy, Serialize)]
pub enum FieldTypeV3 {
    Point0 = 0,
    Point1 = 1,
    Point2 = 2,
    Point3 = 3,
    Point4 = 4,
    Point5 = 5,
    Point6 = 6,
    Point7 = 7,
    Point8 = 8,
    Point9 = 9,
    Point10 = 10,
    Point11 = 11,
    Point12 = 12,
    Point13 = 13,
    Point14 = 14,
    Point15 = 15,
    Point16 = 16,
    Point17 = 17,
    Point18 = 18,
    Point19 = 19,
    Point20 = 20,
    Point21 = 21,
    Point22 = 22,
    Point23 = 23,
    Point24 = 24,
    Point25 = 25,
    Point26 = 26,
    Point27 = 27,
    Point28 = 28,
    Point29 = 29,
    Point30 = 30,
    Point31 = 31,
    DynamicField = 32,
}

pub const DYNAMIC_FIELD_INDEX: u8 = FieldTypeV3::DynamicField as u8;

pub const FIELD_COUNT: u8 = FieldTypeV3::DynamicField as u8 + 1;

pub const STATIC_FIELD_MAX_IDX: u8 = FieldTypeV3::Point31 as u8;

pub const STATIC_FIELD_COUNT: u8 = STATIC_FIELD_MAX_IDX + 1;

/// Created for Assertion by considering Future maintanence.
const _: () = assert!(STATIC_FIELD_COUNT == 32, "static field count must stay 32");
const _: () = assert!(FIELD_COUNT == 33, "total field count must stay 33");
const _: () = assert!(DYNAMIC_FIELD_INDEX == 32, "dynamic field must be index 32");

// #[repr(C, align(4))]
// #[derive(Debug, Clone)]
// struct SkipTable {
//     start_len: u16,
//     end_len: u16,
//     median_len: u16,
//     median_idx: u8,
// }

#[derive(Debug, Clone)]
pub struct FieldTypeHolder {
    list: &'static [&'static str],
    field_types: &'static [FieldTypeV3],
}

impl From<&[(&'static str, FieldTypeV3)]> for FieldTypeHolder {
    fn from(value: &[(&'static str, FieldTypeV3)]) -> Self {
        assert!(
            value.len() <= (STATIC_FIELD_COUNT as usize),
            "The len of input must be <={} ",
            STATIC_FIELD_COUNT
        );
        let mut vec_value = value.to_vec();
        vec_value.sort_by(|a, b| {
            if a.0.len() == b.0.len() {
                return a.0.cmp(b.0);
            }
            a.0.len().cmp(&b.0.len())
        });

        let res = vec_value.iter().all(|d| d.0.len() <= Self::MAX_FIELD_LEN);

        assert!(res, "Length of the field need to be less then:{}", Self::MAX_FIELD_LEN);

        // Duplicate entries will break the flow
        for w in vec_value.windows(2) {
            assert_ne!(w[0].0, w[1].0, "duplicate field name: {}", w[0].0);
        }

        // The Vec Shoudnt contain `DynamicField` if so then it breaks the flow
        assert!(
            vec_value.iter().all(|(_, ft)| *ft != FieldTypeV3::DynamicField),
            "DynamicField is reserved"
        );

        let mut name_list = vec![];
        let mut field_types = vec![];
        vec_value.iter().for_each(|(name, ft)| {
            name_list.push(*name);
            field_types.push(*ft);
        });

        // Created for Assertion by considering Future maintanence.
        assert_eq!(
            name_list.len(),
            field_types.len(),
            "Both NameList and FieldTypes Len should be same"
        );
        let fiel_type_2 = get_static_slice(&field_types);
        eprintln!("src len={} returned len={}", field_types.len(), fiel_type_2.len());
        eprintln!("src len={} returned len={}", field_types.len(), fiel_type_2.len());
        assert_eq!(fiel_type_2.len(), field_types.len(), "get_static_slice length mismatch");
        assert_eq!(fiel_type_2, field_types);

        // // Safe to do as we check and return if the list is empty
        // let end_idx = name_list.len() as u8 - 1;
        // // (Start + End) / 2
        // let median_idx = (0 + end_idx) >> 1;

        // // Safe As we assert wrt `Self::MAX_FIELD_LEN` which is again = `u16::MAX`
        // let start_len = name_list[0].len() as u16;
        // let end_len = name_list[end_idx as usize].len() as u16;
        // let median_len = name_list[median_idx as usize].len() as u16;

        Self { list: get_static_slice(&name_list), field_types: fiel_type_2 }
    }
}

impl FieldTypeHolder {
    pub const MAX_FIELD_LEN: usize = u16::MAX as usize;

    #[inline]
    pub fn get_ft<'a>(&self, key: &'a str) -> (FieldTypeV3, &'a str) {
        let res = self.get_ft_static(key).unwrap_or((FieldTypeV3::DynamicField, key));
        res
    }

    #[inline]
    pub fn get_ft_static(&self, key: &str) -> Option<(FieldTypeV3, &'static str)> {
        // Linear search with early exit over sorted static fields.
        // Small fixed field count (<32) makes this cheaper than binary search.
        if !self.list.is_empty() {
            // Internally we call `get_ft_static_by_idx_hint`
            return self.get_ft_static_by_idx_hint(key, 0);
        }
        None
    }

    #[inline(always)]
    // Starts searching from the index which is passed as an input
    // Safety# The passed input must be valid index else the fn will pannic
    fn get_ft_static_by_idx_hint(&self, key: &str, idx: u8) -> Option<(FieldTypeV3, &'static str)> {
        // Linear search with early exit over sorted static fields.
        // Small fixed field count (<32) makes this cheaper than binary search.
        for idx in (idx as usize)..self.list.len() {
            match key.len().cmp(&self.list[idx].len()) {
                Equal => {
                    if key == self.list[idx] {
                        return Some((self.field_types[idx], self.list[idx]));
                    } else if key < self.list[idx] {
                        return None;
                    }
                },
                Less => return None, // sorted: gone past it
                Greater => {},
            }
        }
        None
    }

    // pub fn get_ft_static_by_smart_linear_search(
    //     &self,
    //     key: &str,
    // ) -> Option<(FieldTypeV3, &'static str)> {
    //     let st_size = self.skip_table.start_len as usize;
    //     let ed_size = self.skip_table.end_len as usize;
    //     let median = self.skip_table.median_len as usize;

    //     let key_len = key.len();
    //     if (key_len < st_size) | (key_len > ed_size) {
    //         return None;
    //     }

    //     let start_idx;

    //     if key_len >= median {
    //         start_idx = self.skip_table.median_idx;
    //     } else {
    //         start_idx = 0
    //     }

    //     self.get_ft_static_by_idx_hint(key, start_idx)
    // }

    #[inline]
    pub fn get_static_str(&self, ft: FieldTypeV3) -> Option<&'static str> {
        for idx in 0..self.field_types.len() {
            if self.field_types[idx] == ft {
                return Some(self.list[idx]);
            }
        }
        None
    }
}

#[derive(Debug)]
pub enum EventStoreV3Err {
    StaticNamedOverflowOrInvalidIdx,
    DynIdxError(LinearMapError),
    LMV2SerError(LMV2SerError),
}

impl std::fmt::Display for EventStoreV3Err {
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

impl Error for EventStoreV3Err {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::StaticNamedOverflowOrInvalidIdx => None,
            Self::DynIdxError(err) => Some(err),
            Self::LMV2SerError(err) => Some(err),
        }
    }
}

impl From<LinearMapError> for EventStoreV3Err {
    fn from(value: LinearMapError) -> Self {
        Self::DynIdxError(value)
    }
}

impl From<LMV2SerError> for EventStoreV3Err {
    fn from(value: LMV2SerError) -> Self {
        Self::LMV2SerError(value)
    }
}
impl From<ParseIntError> for EventStoreV3Err {
    fn from(value: ParseIntError) -> Self {
        Self::LMV2SerError(LMV2SerError::IntParseErr(value))
    }
}

impl From<ParseFloatError> for EventStoreV3Err {
    fn from(value: ParseFloatError) -> Self {
        Self::LMV2SerError(LMV2SerError::FloatParseErr(value))
    }
}

impl From<IpNetworkErr> for EventStoreV3Err {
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
struct StaticFieldPtrV3 {
    start: u16,
    size: u16,
}

pub struct EventStoreV3 {
    static_field_ptr: [StaticFieldPtrV3; STATIC_FIELD_COUNT as usize],
    static_field_arena: Vec<u8>,
    dyn_fields: LinearMapV2,
    ft_holder: FieldTypeHolder,
}

impl EventStoreV3 {
    const DEFAULT_CONST_IDXED_BYTES_SIZE: u16 = 1024;
    const MAX_CONST_INDEXED_BYTES_SIZE: u16 = u16::MAX;

    #[inline(always)]
    pub fn new(ft_holder: FieldTypeHolder) -> Self {
        Self::new_with(Self::DEFAULT_CONST_IDXED_BYTES_SIZE, ft_holder)
    }

    #[inline(always)]
    pub fn new_with(size: u16, ft_holder: FieldTypeHolder) -> Self {
        assert!(size <= Self::MAX_CONST_INDEXED_BYTES_SIZE);
        Self {
            static_field_ptr: [StaticFieldPtrV3::default(); STATIC_FIELD_COUNT as usize],
            static_field_arena: Vec::with_capacity(size as usize),
            dyn_fields: LinearMapV2::new(),
            ft_holder,
        }
    }

    // if you are opting for const name resulation then pass and empty/invalid key as it will be ignored
    #[inline]
    pub fn insert(
        &mut self,
        field_type: FieldTypeV3,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), EventStoreV3Err> {
        if Self::is_static_field(field_type) & !self.is_static_overflow(val) {
            unsafe { self.store_static_unchecked(field_type, val) };
            return Ok(());
        }
        if field_type == FieldTypeV3::DynamicField {
            return Ok(self.dyn_fields.append(key, val)?);
        }
        // let key = str::from_utf8(key);
        // let val = str::from_utf8(val);
        // let fth = format!("{:?}", self.ft_holder);
        Err(EventStoreV3Err::StaticNamedOverflowOrInvalidIdx)
    }

    #[inline]
    pub unsafe fn store_static_unchecked(&mut self, field_type: FieldTypeV3, val: &[u8]) {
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
    fn is_static_field(field_type: FieldTypeV3) -> bool {
        (field_type as u8) <= STATIC_FIELD_MAX_IDX
    }

    #[inline]
    pub fn get_mut(&mut self, key: &[u8], field_type: FieldTypeV3) -> Option<&mut [u8]> {
        if Self::is_static_field(field_type) {
            return Some(unsafe { self.get_const_mut_unchecked(field_type) });
        }

        self.dyn_fields.get_mut(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_mut_unchecked(&mut self, field_type: FieldTypeV3) -> &mut [u8] {
        unsafe {
            let ptr = self.static_field_ptr.get_unchecked(field_type as usize);
            let data: *mut u8 = self.static_field_arena.as_mut_ptr().add(ptr.start as usize);
            let len = ptr.size as usize;
            &mut *slice_from_raw_parts_mut(data, len)
        }
    }

    #[inline]
    pub fn get(&self, key: &[u8], field_type: FieldTypeV3) -> Option<&[u8]> {
        if Self::is_static_field(field_type) {
            return unsafe { Some(self.get_const_unchecked(field_type)) };
        }
        self.dyn_fields.get(key)
    }

    #[inline(always)]
    pub unsafe fn get_const_unchecked(&self, field_type: FieldTypeV3) -> &[u8] {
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
        self.static_field_ptr.iter_mut().for_each(|d| *d = StaticFieldPtrV3::default());
    }

    #[inline(always)]
    pub fn ft_holder(&self) -> &FieldTypeHolder {
        &self.ft_holder
    }

    #[inline(always)]
    pub fn lmv2(&self) -> &LinearMapV2 {
        &self.dyn_fields
    }
}

impl EventStoreV3 {
    #[inline]
    pub fn extend_from(
        &mut self,
        other: &Self,
        shoul_overwrite: bool,
    ) -> Result<(), EventStoreV3Err> {
        // static fields
        for idx in 0..STATIC_FIELD_COUNT as usize {
            let ptr = other.static_field_ptr[idx];
            if ptr.size == 0 {
                continue;
            }

            // assumes FieldTypeV3 is repr(u8) and static variants are contiguous
            let field_type = unsafe { std::mem::transmute::<u8, FieldTypeV3>(idx as u8) };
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
                .map_err(|_| EventStoreV3Err::StaticNamedOverflowOrInvalidIdx)?;
        }

        Ok(())
    }
}

impl EventStoreV3 {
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
            // one of those is a valid non-Dynamic FieldTypeV3, so the transmute
            // is sound — same trick as `get_const_unchecked`.
            let field: FieldTypeV3 = unsafe { core::mem::transmute::<u8, FieldTypeV3>(idx as u8) };

            /// Canonical JSON key per static (priority) field.
            /// If `FieldTypeV3` already has an `as_str()`/`Display` (the inverse of
            /// `from_str`), delete this and call that instead.
            #[inline]
            fn ftv2_field_name(ft: FieldTypeV3, ft_holder: &FieldTypeHolder) -> &'static str {
                ft_holder
                    .get_static_str(ft)
                    .expect("Infalible Something Wrong in the execution. plz check the ESV3")
            }

            push_pair(out, &mut first, ftv2_field_name(field, &self.ft_holder).as_bytes(), val);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(data: &[(&'static str, FieldTypeV3)]) -> FieldTypeHolder {
        FieldTypeHolder::from(data)
    }

    #[test]
    fn should_find_existing_field() {
        let h = holder(&[("src", FieldTypeV3::Point0), ("dst", FieldTypeV3::Point1)]);

        assert_eq!(h.get_ft("src"), (FieldTypeV3::Point0, "src"));

        assert_eq!(h.get_ft("dst"), (FieldTypeV3::Point1, "dst"));
    }

    #[test]
    fn should_return_dynamic_for_unknown_field() {
        let h = holder(&[("src", FieldTypeV3::Point0), ("dst", FieldTypeV3::Point1)]);

        assert_eq!(h.get_ft("hello"), (FieldTypeV3::DynamicField, "hello"));
    }

    // verifies sort + lookup still works
    #[test]
    fn should_work_when_input_is_unsorted() {
        let h = holder(&[
            ("zebra", FieldTypeV3::Point0),
            ("alpha", FieldTypeV3::Point1),
            ("middle", FieldTypeV3::Point2),
        ]);

        assert_eq!(h.get_ft("alpha"), (FieldTypeV3::Point1, "alpha"));

        assert_eq!(h.get_ft("middle"), (FieldTypeV3::Point2, "middle"));

        assert_eq!(h.get_ft("zebra"), (FieldTypeV3::Point0, "zebra"));
    }

    #[test]
    fn should_stop_early_when_key_is_before_first() {
        let h = holder(&[("cat", FieldTypeV3::Point0), ("dog", FieldTypeV3::Point1)]);

        assert_eq!(h.get_ft("apple"), (FieldTypeV3::DynamicField, "apple"));
    }

    #[test]
    fn should_return_none_for_dynamic_field_reverse_lookup() {
        let h = holder(&[("src", FieldTypeV3::Point0)]);

        assert_eq!(h.get_static_str(FieldTypeV3::DynamicField), None);
    }

    #[test]
    fn should_reverse_lookup_correctly_after_sorting() {
        let h = holder(&[("zzz", FieldTypeV3::Point0), ("aaa", FieldTypeV3::Point1)]);

        // this previously broke
        assert_eq!(h.get_static_str(FieldTypeV3::Point0), Some("zzz"));

        assert_eq!(h.get_static_str(FieldTypeV3::Point1), Some("aaa"));
    }

    #[test]
    fn should_return_none_for_unconfigured_field() {
        let h = holder(&[("src", FieldTypeV3::Point0)]);

        assert_eq!(h.get_static_str(FieldTypeV3::Point20), None);
    }

    #[test]
    fn should_handle_empty_holder() {
        let h = holder(&[]);

        assert_eq!(h.get_ft("abc"), (FieldTypeV3::DynamicField, "abc"));

        assert_eq!(h.get_static_str(FieldTypeV3::Point0), None);
    }

    // This exposes your current duplicate problem
    #[test]
    #[should_panic(expected = "duplicate field name")]
    fn duplicate_names_should_be_detected() {
        let h = holder(&[("src", FieldTypeV3::Point0), ("src", FieldTypeV3::Point1)]);

        let result = h.get_ft("src");

        assert!(result == (FieldTypeV3::Point0, "src") || result == (FieldTypeV3::Point1, "src"));

        // nondeterministic semantics → bug
    }

    #[test]
    fn every_registered_field_should_roundtrip() {
        let h = holder(&[
            ("a", FieldTypeV3::Point0),
            ("b", FieldTypeV3::Point1),
            ("c", FieldTypeV3::Point2),
        ]);

        for ft in [FieldTypeV3::Point0, FieldTypeV3::Point1, FieldTypeV3::Point2] {
            let s = h.get_static_str(ft).unwrap();

            let (returned_ft, _) = h.get_ft(s);

            assert_eq!(returned_ft, ft);
        }
    }
}
