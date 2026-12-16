use std::{
    cmp::Ordering, fmt, marker::PhantomData, net::AddrParseError, num::{ParseFloatError, ParseIntError}, ptr::{slice_from_raw_parts, slice_from_raw_parts_mut},
};

use serde::{Deserialize, Serialize};

use crate::collections::ip_networks::{IpNetworkBytesErr, IpNetworkErr};

#[repr(C, align(4))]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Entry {
    pub key_start: u32,
    pub val_start: u32,
    pub key_len: u16,
    pub val_len: u16,
    _private: PhantomData<()>,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize)]
#[repr(C, align(4))]
struct MetaEntry {
    entry_idx: u16,
    key_size: u16,
}

#[derive(Debug, PartialEq)]
pub enum LinearMapError {
    Overflow,
}

impl std::fmt::Display for LinearMapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LinearMapError::Overflow => {
                write!(f, "overflow occurred")
            },
        }
    }
}


#[derive(Debug, PartialEq)]
pub enum LMV2SerError {
    Overflow,

    StrParseErr,

    IntParseErr(ParseIntError),

    FloatParseErr(ParseFloatError),

    IpParseErr(AddrParseError),

    CidrInvalidToken,

    InvalidLength,

    InvalidIpVersion,

    InvalidSubnet,
}

impl fmt::Display for LMV2SerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Overflow => write!(f, "value overflow"),

            Self::StrParseErr => write!(f, "string parse error"),

            Self::IntParseErr(err) => write!(f, "integer parse error: {}", err),

            Self::FloatParseErr(err) => write!(f, "float parse error: {}", err),

            Self::IpParseErr(err) => write!(f, "ip parse error: {}", err),

            Self::CidrInvalidToken => write!(f, "invalid CIDR token"),

            Self::InvalidLength => write!(f, "invalid length"),

            Self::InvalidIpVersion => write!(f, "invalid IP version"),

            Self::InvalidSubnet => write!(f, "invalid subnet"),
        }
    }
}

impl std::error::Error for LMV2SerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::IntParseErr(err) => Some(err),

            Self::FloatParseErr(err) => Some(err),

            Self::IpParseErr(err) => Some(err),

            _ => None,
        }
    }
}

// ------------------------------------------------
// FROM IMPLS
// ------------------------------------------------

impl From<ParseIntError> for LMV2SerError {
    #[inline(always)]
    fn from(value: ParseIntError) -> Self {
        Self::IntParseErr(value)
    }
}

impl From<ParseFloatError> for LMV2SerError {
    #[inline(always)]
    fn from(value: ParseFloatError) -> Self {
        Self::FloatParseErr(value)
    }
}

impl From<AddrParseError> for LMV2SerError {
    #[inline(always)]
    fn from(value: AddrParseError) -> Self {
        Self::IpParseErr(value)
    }
}

impl From<IpNetworkErr> for LMV2SerError {
    #[inline(always)]
    fn from(value: IpNetworkErr) -> Self {
        match value {
            IpNetworkErr::IntParseError(e) => Self::IntParseErr(e),

            IpNetworkErr::AddrParseError(e) => Self::IpParseErr(e),

            IpNetworkErr::CidrInvalidToken => Self::CidrInvalidToken,
        }
    }
}

impl From<IpNetworkBytesErr> for LMV2SerError {
    #[inline(always)]
    fn from(value: IpNetworkBytesErr) -> Self {
        match value {
            IpNetworkBytesErr::InvalidLength => Self::InvalidLength,

            IpNetworkBytesErr::InvalidIpVersion => Self::InvalidIpVersion,

            IpNetworkBytesErr::InvalidSubnet => Self::InvalidSubnet,
        }
    }
}

impl From<LinearMapError> for LMV2SerError {
    fn from(_: LinearMapError) -> Self {
        Self::Overflow
    }
}

impl std::error::Error for LinearMapError {}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct LinearMapV2 {
    pub(crate) raw_keys: Vec<u8>,
    pub(crate) raw_values: Vec<u8>,
    pub(crate) entries: Vec<Entry>,
    is_sorted: bool,
    start_meta: MetaEntry,
    median_meta: MetaEntry,
    end_meta: MetaEntry,
}

impl LinearMapV2 {
    pub const MAX_BYTE_LEN: usize = u32::MAX as usize;
    pub const MAX_KEY_VAL_SIZE: usize = u16::MAX as usize;

    pub const MAX_ENTRIES: u16 = u16::MAX;

    /// Arbitrary defaults from logs because
    /// I'm lazy & Int & Dumb all at the same time like Shodingers-cat
    /// So summoning magic numbers and calling it engineering.
    const DEFAULT_ENTRIES: u16 = 55;

    const DEFAULT_ENTRY_KEY_SIZE: u16 = 10;
    const DEFAULT_ENTRY_VAL_SIZE: u16 = 20;

    pub fn new() -> Self {
        Self::new_with(
            Self::DEFAULT_ENTRIES,
            Self::DEFAULT_ENTRY_KEY_SIZE,
            Self::DEFAULT_ENTRY_VAL_SIZE,
        )
    }
    pub fn new_with(n_entries: u16, key_size: u16, val_size: u16) -> Self {
        Self {
            raw_keys: Vec::with_capacity(n_entries as usize * key_size as usize),
            raw_values: Vec::with_capacity(n_entries as usize * val_size as usize),
            entries: Vec::with_capacity(n_entries as usize),
            is_sorted: false,
            median_meta: MetaEntry::default(),
            start_meta: MetaEntry::default(),
            end_meta: MetaEntry::default(),
        }
    }

    pub fn append(&mut self, key: &[u8], val: &[u8]) -> Result<(), LinearMapError> {
        // Practically its impossible to do an overflow for an usize/u64 with len so we assume its same
        let new_key_size = unsafe { key.len().unchecked_add(self.raw_keys.len()) };
        // Practically its impossible to do an overflow for an usize/u64 with len so we assume its same
        let new_val_size = unsafe { val.len().unchecked_add(self.raw_values.len()) };

        // Conditions Checks
        if (new_key_size > Self::MAX_BYTE_LEN)
            | (new_val_size > Self::MAX_BYTE_LEN)
            | (key.len() > Self::MAX_KEY_VAL_SIZE)
            | (val.len() > Self::MAX_KEY_VAL_SIZE)
            | (self.entries.len() > (Self::MAX_ENTRIES as usize))
            | (self.entries.len() >= (Self::MAX_ENTRIES as usize))
        {
            return Err(LinearMapError::Overflow);
        }

        // Creating Entry
        let entry = Entry {
            key_start: self.raw_keys.len() as _,
            val_start: self.raw_values.len() as _,
            key_len: key.len() as _,
            val_len: val.len() as _,
            _private: PhantomData,
        };

        // Extending the Bytes
        self.raw_keys.extend_from_slice(key);
        self.raw_values.extend_from_slice(val);

        // Updating entries store
        self.entries.push(entry);

        self.is_sorted = false;

        Ok(())
    }

    #[inline(always)]
    pub fn get_map_entry(&self, key: &[u8]) -> Option<Entry> {
        for entry in &self.entries {
            unsafe {
                let key_ptr = self.raw_keys.as_ptr().add(entry.key_start as usize);

                let key_slice = &*slice_from_raw_parts(key_ptr, entry.key_len as usize);

                if key_slice == key {
                    return Some(*entry);
                }
            }
        }

        None
    }

    #[inline(always)]
    pub unsafe fn get_by_entry_mut(&mut self, e: Entry) -> (&mut [u8], &mut [u8]) {
        unsafe {
            let key_ptr = self.raw_keys.as_mut_ptr().add(e.key_start as usize);

            let val_ptr = self.raw_values.as_mut_ptr().add(e.val_start as usize);

            let key = &mut *slice_from_raw_parts_mut(key_ptr, e.key_len as usize);

            let val = &mut *slice_from_raw_parts_mut(val_ptr, e.val_len as usize);

            (key, val)
        }
    }

    #[inline(always)]
    pub unsafe fn get_by_entry(&self, e: Entry) -> (&[u8], &[u8]) {
        unsafe {
            let key_ptr = self.raw_keys.as_ptr().add(e.key_start as usize);

            let val_ptr = self.raw_values.as_ptr().add(e.val_start as usize);

            let key = &*slice_from_raw_parts(key_ptr, e.key_len as usize);

            let val = &*slice_from_raw_parts(val_ptr, e.val_len as usize);

            (key, val)
        }
    }

    #[inline(always)]
    pub fn entry(&self, key: &[u8]) -> Option<(&[u8], &[u8])> {
        match self.get_map_entry(key) {
            Some(entry) => unsafe { Some(self.get_by_entry(entry)) },
            None => None,
        }
    }

    #[inline(always)]
    pub fn contains(&self, key: &[u8]) -> bool {
        self.get_map_entry(key).is_some()
    }

    #[inline(always)]
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        match self.get_map_entry(key) {
            Some(entry) => unsafe {
                let (_, val) = self.get_by_entry(entry);
                Some(val)
            },
            None => None,
        }
    }

    #[inline(always)]
    pub fn get_mut(&mut self, key: &[u8]) -> Option<&mut [u8]> {
        let entry = self.get_map_entry(key)?;

        unsafe {
            let (_, val) = self.get_by_entry_mut(entry);
            Some(val)
        }
    }

    #[inline]
    pub fn get_by_optimal_linear_search_unchecked(&self, key: &[u8]) -> Option<&[u8]> {
        // The Order all the elements will be sorted using an sort_unstable
        // So while searching the data we will only go through the heavy Slice Search Only if the len is equal.
        // if curr_element.len < key.len {move forword}
        // if curr_element.len == key.len { do linear-search on the slices}
        // if curr_element.len > key.len { return None as we can never find the key in this segment}

        self.unchecked_search_by_idx_hint(key, 0)
    }

    // Note the underlying data need to be sorted
    fn unchecked_search_by_idx_hint(&self, key: &[u8], idx: usize) -> Option<&[u8]> {
        if self.is_empty() {
            return None;
        }
        // The Order all the elements will be sorted using an sort_unstable
        // So while searching the data we will only go through the heavy Slice Search Only if the len is equal.
        // if curr_element.len < key.len {move forword}
        // if curr_element.len == key.len { do linear-search on the slices}
        // if curr_element.len > key.len { return None as we can never find the key in this segment}
        let key_len = key.len();
        for entry in &self.entries[idx..] {
            match (entry.key_len as usize).cmp(&key_len) {
                Ordering::Equal => {
                    let curr_key = unsafe {
                        let start = self.raw_keys.as_ptr().add(entry.key_start as usize);
                        &*slice_from_raw_parts(start, entry.key_len as usize)
                    };

                    if key == curr_key {
                        unsafe {
                            let val_start = self.raw_values.as_ptr().add(entry.val_start as usize);
                            return Some(&*slice_from_raw_parts(val_start, entry.val_len as usize));
                        }
                    }
                },
                Ordering::Greater => {
                    break;
                },
                Ordering::Less => {},
            }
        }
        None
    }

    #[inline]
    pub fn get_by_optimal_linear_search(&mut self, key: &[u8]) -> Option<&[u8]> {
        if !self.is_sorted {
            self.sort_keys();
        }
        self.get_by_optimal_linear_search_unchecked(key)
    }

    // Only use-full when the data is actually huge or at-least with 10 Entries
    // for the algorithm to work as expected it need to be sorted with the internal `sort_key` method
    pub fn get_by_smart_linear_search_unchecked(&self, key: &[u8]) -> Option<&[u8]> {
        let start_size = self.start_meta.key_size as usize;
        let median_size = self.median_meta.key_size as usize;
        let end_size = self.end_meta.key_size as usize;

        let target_key_len = key.len();

        if (target_key_len < start_size) | (target_key_len > end_size) {
            return None;
        }

        let mut start_idx = 0;

        if target_key_len >= start_size {
            start_idx = self.start_meta.entry_idx;
        }

        if target_key_len > median_size {
            start_idx = self.median_meta.entry_idx;
        }

        self.unchecked_search_by_idx_hint(key, start_idx as usize)
    }

    pub fn get_by_smart_linear_search(&mut self, key: &[u8]) -> Option<&[u8]> {
        if !self.is_sorted {
            self.sort_keys();
        }
        self.get_by_smart_linear_search_unchecked(key)
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline(always)]
    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    #[inline(always)]
    pub fn raw_keys_len(&self) -> usize {
        self.raw_keys.len()
    }

    #[inline(always)]
    pub fn raw_values_len(&self) -> usize {
        self.raw_values.len()
    }

    #[inline(always)]
    pub fn raw_len(&self) -> usize {
        // Safe as (u32::MAX + u32::MAX) < usize::MAX
        unsafe { self.raw_keys.len().unchecked_add(self.raw_values.len()) }
    }

    #[inline(always)]
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.entries.iter().map(move |e| unsafe { self.get_by_entry(*e) })
    }

    #[inline(always)]
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&mut [u8], &mut [u8])> {
        let key_base = self.raw_keys.as_mut_ptr();
        let val_base = self.raw_values.as_mut_ptr();

        self.entries.iter().map(move |e| unsafe {
            let key_ptr = key_base.add(e.key_start as usize);

            let val_ptr = val_base.add(e.val_start as usize);

            let key = &mut *slice_from_raw_parts_mut(key_ptr, e.key_len as usize);

            let val = &mut *slice_from_raw_parts_mut(val_ptr, e.val_len as usize);

            (key, val)
        })
    }

    #[inline(always)]
    pub fn keys(&self) -> impl Iterator<Item = &[u8]> {
        self.entries.iter().map(move |e| unsafe {
            let (k, _) = self.get_by_entry(*e);
            k
        })
    }

    #[inline(always)]
    pub fn values(&self) -> impl Iterator<Item = &[u8]> {
        self.entries.iter().map(move |e| unsafe {
            let (_, v) = self.get_by_entry(*e);
            v
        })
    }

    #[inline(always)]
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut [u8]> {
        let val_base = self.raw_values.as_mut_ptr();

        self.entries.iter().map(move |e| unsafe {
            let val_ptr = val_base.add(e.val_start as usize);

            &mut *slice_from_raw_parts_mut(val_ptr, e.val_len as usize)
        })
    }

    #[inline(always)]
    pub fn entry_by_idx(&self, idx: usize) -> Option<(&[u8], &[u8])> {
        let entry = *self.entries.get(idx)?;

        unsafe { Some(self.get_by_entry(entry)) }
    }

    pub fn sort_keys(&mut self) {
        if self.is_empty() {
            self.is_sorted = true;
            return;
        }
        self.entries.sort_unstable_by_key(|e| e.key_len);
        debug_assert!(
            self.entries.len() <= (Self::MAX_ENTRIES as usize),
            "entries.len() must be <= {}, If you have changed append implementation 
        or you are inserting the data manaually this error could show-up",
            Self::MAX_ENTRIES
        );

        // Safe We are do early return if the entries.is_empty
        let entries_len = unsafe { self.entries.len().unchecked_sub(1) } as u16;
        let start_meta_idx = 0;
        // safe as We limit the size of entries with u16::MAX
        let end_meta_idx = entries_len;

        // Safe as (u16::MAX + u16::MAX) < u32::MAX
        // ( start + end ) / 2
        let median_idx =
            (unsafe { (start_meta_idx as u32).unchecked_add(end_meta_idx as u32) } >> 1) as u16;

        // For start meta-data
        self.start_meta.entry_idx = start_meta_idx;
        self.start_meta.key_size = self.entries[start_meta_idx as usize].key_len;

        // For median meta-data
        self.median_meta.entry_idx = median_idx;
        self.median_meta.key_size = self.entries[median_idx as usize].key_len;

        // For end meta-data
        self.end_meta.entry_idx = end_meta_idx;
        self.end_meta.key_size = self.entries[end_meta_idx as usize].key_len;

        self.is_sorted = true;
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.raw_keys.clear();
        self.raw_values.clear();
        self.entries.clear();
        self.is_sorted = false;
        // We dont need to Reset the MetaDatas as we dont access if the `is_sorted` = `false`
    }

    #[inline(always)]
    pub fn reserve_exact(&mut self, entries: usize, key_bytes: usize, val_bytes: usize) {
        self.entries.reserve_exact(entries);
        self.raw_keys.reserve_exact(key_bytes);
        self.raw_values.reserve_exact(val_bytes);
    }

    #[inline(always)]
    pub fn shrink_to_fit(&mut self) {
        self.entries.shrink_to_fit();
        self.raw_keys.shrink_to_fit();
        self.raw_values.shrink_to_fit();
    }
}

impl LinearMapV2 {
    #[inline]
    pub fn extend_from(&mut self, other: &Self) -> Result<(), LinearMapError> {
        // preflight so we do not partially mutate on overflow
        let new_key_len = self
            .raw_keys
            .len()
            .checked_add(other.raw_keys.len())
            .ok_or(LinearMapError::Overflow)?;

        let new_val_len = self
            .raw_values
            .len()
            .checked_add(other.raw_values.len())
            .ok_or(LinearMapError::Overflow)?;

        let new_entry_len =
            self.entries.len().checked_add(other.entries.len()).ok_or(LinearMapError::Overflow)?;

        if new_key_len > Self::MAX_BYTE_LEN
            || new_val_len > Self::MAX_BYTE_LEN
            || new_entry_len > (Self::MAX_ENTRIES as usize)
            || other.entries.iter().any(|e| {
                e.key_len as usize > Self::MAX_KEY_VAL_SIZE
                    || e.val_len as usize > Self::MAX_KEY_VAL_SIZE
            })
        {
            return Err(LinearMapError::Overflow);
        }

        self.is_sorted = false;

        self.reserve_exact(other.entries.len(), other.raw_keys.len(), other.raw_values.len());

        for e in &other.entries {
            let (k, v) = unsafe { other.get_by_entry(*e) };
            self.append(k, v)?;
        }

        Ok(())
    }

    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    /// Appends a compact JSON object into `out` (clears it first), so the
    /// allocation can be reused across the ingest loop.
    pub fn write_json(&self, out: &mut String) {
        const IGNORE_VALUES: &[&[u8]] = &[b"group1", b"group2", b"group3", b"kv_data"];
        // out.clear();
        out.push('{');
        let mut first = true;

        // --- dynamic fields, in insertion order ---
        for (key, val) in self.iter() {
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

    #[test]
    fn test_new_map_is_empty() {
        let map = LinearMapV2::new();

        assert_eq!(map.len(), 0);
        assert!(map.is_empty());
        assert_eq!(map.raw_len(), 0);
        assert_eq!(map.raw_keys_len(), 0);
        assert_eq!(map.raw_values_len(), 0);
    }

    #[test]
    fn test_append_and_get() {
        let mut map = LinearMapV2::new();

        map.append(b"hello", b"world").unwrap();

        assert_eq!(map.len(), 1);
        assert_eq!(map.get(b"hello"), Some(&b"world"[..]));
        assert_eq!(map.get(b"missing"), None);
    }

    #[test]
    fn test_contains() {
        let mut map = LinearMapV2::new();

        map.append(b"abc", b"123").unwrap();

        assert!(map.contains(b"abc"));
        assert!(!map.contains(b"xyz"));
    }

    #[test]
    fn test_entry() {
        let mut map = LinearMapV2::new();

        map.append(b"k1", b"v1").unwrap();

        let (k, v) = map.entry(b"k1").unwrap();

        assert_eq!(k, b"k1");
        assert_eq!(v, b"v1");
    }

    #[test]
    fn test_get_mut() {
        let mut map = LinearMapV2::new();

        map.append(b"key", b"value").unwrap();

        let val = map.get_mut(b"key").unwrap();

        val.copy_from_slice(b"VALUE");

        assert_eq!(map.get(b"key"), Some(&b"VALUE"[..]));
    }

    #[test]
    fn test_iter() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"1").unwrap();
        map.append(b"b", b"2").unwrap();
        map.append(b"c", b"3").unwrap();

        let collected: Vec<(Vec<u8>, Vec<u8>)> =
            map.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();

        assert_eq!(
            collected,
            vec![
                (b"a".to_vec(), b"1".to_vec()),
                (b"b".to_vec(), b"2".to_vec()),
                (b"c".to_vec(), b"3".to_vec()),
            ]
        );
    }

    #[test]
    fn test_iter_mut() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"111").unwrap();
        map.append(b"b", b"222").unwrap();

        for (_, val) in map.iter_mut() {
            for byte in val {
                *byte = b'x';
            }
        }

        assert_eq!(map.get(b"a"), Some(&b"xxx"[..]));
        assert_eq!(map.get(b"b"), Some(&b"xxx"[..]));
    }

    #[test]
    fn test_keys() {
        let mut map = LinearMapV2::new();

        map.append(b"k1", b"v1").unwrap();
        map.append(b"k2", b"v2").unwrap();

        let keys: Vec<Vec<u8>> = map.keys().map(|k| k.to_vec()).collect();

        assert_eq!(keys, vec![b"k1".to_vec(), b"k2".to_vec(),]);
    }

    #[test]
    fn test_values() {
        let mut map = LinearMapV2::new();

        map.append(b"k1", b"v1").unwrap();
        map.append(b"k2", b"v2").unwrap();

        let vals: Vec<Vec<u8>> = map.values().map(|v| v.to_vec()).collect();

        assert_eq!(vals, vec![b"v1".to_vec(), b"v2".to_vec(),]);
    }

    #[test]
    fn test_values_mut() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"111").unwrap();
        map.append(b"b", b"222").unwrap();

        for val in map.values_mut() {
            val[0] = b'z';
        }

        assert_eq!(map.get(b"a"), Some(&b"z11"[..]));
        assert_eq!(map.get(b"b"), Some(&b"z22"[..]));
    }

    #[test]
    fn test_entry_by_idx() {
        let mut map = LinearMapV2::new();

        map.append(b"first", b"111").unwrap();
        map.append(b"second", b"222").unwrap();

        let (k, v) = map.entry_by_idx(1).unwrap();

        assert_eq!(k, b"second");
        assert_eq!(v, b"222");

        assert!(map.entry_by_idx(100).is_none());
    }

    #[test]
    fn test_clear() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"1").unwrap();
        map.append(b"b", b"2").unwrap();

        map.clear();

        assert_eq!(map.len(), 0);
        assert!(map.is_empty());
        assert_eq!(map.raw_len(), 0);
    }

    #[test]
    fn test_reserve_exact() {
        let mut map = LinearMapV2::new();

        map.reserve_exact(100, 1000, 2000);

        assert!(map.capacity() >= 100);
    }

    #[test]
    fn test_shrink_to_fit() {
        let mut map = LinearMapV2::new();

        map.reserve_exact(100, 1000, 1000);

        map.append(b"a", b"b").unwrap();

        map.shrink_to_fit();

        assert!(map.capacity() >= 1);
    }

    #[test]
    fn test_multiple_entries_same_key_content() {
        let mut map = LinearMapV2::new();

        map.append(b"dup", b"111").unwrap();
        map.append(b"dup", b"222").unwrap();

        // current implementation returns first match
        assert_eq!(map.get(b"dup"), Some(&b"111"[..]));
    }

    #[test]
    fn test_empty_key_and_value() {
        let mut map = LinearMapV2::new();

        map.append(b"", b"").unwrap();

        assert_eq!(map.get(b""), Some(&b""[..]));

        let (k, v) = map.entry(b"").unwrap();

        assert_eq!(k, b"");
        assert_eq!(v, b"");
    }

    #[test]
    fn test_large_values() {
        let mut map = LinearMapV2::new();

        let key = vec![b'k'; 1024];
        let val = vec![b'v'; 4096];

        map.append(&key, &val).unwrap();

        assert_eq!(map.get(&key), Some(val.as_slice()));
    }

    #[test]
    fn test_get_map_entry() {
        let mut map = LinearMapV2::new();

        map.append(b"abc", b"123").unwrap();

        let entry = map.get_map_entry(b"abc");

        assert!(entry.is_some());

        let entry = entry.unwrap();

        assert_eq!(entry.key_len, 3);
        assert_eq!(entry.val_len, 3);
    }

    #[test]
    fn test_unsafe_get_by_entry() {
        let mut map = LinearMapV2::new();

        map.append(b"hello", b"world").unwrap();

        let entry = map.get_map_entry(b"hello").unwrap();

        unsafe {
            let (k, v) = map.get_by_entry(entry);

            assert_eq!(k, b"hello");
            assert_eq!(v, b"world");
        }
    }

    #[test]
    fn test_unsafe_get_by_entry_mut() {
        let mut map = LinearMapV2::new();

        map.append(b"hello", b"world").unwrap();

        let entry = map.get_map_entry(b"hello").unwrap();

        unsafe {
            let (_, v) = map.get_by_entry_mut(entry);

            v.copy_from_slice(b"WORLD");
        }

        assert_eq!(map.get(b"hello"), Some(&b"WORLD"[..]));
    }
}

#[cfg(test)]
mod linear_map_extend_tests {
    use super::*;

    #[test]
    fn extend_empty_into_empty() {
        let mut dst = LinearMapV2::new();
        let src = LinearMapV2::new();

        dst.extend_from(&src).unwrap();

        assert!(dst.is_empty());
        assert_eq!(dst.len(), 0);
    }

    #[test]
    fn extend_empty_source() {
        let mut dst = LinearMapV2::new();

        dst.append(b"a", b"1").unwrap();

        let src = LinearMapV2::new();

        dst.extend_from(&src).unwrap();

        assert_eq!(dst.len(), 1);
        assert_eq!(dst.get(b"a"), Some(&b"1"[..]));
    }

    #[test]
    fn extend_single_entry() {
        let mut src = LinearMapV2::new();

        src.append(b"k1", b"v1").unwrap();

        let mut dst = LinearMapV2::new();

        dst.extend_from(&src).unwrap();

        assert_eq!(dst.len(), 1);

        assert_eq!(dst.get(b"k1"), Some(&b"v1"[..]));
    }

    #[test]
    fn extend_multiple_entries() {
        let mut src = LinearMapV2::new();

        src.append(b"a", b"1").unwrap();
        src.append(b"b", b"2").unwrap();
        src.append(b"c", b"3").unwrap();

        let mut dst = LinearMapV2::new();

        dst.extend_from(&src).unwrap();

        assert_eq!(dst.len(), 3);

        assert_eq!(dst.get(b"a"), Some(&b"1"[..]));
        assert_eq!(dst.get(b"b"), Some(&b"2"[..]));
        assert_eq!(dst.get(b"c"), Some(&b"3"[..]));
    }

    #[test]
    fn extend_preserves_existing() {
        let mut dst = LinearMapV2::new();

        dst.append(b"existing", b"x").unwrap();

        let mut src = LinearMapV2::new();

        src.append(b"new", b"y").unwrap();

        dst.extend_from(&src).unwrap();

        assert_eq!(dst.len(), 2);

        assert_eq!(dst.get(b"existing"), Some(&b"x"[..]));
        assert_eq!(dst.get(b"new"), Some(&b"y"[..]));
    }

    #[test]
    fn extend_keeps_source_unchanged() {
        let mut src = LinearMapV2::new();

        src.append(b"a", b"1").unwrap();

        let mut dst = LinearMapV2::new();

        dst.extend_from(&src).unwrap();

        assert_eq!(src.len(), 1);

        assert_eq!(src.get(b"a"), Some(&b"1"[..]));
    }

    #[test]
    fn extend_does_not_corrupt_offsets() {
        let mut a = LinearMapV2::new();

        a.append(b"key1", b"value1").unwrap();

        let mut b = LinearMapV2::new();

        b.append(b"key2", b"value2").unwrap();

        a.extend_from(&b).unwrap();

        assert_eq!(a.entry_by_idx(0), Some((&b"key1"[..], &b"value1"[..])));
        assert_eq!(a.entry_by_idx(1), Some((&b"key2"[..], &b"value2"[..])));
    }

    #[test]
    fn smart_and_optimal_match_normal_get() {
        let mut map = LinearMapV2::new();

        let data = [
            ("a", "1"),
            ("bb", "2"),
            ("ccc", "3"),
            ("dddd", "4"),
            ("eeeee", "5"),
            ("ffffff", "6"),
            ("ggggggg", "7"),
            ("hhhhhhhh", "8"),
        ];

        for (k, v) in data {
            map.append(k.as_bytes(), v.as_bytes()).unwrap();
        }

        for (k, v) in data {
            assert_eq!(map.get(k.as_bytes()), Some(v.as_bytes()));
            assert_eq!(map.get_by_optimal_linear_search(k.as_bytes()), Some(v.as_bytes()));
            assert_eq!(map.get_by_smart_linear_search(k.as_bytes()), Some(v.as_bytes()));
        }
    }

    #[test]
    fn duplicate_key_lengths() {
        let mut map = LinearMapV2::new();

        map.append(b"aa", b"1").unwrap();
        map.append(b"bb", b"2").unwrap();
        map.append(b"cc", b"3").unwrap();
        map.append(b"dd", b"4").unwrap();

        assert_eq!(map.get_by_optimal_linear_search(b"aa"), Some(&b"1"[..]));
        assert_eq!(map.get_by_optimal_linear_search(b"bb"), Some(&b"2"[..]));
        assert_eq!(map.get_by_optimal_linear_search(b"cc"), Some(&b"3"[..]));
        assert_eq!(map.get_by_optimal_linear_search(b"dd"), Some(&b"4"[..]));
    }

    #[test]
    fn missing_key_same_length() {
        let mut map = LinearMapV2::new();

        map.append(b"aa", b"1").unwrap();
        map.append(b"bb", b"2").unwrap();
        map.append(b"cc", b"3").unwrap();

        assert_eq!(map.get_by_optimal_linear_search(b"zz"), None);
        assert_eq!(map.get_by_smart_linear_search(b"zz"), None);
    }

    #[test]
    fn smaller_than_smallest_key() {
        let mut map = LinearMapV2::new();

        map.append(b"aaaa", b"1").unwrap();
        map.append(b"bbbbb", b"2").unwrap();

        assert_eq!(map.get_by_optimal_linear_search(b"a"), None);
        assert_eq!(map.get_by_smart_linear_search(b"a"), None);
    }

    #[test]
    fn larger_than_largest_key() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"1").unwrap();
        map.append(b"bb", b"2").unwrap();

        assert_eq!(map.get_by_optimal_linear_search(b"this_key_is_way_too_long"), None);

        assert_eq!(map.get_by_smart_linear_search(b"this_key_is_way_too_long"), None);
    }

    #[test]
    fn median_boundary() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"1").unwrap();
        map.append(b"bb", b"2").unwrap();
        map.append(b"ccc", b"3").unwrap();
        map.append(b"dddd", b"4").unwrap();
        map.append(b"eeeee", b"5").unwrap();
        map.append(b"ffffff", b"6").unwrap();

        assert_eq!(map.get_by_smart_linear_search(b"ccc"), Some(&b"3"[..]));
        assert_eq!(map.get_by_smart_linear_search(b"dddd"), Some(&b"4"[..]));
    }

    #[test]
    fn append_after_sort() {
        let mut map = LinearMapV2::new();

        map.append(b"a", b"1").unwrap();

        map.get_by_smart_linear_search(b"a");

        map.append(b"bbbbbbbb", b"2").unwrap();

        assert_eq!(map.get_by_smart_linear_search(b"bbbbbbbb"), Some(&b"2"[..]));
    }

    #[test]
    fn clear_then_append_again() {
        let mut map = LinearMapV2::new();

        map.append(b"abc", b"123").unwrap();

        map.get_by_smart_linear_search(b"abc");

        map.clear();

        map.append(b"xyz", b"999").unwrap();

        assert_eq!(map.get_by_smart_linear_search(b"xyz"), Some(&b"999"[..]));
    }

    #[test]
    fn single_entry_search() {
        let mut map = LinearMapV2::new();

        map.append(b"abc", b"123").unwrap();

        assert_eq!(map.get_by_smart_linear_search(b"abc"), Some(&b"123"[..]));

        assert_eq!(map.get_by_optimal_linear_search(b"abc"), Some(&b"123"[..]));
    }
}
#[cfg(test)]
mod critical_boundary_tests {
    use super::*;

    #[test]
    fn test_append_max_key_size_rejection() {
        let mut map = LinearMapV2::new();
        // Create a key exactly 1 byte larger than the u16::MAX limit
        let massive_key = vec![0u8; LinearMapV2::MAX_KEY_VAL_SIZE + 1];

        let res = map.append(&massive_key, b"val");

        assert!(
            matches!(res, Err(LinearMapError::Overflow)),
            "Map accepted a key larger than u16::MAX"
        );
        assert!(map.is_empty(), "Map mutated despite returning an error");
    }

    #[test]
    fn test_append_max_val_size_rejection() {
        let mut map = LinearMapV2::new();
        // Create a val exactly 1 byte larger than the u16::MAX limit
        let massive_val = vec![0u8; LinearMapV2::MAX_KEY_VAL_SIZE + 1];

        let res = map.append(b"key", &massive_val);

        assert!(
            matches!(res, Err(LinearMapError::Overflow)),
            "Map accepted a val larger than u16::MAX"
        );
        assert!(map.is_empty(), "Map mutated despite returning an error");
    }

    #[test]
    fn test_append_max_entries_limit() {
        let mut map = LinearMapV2::new();

        // Fill the map to exactly MAX_ENTRIES (65,535)
        for _ in 0..LinearMapV2::MAX_ENTRIES {
            map.append(b"k", b"v").unwrap();
        }

        assert_eq!(map.len(), LinearMapV2::MAX_ENTRIES as usize);

        // The very next append must fail to prevent overflow
        let res = map.append(b"k", b"v");
        assert!(
            matches!(res, Err(LinearMapError::Overflow)),
            "Map allowed appending past MAX_ENTRIES"
        );
    }

    #[test]
    fn test_extend_from_prevents_partial_mutation() {
        let mut base_map = LinearMapV2::new();
        let mut addon_map = LinearMapV2::new();

        // Fill base_map to exactly 5 slots away from maximum capacity
        let near_limit = LinearMapV2::MAX_ENTRIES - 5;
        for _ in 0..near_limit {
            base_map.append(b"k", b"v").unwrap();
        }

        // Fill addon_map with 10 items (5 more than base_map can legally hold)
        for _ in 0..10 {
            addon_map.append(b"k", b"v").unwrap();
        }

        // Snapshot the state before attempting the illegal extension
        let initial_len = base_map.len();
        let initial_keys_len = base_map.raw_keys_len();
        let initial_vals_len = base_map.raw_values_len();

        // This operation MUST fail
        let res = base_map.extend_from(&addon_map);
        assert!(
            matches!(res, Err(LinearMapError::Overflow)),
            "extend_from bypassed MAX_ENTRIES limit"
        );

        // CRITICAL: Ensure absolutely no data was written to the underlying vectors
        // If these asserts fail, your preflight check is broken and you have partial mutation UB.
        assert_eq!(base_map.len(), initial_len, "Map entries were partially mutated!");
        assert_eq!(base_map.raw_keys_len(), initial_keys_len, "Raw keys were partially mutated!");
        assert_eq!(
            base_map.raw_values_len(),
            initial_vals_len,
            "Raw values were partially mutated!"
        );
    }

    #[test]
    fn test_duplicate_key_shadowing() {
        let mut map = LinearMapV2::new();

        // Insert the same key twice with different values
        map.append(b"target", b"first_value").unwrap();
        map.append(b"target", b"second_value").unwrap();

        // Linear search starts from index 0, so it should always return the FIRST inserted value
        assert_eq!(map.get(b"target"), Some(&b"first_value"[..]));

        // Iterating should still yield both, proving no data was overwritten
        let vals: Vec<&[u8]> = map.values().collect();
        assert_eq!(vals.len(), 2);
        assert_eq!(vals[0], b"first_value");
        assert_eq!(vals[1], b"second_value");
    }

    #[test]
    fn test_memory_alignment_invariants() {
        // Entry is repr(C, align(4)) with u32, u32, u16, u16 + PhantomData.
        // It must be exactly 12 bytes long with a 4-byte alignment guarantee.
        assert_eq!(std::mem::size_of::<Entry>(), 12, "Entry struct layout is bloated");
        assert_eq!(std::mem::align_of::<Entry>(), 4, "Entry struct alignment is incorrect");
    }
}
