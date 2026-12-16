use std::ptr::{slice_from_raw_parts, slice_from_raw_parts_mut};

use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone)]
struct SliceRef {
    start: u16,
    len: u16,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ByteArena {
    raw_bytes: Vec<u8>,
    byte_ref: Vec<SliceRef>,
    len: u16,
}

#[derive(Debug)]
pub enum ByteArenaError {
    Overflow,
    NotFound(u16),
}

impl ByteArena {
    pub const MAX_SIZE: usize = u16::MAX as usize;
    pub const DEFAULT_CAP: usize = 17;
    pub const DEFAULT_ENTRY_SIZE: usize = 5;
    pub fn new() -> Self {
        Self::new_with(Self::DEFAULT_CAP, Self::DEFAULT_ENTRY_SIZE)
    }

    pub fn new_with(n_entries: usize, entry_size: usize) -> Self {
        Self {
            raw_bytes: Vec::with_capacity(n_entries * entry_size),
            byte_ref: Vec::with_capacity(n_entries),
            len: 0,
        }
    }

    pub fn append(&mut self, data: &[u8]) -> Result<u16, ByteArenaError> {
        if data.len() > Self::MAX_SIZE {
            return Err(ByteArenaError::Overflow);
        }
        // Can never overflow
        let new_point = unsafe { (self.len as u32).unchecked_add(data.len() as _) };
        if new_point > Self::MAX_SIZE as _ {
            return Err(ByteArenaError::Overflow);
        }

        // Extending the Bytes
        self.raw_bytes.extend_from_slice(data);

        // Creating Segment ptr
        let segment_ptr = SliceRef { start: self.len, len: data.len() as _ };

        // Updating byte_ref store
        self.byte_ref.push(segment_ptr);

        // updating the len and its safe to trim the extra bits as it satisfy the condition
        self.len = new_point as _;

        Ok(self.byte_ref.len() as u16 - 1)
    }

    #[inline(always)]
    pub fn get(&self, idx: u16) -> Result<&[u8], ByteArenaError> {
        match self.byte_ref.get(idx as usize) {
            Some(ptr) => {
                let start = ptr.start as usize;
                let end = start + ptr.len as usize;

                debug_assert!(end <= self.raw_bytes.len());

                Ok(&self.raw_bytes[start..end])
            },
            None => Err(ByteArenaError::NotFound(idx)),
        }
    }
    #[inline(always)]
    pub fn get_mut(&mut self, idx: u16) -> Result<&mut [u8], ByteArenaError> {
        match self.byte_ref.get(idx as usize) {
            Some(ptr) => {
                let start = ptr.start as usize;
                let end = start + ptr.len as usize;

                debug_assert!(end <= self.raw_bytes.len());

                Ok(&mut self.raw_bytes[start..end])
            },
            None => Err(ByteArenaError::NotFound(idx)),
        }
    }

    /// # Safety
    ///
    /// Caller must ensure:
    /// - `idx` is valid
    /// - internal arena invariants are preserved
    #[inline(always)]
    pub unsafe fn get_unchecked(&self, idx: u16) -> &[u8] {
        unsafe {
            let ptr = self.byte_ref.get_unchecked(idx as usize);

            let data_ptr = self.raw_bytes.as_ptr().add(ptr.start as usize);

            &*slice_from_raw_parts(data_ptr, ptr.len as usize)
        }
    }

    /// # Safety
    ///
    /// Caller must ensure:
    /// - `idx` is valid
    /// - no aliasing mutable references exist
    /// - internal arena invariants are preserved
    #[inline(always)]
    pub unsafe fn get_unchecked_mut(&mut self, idx: u16) -> &mut [u8] {
        unsafe {
            let ptr = self.byte_ref.get_unchecked(idx as usize);

            let data_ptr = self.raw_bytes.as_mut_ptr().add(ptr.start as usize);

            &mut *slice_from_raw_parts_mut(data_ptr, ptr.len as usize)
        }
    }

    #[inline(always)]
    pub fn eq(&self, data: &[u8], idx: u16) -> Result<bool, ByteArenaError> {
        Ok(self.get(idx)? == data)
    }

    #[inline(always)]
    pub fn ne(&self, data: &[u8], idx: u16) -> Result<bool, ByteArenaError> {
        Ok(self.get(idx)? != data)
    }

    #[inline(always)]
    pub fn gt(&self, data: &[u8], idx: u16) -> Result<bool, ByteArenaError> {
        Ok(self.get(idx)? > data)
    }

    #[inline(always)]
    pub fn gte(&self, data: &[u8], idx: u16) -> Result<bool, ByteArenaError> {
        Ok(self.get(idx)? >= data)
    }

    #[inline(always)]
    pub fn lt(&self, data: &[u8], idx: u16) -> Result<bool, ByteArenaError> {
        Ok(self.get(idx)? < data)
    }

    #[inline(always)]
    pub fn lte(&self, data: &[u8], idx: u16) -> Result<bool, ByteArenaError> {
        Ok(self.get(idx)? <= data)
    }

    #[inline]
    pub fn find(&self, data: &[u8]) -> Result<u16, ByteArenaError> {
        for idx in 0..self.byte_ref.len() {
            if unsafe { self.get_unchecked(idx as _) } == data {
                return Ok(idx as u16);
            }
        }
        Err(ByteArenaError::NotFound(0))
    }
    #[inline(always)]
    pub fn try_insert(&mut self, data: &[u8]) -> Result<u16, ByteArenaError> {
        match self.find(data) {
            Ok(idx) => Ok(idx),
            Err(_) => self.append(data),
        }
    }

    #[inline(always)]
    pub fn iter(&self) -> ByteArenaIter<'_> {
        ByteArenaIter { arena: self, idx: 0 }
    }
}

pub struct ByteArenaIter<'a> {
    arena: &'a ByteArena,
    idx: u16,
}

impl<'a> Iterator for ByteArenaIter<'a> {
    type Item = &'a [u8];

    #[inline(always)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.idx as usize >= self.arena.byte_ref.len() {
            return None;
        }

        let item = unsafe { self.arena.get_unchecked(self.idx) };

        self.idx += 1;

        Some(item)
    }

    #[inline(always)]
    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.arena.byte_ref.len() - self.idx as usize;

        (remaining, Some(remaining))
    }
}

impl ExactSizeIterator for ByteArenaIter<'_> {}

impl<'a> IntoIterator for &'a ByteArena {
    type Item = &'a [u8];
    type IntoIter = ByteArenaIter<'a>;

    #[inline(always)]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_arena_is_empty() {
        let arena = ByteArena::new();

        assert_eq!(arena.len, 0);
        assert_eq!(arena.raw_bytes.len(), 0);
        assert_eq!(arena.byte_ref.len(), 0);
    }

    #[test]
    fn test_append_single_entry() {
        let mut arena = ByteArena::new();

        arena.append(b"hello").unwrap();

        assert_eq!(arena.len, 5);
        assert_eq!(arena.raw_bytes, b"hello");
        assert_eq!(arena.byte_ref.len(), 1);

        assert_eq!(arena.get(0).unwrap(), b"hello");
    }

    #[test]
    fn test_append_multiple_entries() {
        let mut arena = ByteArena::new();

        arena.append(b"abc").unwrap();
        arena.append(b"def").unwrap();
        arena.append(b"ghi").unwrap();

        assert_eq!(arena.len, 9);

        assert_eq!(arena.get(0).unwrap(), b"abc");
        assert_eq!(arena.get(1).unwrap(), b"def");
        assert_eq!(arena.get(2).unwrap(), b"ghi");

        assert_eq!(arena.raw_bytes, b"abcdefghi");
    }

    #[test]
    fn test_append_empty_slice() {
        let mut arena = ByteArena::new();

        arena.append(b"").unwrap();

        assert_eq!(arena.len, 0);
        assert_eq!(arena.byte_ref.len(), 1);

        assert_eq!(arena.get(0).unwrap(), b"");
    }

    #[test]
    fn test_append_max_possible_size() {
        let mut arena = ByteArena::new();

        let data = vec![7u8; ByteArena::MAX_SIZE];

        arena.append(&data).unwrap();

        assert_eq!(arena.len as usize, ByteArena::MAX_SIZE);

        assert_eq!(arena.get(0).unwrap().len(), ByteArena::MAX_SIZE);
        assert_eq!(arena.get(0).unwrap(), &data);
    }

    #[test]
    fn test_append_overflow_single_entry() {
        let mut arena = ByteArena::new();

        let data = vec![1u8; ByteArena::MAX_SIZE + 1];

        let res = arena.append(&data);

        match res {
            Err(ByteArenaError::Overflow) => {},
            _ => panic!("expected overflow"),
        }
    }

    #[test]
    fn test_append_overflow_after_multiple_appends() {
        let mut arena = ByteArena::new();

        let first = vec![1u8; 65530];
        let second = vec![2u8; 6];

        arena.append(&first).unwrap();

        let res = arena.append(&second);

        match res {
            Err(ByteArenaError::Overflow) => {},
            _ => panic!("expected overflow"),
        }
    }

    #[test]
    fn test_get_valid_entries() {
        let mut arena = ByteArena::new();

        arena.append(b"one").unwrap();
        arena.append(b"two").unwrap();
        arena.append(b"three").unwrap();

        assert_eq!(arena.get(0).unwrap(), b"one");
        assert_eq!(arena.get(1).unwrap(), b"two");
        assert_eq!(arena.get(2).unwrap(), b"three");
    }

    #[test]
    fn test_get_invalid_index_empty_arena() {
        let arena = ByteArena::new();

        let res = arena.get(0);

        match res {
            Err(ByteArenaError::NotFound(idx)) => {
                assert_eq!(idx, 0);
            },
            _ => panic!("expected NotFound"),
        }
    }

    #[test]
    fn test_get_invalid_index_non_empty_arena() {
        let mut arena = ByteArena::new();

        arena.append(b"hello").unwrap();

        let res = arena.get(10);

        match res {
            Err(ByteArenaError::NotFound(idx)) => {
                assert_eq!(idx, 10);
            },
            _ => panic!("expected NotFound"),
        }
    }

    #[test]
    fn test_get_mut_modifies_correctly() {
        let mut arena = ByteArena::new();

        arena.append(b"hello").unwrap();

        {
            let slice = arena.get_mut(0).unwrap();

            slice[0] = b'j';
            slice[4] = b'y';
        }

        assert_eq!(arena.get(0).unwrap(), b"jelly");
    }

    #[test]
    fn test_get_mut_does_not_modify_other_segments() {
        let mut arena = ByteArena::new();

        arena.append(b"hello").unwrap();
        arena.append(b"world").unwrap();

        {
            let slice = arena.get_mut(0).unwrap();

            slice[0] = b'j';
        }

        assert_eq!(arena.get(0).unwrap(), b"jello");
        assert_eq!(arena.get(1).unwrap(), b"world");
    }

    #[test]
    fn test_get_mut_empty_slice() {
        let mut arena = ByteArena::new();

        arena.append(b"").unwrap();

        let slice = arena.get_mut(0).unwrap();

        assert_eq!(slice.len(), 0);
    }

    #[test]
    fn test_unchecked_get() {
        let mut arena = ByteArena::new();

        arena.append(b"unchecked").unwrap();

        unsafe {
            let slice = arena.get_unchecked(0);

            assert_eq!(slice, b"unchecked");
        }
    }

    #[test]
    fn test_unchecked_get_mut() {
        let mut arena = ByteArena::new();

        arena.append(b"abcdef").unwrap();

        unsafe {
            let slice = arena.get_unchecked_mut(0);

            slice[2] = b'Z';
        }

        assert_eq!(arena.get(0).unwrap(), b"abZdef");
    }

    #[test]
    fn test_eq_true() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(arena.eq(b"apple", 0).unwrap());
    }

    #[test]
    fn test_eq_false() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(!arena.eq(b"banana", 0).unwrap());
    }

    #[test]
    fn test_ne_true() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(arena.ne(b"banana", 0).unwrap());
    }

    #[test]
    fn test_ne_false() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(!arena.ne(b"apple", 0).unwrap());
    }

    #[test]
    fn test_gt_true() {
        let mut arena = ByteArena::new();

        arena.append(b"mango").unwrap();

        assert!(arena.gt(b"apple", 0).unwrap());
    }

    #[test]
    fn test_gt_false() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(!arena.gt(b"zebra", 0).unwrap());
    }

    #[test]
    fn test_gte_equal() {
        let mut arena = ByteArena::new();

        arena.append(b"same").unwrap();

        assert!(arena.gte(b"same", 0).unwrap());
    }

    #[test]
    fn test_gte_greater() {
        let mut arena = ByteArena::new();

        arena.append(b"zebra").unwrap();

        assert!(arena.gte(b"apple", 0).unwrap());
    }

    #[test]
    fn test_gte_false() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(!arena.gte(b"zebra", 0).unwrap());
    }

    #[test]
    fn test_lt_true() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(arena.lt(b"zebra", 0).unwrap());
    }

    #[test]
    fn test_lt_false() {
        let mut arena = ByteArena::new();

        arena.append(b"zebra").unwrap();

        assert!(!arena.lt(b"apple", 0).unwrap());
    }

    #[test]
    fn test_lte_equal() {
        let mut arena = ByteArena::new();

        arena.append(b"same").unwrap();

        assert!(arena.lte(b"same", 0).unwrap());
    }

    #[test]
    fn test_lte_less() {
        let mut arena = ByteArena::new();

        arena.append(b"apple").unwrap();

        assert!(arena.lte(b"zebra", 0).unwrap());
    }

    #[test]
    fn test_lte_false() {
        let mut arena = ByteArena::new();

        arena.append(b"zebra").unwrap();

        assert!(!arena.lte(b"apple", 0).unwrap());
    }

    #[test]
    fn test_comparison_invalid_index() {
        let arena = ByteArena::new();

        assert!(matches!(arena.eq(b"abc", 0), Err(ByteArenaError::NotFound(0))));

        assert!(matches!(arena.gt(b"abc", 0), Err(ByteArenaError::NotFound(0))));

        assert!(matches!(arena.lt(b"abc", 0), Err(ByteArenaError::NotFound(0))));
    }

    #[test]
    fn test_many_small_appends() {
        let mut arena = ByteArena::new();

        for i in 0..1000u16 {
            let value = format!("entry-{i}");

            arena.append(value.as_bytes()).unwrap();
        }

        for i in 0..1000u16 {
            let value = format!("entry-{i}");

            assert_eq!(arena.get(i).unwrap(), value.as_bytes());
        }
    }

    #[test]
    fn test_offsets_are_correct() {
        let mut arena = ByteArena::new();

        arena.append(b"abc").unwrap();
        arena.append(b"de").unwrap();
        arena.append(b"fghi").unwrap();

        assert_eq!(arena.byte_ref[0].start, 0);
        assert_eq!(arena.byte_ref[1].start, 3);
        assert_eq!(arena.byte_ref[2].start, 5);
    }

    #[test]
    fn test_lengths_are_correct() {
        let mut arena = ByteArena::new();

        arena.append(b"abc").unwrap();
        arena.append(b"de").unwrap();
        arena.append(b"fghi").unwrap();

        assert_eq!(arena.byte_ref[0].len, 3);
        assert_eq!(arena.byte_ref[1].len, 2);
        assert_eq!(arena.byte_ref[2].len, 4);
    }

    #[test]
    fn test_raw_storage_layout() {
        let mut arena = ByteArena::new();

        arena.append(b"abc").unwrap();
        arena.append(b"123").unwrap();
        arena.append(b"XYZ").unwrap();

        assert_eq!(arena.raw_bytes, b"abc123XYZ");
    }

    #[test]
    fn test_append_after_mutation() {
        let mut arena = ByteArena::new();

        arena.append(b"hello").unwrap();

        {
            let slice = arena.get_mut(0).unwrap();

            slice[0] = b'j';
        }

        arena.append(b"world").unwrap();

        assert_eq!(arena.get(0).unwrap(), b"jello");
        assert_eq!(arena.get(1).unwrap(), b"world");
    }

    #[test]
    fn test_zero_length_entries_do_not_break_offsets() {
        let mut arena = ByteArena::new();

        arena.append(b"abc").unwrap();
        arena.append(b"").unwrap();
        arena.append(b"xyz").unwrap();

        assert_eq!(arena.get(0).unwrap(), b"abc");
        assert_eq!(arena.get(1).unwrap(), b"");
        assert_eq!(arena.get(2).unwrap(), b"xyz");
    }

    #[test]
    fn test_try_insert_id_is_stable_across_calls() {
        let mut arena = ByteArena::new();

        // First call: data is new → goes through append() → 1-based count.
        let first = arena.try_insert(b"alpha").unwrap();

        // Second call, same data: cache hit → goes through find() → 0-based index.
        let second = arena.try_insert(b"alpha").unwrap();

        // Same logical entry must return the same id. It doesn't: first == 1, second == 0.
        assert_eq!(first, second, "try_insert returned different ids for identical data");
    }
    #[test]
    fn test_append_returned_id_is_usable_with_get() {
        let mut arena = ByteArena::new();

        let id = arena.append(b"hello").unwrap(); // returns 1

        match arena.get(id) {
            Ok(bytes) => assert_eq!(bytes, b"hello"),
            Err(e) => panic!(
                "append returned id {id}, but get({id}) failed with {e:?} \
                — return value is 1-based (count) while get is 0-based (index)"
            ),
        }
    }
}
