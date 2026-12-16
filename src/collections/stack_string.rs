use std::{ops::Deref, ptr::copy_nonoverlapping, slice::from_raw_parts};

#[repr(transparent)]
pub struct StackString(StackStringInner);

impl StackString {
    #[inline]
    pub fn make_ascii_lower(&mut self) {
        self.0.make_ascii_lower();
    }

    #[inline]
    pub fn make_ascii_upper(&mut self) {
        self.0.make_ascii_upper();
    }
    /// SAFETY:
    /// Caller must ensure replacing bytes preserves UTF-8 validity.
    ///
    /// Safe examples:
    /// - ASCII -> ASCII
    /// - replacing only continuation-safe values
    ///
    /// UB examples:
    /// - replacing arbitrary bytes inside multibyte UTF-8 sequences
    #[inline]
    pub unsafe fn replace_u8(&mut self, from: u8, to: u8) {
        unsafe { self.0.replace_u8(from, to) };
    }

    #[inline]
    pub fn clear(&mut self) {
        self.0.clear();
    }

    #[inline]
    pub fn append_str(&mut self, value: &str) {
        self.0.append_str(value);
    }
    #[inline]
    pub fn replace_str(&mut self, value: &str) {
        self.0.replace_str(value);
    }
}

impl Deref for StackString {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<&str> for StackString {
    fn from(value: &str) -> Self {
        Self(StackStringInner::from(value))
    }
}

impl From<u64> for StackString {
    fn from(value: u64) -> Self {
        Self(StackStringInner::from(value))
    }
}

enum StackStringInner {
    Inline { len: u8, data: [u8; 30] },
    Heap(String),
}
impl StackStringInner {
    const MAX_STACK_CAP: u8 = 30;

    #[inline(always)]
    fn make_ascii_upper(&mut self) {
        match self {
            Self::Inline { len, data } => {
                data[..(*len as usize)].make_ascii_uppercase();
            },
            Self::Heap(s) => {
                s.make_ascii_uppercase();
            },
        }
    }

    #[inline(always)]
    fn make_ascii_lower(&mut self) {
        match self {
            Self::Inline { len, data } => {
                data[..(*len as usize)].make_ascii_lowercase();
            },
            Self::Heap(s) => {
                s.make_ascii_lowercase();
            },
        }
    }

    /// SAFETY:
    /// Resulting bytes must remain valid UTF-8.
    #[inline(always)]
    unsafe fn replace_u8(&mut self, from: u8, to: u8) {
        //! TODO: Branchless
        match self {
            Self::Inline { len, data } => {
                for b in &mut data[..(*len as usize)] {
                    if *b == from {
                        *b = to;
                    }
                }
            },

            Self::Heap(s) => unsafe {
                for b in s.as_bytes_mut() {
                    if *b == from {
                        *b = to;
                    }
                }
            },
        }
    }

    #[inline(always)]
    fn clear(&mut self) {
        match self {
            Self::Inline { len, .. } => {
                *len = 0;
            },

            Self::Heap(s) => {
                s.clear();
            },
        }
    }

    #[inline(always)]
    fn append_str(&mut self, value: &str) {
        match self {
            Self::Inline { len, data } => {
                let old_len = *len as usize;
                let new_len = old_len + value.len();

                if new_len <= Self::MAX_STACK_CAP as usize {
                    unsafe {
                        copy_nonoverlapping(
                            value.as_ptr(),
                            data.as_mut_ptr().add(old_len),
                            value.len(),
                        );
                    }

                    *len = new_len as u8;

                    return;
                }

                // Promote to heap
                let mut heap = String::with_capacity(new_len);

                unsafe {
                    heap.push_str(str::from_utf8_unchecked(&data[..old_len]));
                }

                heap.push_str(value);

                *self = Self::Heap(heap);
            },

            Self::Heap(s) => {
                s.push_str(value);
            },
        }
    }

    #[inline(always)]
    fn replace_str(&mut self, value: &str) {
        *self = Self::from(value);
    }
}

impl Deref for StackStringInner {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { len, data } => unsafe {
                let slice = from_raw_parts(data.as_ptr(), *len as usize);
                str::from_utf8_unchecked(slice)
            },
            Self::Heap(s) => s.as_str(),
        }
    }
}

impl From<&str> for StackStringInner {
    fn from(value: &str) -> Self {
        if value.len() <= 30 {
            let mut data = [0; Self::MAX_STACK_CAP as usize];
            unsafe { copy_nonoverlapping(value.as_ptr(), data.as_mut_ptr(), value.len()) };
            Self::Inline { len: value.len() as u8, data }
        } else {
            Self::Heap(value.to_string())
        }
    }
}

impl From<u64> for StackStringInner {
    fn from(mut value: u64) -> Self {
        //! TODO:! Bit Optimization
        // u64 max = 20 decimal digits, always < MAX_STACK_CAP.
        let mut data = [0u8; Self::MAX_STACK_CAP as usize];
        let mut i = data.len();
        loop {
            i -= 1;
            data[i] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        let len = (data.len() - i) as u8;
        data.copy_within(i.., 0);
        Self::Inline { len, data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ==========================================================
    // Construction
    // ==========================================================

    #[test]
    fn inline_small_string() {
        let s = StackString::from("hello");

        assert_eq!(&*s, "hello");
        assert_eq!(s.len(), 5);
    }

    #[test]
    fn heap_large_string() {
        let input = "a".repeat(31);

        let s = StackString::from(input.as_str());

        assert_eq!(&*s, input);
    }

    #[test]
    fn boundary_exact_stack_cap() {
        let input = "a".repeat(30);

        let s = StackString::from(input.as_str());

        assert_eq!(&*s, input);
    }

    #[test]
    fn utf8_inline_preserved() {
        let s = StackString::from("ஓய்வு எடுத்துக்கொள்");

        assert_eq!(&*s, "ஓய்வு எடுத்துக்கொள்");
    }

    #[test]
    fn utf8_heap_preserved() {
        let input = "🙂".repeat(20);

        let s = StackString::from(input.as_str());

        assert_eq!(&*s, input);
    }

    // ==========================================================
    // Deref
    // ==========================================================

    #[test]
    fn deref_matches_original() {
        let s = StackString::from("abcdef");

        assert_eq!(s.as_bytes(), b"abcdef");
    }

    #[test]
    fn deref_after_multiple_reads() {
        let s = StackString::from("persistent");

        for _ in 0..1000 {
            assert_eq!(&*s, "persistent");
        }
    }

    // ==========================================================
    // ASCII mutation
    // ==========================================================

    #[test]
    fn inline_ascii_upper() {
        let mut s = StackString::from("hello123");

        s.make_ascii_upper();

        assert_eq!(&*s, "HELLO123");
    }

    #[test]
    fn inline_ascii_lower() {
        let mut s = StackString::from("HELLO123");

        s.make_ascii_lower();

        assert_eq!(&*s, "hello123");
    }

    #[test]
    fn heap_ascii_upper() {
        let mut s = StackString::from(("a".repeat(31)).as_str());

        s.make_ascii_upper();

        assert_eq!(&*s, &"A".repeat(31));
    }

    #[test]
    fn ascii_mutation_preserves_utf8() {
        let mut s = StackString::from("Hello🙂ABC");

        s.make_ascii_lower();

        assert_eq!(&*s, "hello🙂abc");
    }

    // ==========================================================
    // replace_u8
    // ==========================================================

    #[test]
    fn replace_ascii_inline() {
        let mut s = StackString::from("abccca");

        unsafe {
            s.replace_u8(b'c', b'b');
        }

        assert_eq!(&*s, "abbbba");
    }

    #[test]
    fn replace_ascii_heap() {
        let mut s = StackString::from("ccccccccccccccccccccccccccccccc");

        unsafe {
            s.replace_u8(b'c', b'b');
        }

        assert_eq!(&*s, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    }

    #[test]
    fn replace_missing_byte_no_change() {
        let mut s = StackString::from("abcdef");

        unsafe {
            s.replace_u8(b'x', b'y');
        }

        assert_eq!(&*s, "abcdef");
    }

    #[test]
    fn replace_preserves_utf8_when_ascii() {
        let mut s = StackString::from("🙂cat🙂");

        unsafe {
            s.replace_u8(b'c', b'b');
        }

        assert_eq!(&*s, "🙂bat🙂");
    }

    // ==========================================================
    // Stress
    // ==========================================================

    #[test]
    fn repeated_mutation_stability() {
        let mut s = StackString::from("AbCdEfGh");

        for _ in 0..1000 {
            s.make_ascii_lower();
            s.make_ascii_upper();
        }

        assert_eq!(&*s, "ABCDEFGH");
    }

    #[test]
    fn alternating_replace_and_case() {
        let mut s = StackString::from("ccccHELLO");

        for _ in 0..100 {
            unsafe {
                s.replace_u8(b'c', b'b');
            }

            s.make_ascii_upper();
            s.make_ascii_lower();
        }

        assert_eq!(&*s, "bbbbhello");
    }

    #[test]
    fn from_u64_zero() {
        assert_eq!(&*StackString::from(0u64), "0");
    }
    #[test]
    fn from_u64_max() {
        let s = StackString::from(u64::MAX);
        assert_eq!(&*s, "18446744073709551615");
        assert_eq!(s.len(), 20);
    }
    #[test]
    fn from_usize_roundtrip() {
        for v in [0usize, 7, 1234567890, usize::MAX] {
            assert_eq!(&*StackString::from(v as u64), v.to_string().as_str());
        }
    }

    #[test]
    #[ignore = "will take too long to run"]
    fn all_u32_range() {
        for v in 0..u32::MAX {
            assert_eq!(&*StackString::from(v as u64), v.to_string().as_str());
        }
    }
}
