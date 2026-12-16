#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonoBufError {
    Full,
    InvalidIndex { idx: usize, len: usize },
}

impl std::fmt::Display for MonoBufError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Full => {
                write!(f, "MonoBuf32 is full")
            },

            Self::InvalidIndex { idx, len } => {
                write!(f, "invalid index {idx}, len={len}")
            },
        }
    }
}

impl std::error::Error for MonoBufError {}

#[derive(Debug)]
pub struct MonoBuf32<'a> {
    data: [Option<&'a str>; 32],

    // index of first larger bucket
    // 0 = none
    next: [u8; 32],

    len: usize,
}

impl<'a> MonoBuf32<'a> {
    pub fn new() -> Self {
        Self { data: std::array::from_fn(|_| None), next: [0; 32], len: 0 }
    }

    #[inline]
    pub fn insert(&mut self, value: &'a str) -> Result<(), MonoBufError> {
        self.insert_without_rebuild(value)?;
        self.rebuild();

        Ok(())
    }

    #[inline]
    pub fn insert_without_rebuild(&mut self, value: &'a str) -> Result<(), MonoBufError> {
        if self.len == 32 {
            return Err(MonoBufError::Full);
        }

        self.data[self.len] = Some(value);

        self.len += 1;

        Ok(())
    }

    #[inline]
    pub fn rebuild_manual(&mut self) {
        self.rebuild();
    }

    #[inline]
    pub fn change(&mut self, idx: usize, value: &'a str) -> Result<(), MonoBufError> {
        if idx >= self.len {
            return Err(MonoBufError::InvalidIndex { idx, len: self.len });
        }

        self.data[idx] = Some(value);

        self.rebuild();

        Ok(())
    }

    pub fn find(&self, target: &str) -> Option<usize> {
        let target_len = target.len();

        let mut idx = 0;

        while idx < self.len {
            let value = self.data[idx]?;

            let len = value.len();

            if len < target_len {
                let jump = self.next[idx];

                if jump == 0 {
                    return None;
                }

                idx = jump as usize;

                continue;
            }

            if len > target_len {
                return None;
            }

            if value == target {
                return Some(idx);
            }

            idx += 1;
        }

        None
    }

    pub fn pack(mut self) -> [(&'a str, u8); 32] {
        self.rebuild();

        std::array::from_fn(|i| (self.data[i].unwrap_or(""), self.next[i]))
    }

    #[inline]
    fn rebuild(&mut self) {
        // insertion sort by length
        for i in 1..self.len {
            let mut j = i;

            while j > 0 {
                let lhs = self.data[j].unwrap();

                let rhs = self.data[j - 1].unwrap();

                if lhs.len() >= rhs.len() {
                    break;
                }

                self.data.swap(j, j - 1);

                j -= 1;
            }
        }

        self.next.fill(0);

        // build monotonic jump table
        for i in 0..self.len {
            let curr = self.data[i].unwrap().len();

            for j in (i + 1)..self.len {
                let next = self.data[j].unwrap().len();

                if next > curr {
                    self.next[i] = j as u8;

                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_should_be_empty() {
        let buf = MonoBuf32::new();

        assert_eq!(buf.len, 0);

        for v in buf.data {
            assert!(v.is_none());
        }

        assert_eq!(buf.next, [0; 32]);
    }

    #[test]
    fn insert_should_sort_by_length() {
        let mut buf = MonoBuf32::new();

        buf.insert("abcdef").unwrap();
        buf.insert("ab").unwrap();
        buf.insert("abcd").unwrap();

        assert_eq!(buf.data[0], Some("ab"));
        assert_eq!(buf.data[1], Some("abcd"));
        assert_eq!(buf.data[2], Some("abcdef"));
    }

    #[test]
    fn insert_without_rebuild_should_preserve_order() {
        let mut buf = MonoBuf32::new();

        buf.insert_without_rebuild("abcdef").unwrap();

        buf.insert_without_rebuild("ab").unwrap();

        assert_eq!(buf.data[0], Some("abcdef"));

        assert_eq!(buf.data[1], Some("ab"));

        buf.rebuild_manual();

        assert_eq!(buf.data[0], Some("ab"));

        assert_eq!(buf.data[1], Some("abcdef"));
    }

    #[test]
    fn rebuild_should_build_jump_table() {
        let mut buf = MonoBuf32::new();

        buf.insert("abc").unwrap();
        buf.insert("dog").unwrap();
        buf.insert("abcd").unwrap();
        buf.insert("ffff").unwrap();
        buf.insert("abcdefg").unwrap();

        let packed = buf.pack();

        assert_eq!(packed[0], ("abc", 2));
        assert_eq!(packed[1], ("dog", 2));

        assert_eq!(packed[2], ("abcd", 4));
        assert_eq!(packed[3], ("ffff", 4));

        assert_eq!(packed[4], ("abcdefg", 0));
    }

    #[test]
    fn find_should_find_existing() {
        let mut buf = MonoBuf32::new();

        buf.insert("abc").unwrap();
        buf.insert("abcd").unwrap();
        buf.insert("abcdef").unwrap();

        assert_eq!(buf.find("abcd"), Some(1));

        assert_eq!(buf.find("abcdef"), Some(2));
    }

    #[test]
    fn find_should_return_none() {
        let mut buf = MonoBuf32::new();

        buf.insert("abc").unwrap();
        buf.insert("abcdef").unwrap();

        assert_eq!(buf.find("xyz"), None);

        assert_eq!(buf.find("abcdefgh"), None);
    }

    #[test]
    fn change_should_resort() {
        let mut buf = MonoBuf32::new();

        buf.insert("abcdef").unwrap();

        buf.insert("abc").unwrap();

        buf.change(0, "abcdefghijk").unwrap();

        assert_eq!(buf.data[0], Some("abcdef"));

        assert_eq!(buf.data[1], Some("abcdefghijk"));
    }

    #[test]
    fn change_invalid_index() {
        let mut buf = MonoBuf32::new();

        let err = buf.change(5, "abc").unwrap_err();

        assert_eq!(err, MonoBufError::InvalidIndex { idx: 5, len: 0 });
    }

    #[test]
    fn insert_should_fail_when_full() {
        let mut buf = MonoBuf32::new();

        for _ in 0..32 {
            buf.insert("a").unwrap();
        }

        assert_eq!(buf.insert("x"), Err(MonoBufError::Full));
    }

    #[test]
    fn duplicate_lengths_should_share_jump() {
        let mut buf = MonoBuf32::new();

        buf.insert("aaa").unwrap();

        buf.insert("bbb").unwrap();

        buf.insert("cccc").unwrap();

        buf.insert("dddd").unwrap();

        let p = buf.pack();

        assert_eq!(p[0].1, 2);

        assert_eq!(p[1].1, 2);

        assert_eq!(p[2].1, 0);

        assert_eq!(p[3].1, 0);
    }

    #[test]
    fn pack_should_return_sorted_layout() {
        let mut buf = MonoBuf32::new();

        buf.insert("aaaaaa").unwrap();

        buf.insert("a").unwrap();

        buf.insert("aaa").unwrap();

        let packed = buf.pack();

        assert_eq!(packed[0].0, "a");

        assert_eq!(packed[1].0, "aaa");

        assert_eq!(packed[2].0, "aaaaaa");
    }

    #[test]
    fn empty_find_should_return_none() {
        let buf = MonoBuf32::new();

        assert_eq!(buf.find("abc"), None);
    }
}
