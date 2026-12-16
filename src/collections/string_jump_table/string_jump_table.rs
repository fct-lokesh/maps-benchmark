#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonoSeekError {
    InvalidIndex { idx: usize, len: usize },
}

impl std::fmt::Display for MonoSeekError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidIndex { idx, len } => {
                write!(f, "invalid index {idx}, len={len}")
            },
        }
    }
}

impl std::error::Error for MonoSeekError {}

#[derive(Debug)]
pub struct MonoSeek<'a> {
    data: Vec<&'a str>,

    // next larger bucket
    next: Vec<u32>,
}

impl<'a> MonoSeek<'a> {
    pub fn new() -> Self {
        Self { data: Vec::new(), next: Vec::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self { data: Vec::with_capacity(cap), next: Vec::with_capacity(cap) }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.data.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn insert(&mut self, value: &'a str) -> usize {
        self.data.push(value);

        self.next.push(0);

        self.rebuild();

        self.data.len() - 1
    }

    pub fn insert_without_rebuild(&mut self, value: &'a str) -> usize {
        self.data.push(value);

        self.next.push(0);

        self.data.len() - 1
    }

    pub fn rebuild(&mut self) {
        // insertion sort
        for i in 1..self.data.len() {
            let mut j = i;

            while j > 0 {
                if self.data[j].len() >= self.data[j - 1].len() {
                    break;
                }

                self.data.swap(j, j - 1);

                j -= 1;
            }
        }

        self.next.fill(0);

        for i in 0..self.data.len() {
            let curr = self.data[i].len();

            for j in (i + 1)..self.data.len() {
                if self.data[j].len() > curr {
                    self.next[i] = j as u32;

                    break;
                }
            }
        }
    }

    pub fn change(&mut self, idx: usize, value: &'a str) -> Result<(), MonoSeekError> {
        if idx >= self.data.len() {
            return Err(MonoSeekError::InvalidIndex { idx, len: self.data.len() });
        }

        self.data[idx] = value;

        self.rebuild();

        Ok(())
    }

    pub fn find(&self, target: &str) -> Option<usize> {
        let target_len = target.len();

        let mut idx = 0;

        while idx < self.data.len() {
            let curr = self.data[idx];

            let len = curr.len();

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

            if curr == target {
                return Some(idx);
            }

            idx += 1;
        }

        None
    }

    pub fn pack(&self) -> Vec<(&'a str, u32)> {
        self.data.iter().zip(self.next.iter()).map(|(v, n)| (*v, *n)).collect()
    }

    pub fn clear(&mut self) {
        self.data.clear();

        self.next.clear();
    }
}
