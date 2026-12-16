use std::{ops::Deref, ptr::copy_nonoverlapping, slice::from_raw_parts};

#[repr(transparent)]
pub struct StackVec(StackVecInner);

impl StackVec {
    #[inline]
    pub fn clear(&mut self) {
        self.0.clear();
    }

    #[inline]
    pub fn extend_from_slice(&mut self, value: &[u8]) {
        self.0.extend_from_slice(value);
    }

    pub const fn len(&self) -> usize {
        self.0.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Deref for StackVec {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<&[u8]> for StackVec {
    fn from(value: &[u8]) -> Self {
        Self(StackVecInner::from(value))
    }
}

impl From<Vec<u8>> for StackVec {
    fn from(value: Vec<u8>) -> Self {
        Self(StackVecInner::from(value))
    }
}

enum StackVecInner {
    Inline { len: u8, data: [u8; 30] },
    Heap(Vec<u8>),
}
impl StackVecInner {
    const MAX_STACK_CAP: u8 = 30;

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
    fn extend_from_slice(&mut self, value: &[u8]) {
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
                let mut heap = Vec::with_capacity(new_len);

                {
                    heap.extend_from_slice(&data[..old_len]);
                }

                heap.extend_from_slice(value);

                *self = Self::Heap(heap);
            },

            Self::Heap(s) => {
                s.extend_from_slice(value);
            },
        }
    }
    const fn len(&self) -> usize {
        match self {
            Self::Heap(b) => b.len(),
            Self::Inline { len, .. } => *len as usize,
        }
    }

    const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Deref for StackVecInner {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Inline { len, data } => unsafe {
                let slice = from_raw_parts(data.as_ptr(), *len as usize);
                slice
            },
            Self::Heap(s) => s.as_slice(),
        }
    }
}

impl From<&[u8]> for StackVecInner {
    fn from(value: &[u8]) -> Self {
        if value.len() <= 30 {
            let mut data = [0; Self::MAX_STACK_CAP as usize];
            unsafe { copy_nonoverlapping(value.as_ptr(), data.as_mut_ptr(), value.len()) };
            Self::Inline { len: value.len() as u8, data }
        } else {
            Self::Heap(value.to_vec())
        }
    }
}

impl From<Vec<u8>> for StackVecInner {
    fn from(value: Vec<u8>) -> Self {
        if value.len() <= 30 {
            let mut data = [0; Self::MAX_STACK_CAP as usize];
            unsafe { copy_nonoverlapping(value.as_ptr(), data.as_mut_ptr(), value.len()) };
            Self::Inline { len: value.len() as u8, data }
        } else {
            Self::Heap(value)
        }
    }
}

// enum StackBytes<const N:usize> {
//     Inline { len: u8, data: [u8; N] },
//     Heap(Vec<u8>),
// }

// impl<const N:usize> StackBytes<N>{
//     const MAX_STACK_CAP:usize = u8::MAX as usize;

//     // Useless unless invoked

//     const _ASSERT_CHECKER:() = assert!(N <= Self::MAX_STACK_CAP);
//     const fn len(&self)->usize{
//         match self {
//             Self::Heap(b)=>b.len(),
//             Self::Inline { len, data }=>*len as usize
//         }
//     }

//     const fn is_empty(&self)->bool{
//         self.len() == 0
//     }

//     fn extend_from_slice(&mut self,slice:&[u8]){
//         let new_len = slice.len() + self.len();
//         match self {
//             Self::Inline { len, data }=>{
//                 if new_len <= Self::MAX_STACK_CAP{
//                     unsafe {
//                         copy_nonoverlapping(slice.as_ptr(), data.as_mut_ptr().add(*len as usize), slice.len());
//                     }
//                 }else {
//                     let mut vec = Vec::with_capacity(new_len);
//                     vec.extend_from_slice(&data[..(*len as usize)]);
//                     vec.extend_from_slice(slice);

//                 }

//             }
//             Self::Heap(v)=>{
//                 v.extend_from_slice(slice);
//             }
//         }

//     }
// }

// impl From<&[u8]> for StackBytes{
//     fn from(value: &[u8]) -> Self {
//         if value.len() >
//         // StackBytes::, data: () }
//     }
// }

#[cfg(test)]
mod tests {
    use super::*;

    // ==========================================================
    // Construction
    // ==========================================================

    #[test]
    fn inline_small_string() {
        let s = StackVec::from("hello".as_bytes());

        assert_eq!(&*s, b"hello");
        assert_eq!(s.len(), 5);
    }

    #[test]
    fn heap_large_string() {
        let input = "a".repeat(31);

        let s = StackVec::from(input.as_bytes());

        assert_eq!(&*s, input.as_bytes());
    }

    #[test]
    fn boundary_exact_stack_cap() {
        let input = "a".repeat(30);

        let s = StackVec::from(input.as_bytes());

        assert_eq!(&*s, input.as_bytes());
    }

    #[test]
    fn utf8_inline_preserved() {
        let s = StackVec::from("ஓய்வு எடுத்துக்கொள்".as_bytes());

        assert_eq!(&*s, "ஓய்வு எடுத்துக்கொள்".as_bytes());
    }

    #[test]
    fn utf8_heap_preserved() {
        let input = "🙂".repeat(20);

        let s = StackVec::from(input.as_bytes());

        assert_eq!(&*s, input.as_bytes());
    }

    // ==========================================================
    // Deref
    // ==========================================================

    #[test]
    fn deref_matches_original() {
        let s = StackVec::from("abcdef".as_bytes());

        assert_eq!(&*s, b"abcdef");
    }

    #[test]
    fn deref_after_multiple_reads() {
        let s = StackVec::from("persistent".as_bytes());

        for _ in 0..1000 {
            assert_eq!(&*s, "persistent".as_bytes());
        }
    }
}
